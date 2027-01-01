//! Run-scoped interaction-tree memoization for hostless verification runs.
//!
//! Records the exact sequence of `LocalRequest`s and live `NativeModel` answers ONLY for
//! deterministic `RealmTemplate` calls (zero load-time or export-time entropy, clock, policy
//! capability, direct library, or host side effects). Any module whose top-level load or export
//! reads entropy, clock, policy capabilities, or fails `RealmTemplate` capture is marked
//! non-deterministic and never cached. On a hit, every `LocalRequest` is still executed live
//! against the caller's native model in exact order, branching on the live reply.

use exact_engine_api::{CallFailure, CallFailureKind, Reply};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CallKey {
    pub(crate) target: Option<String>,
    pub(crate) source: String,
    pub(crate) args: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ReqKey {
    pub(crate) package: String,
    pub(crate) operation: String,
    pub(crate) args: Vec<u8>,
    pub(crate) before_wait: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AnsKey {
    Ok(Vec<u8>),
    Err {
        kind: u8,
        source_code: Option<String>,
        message: String,
    },
}

impl AnsKey {
    pub(crate) fn from_result(res: &Result<Vec<u8>, CallFailure>) -> Self {
        match res {
            Ok(bytes) => Self::Ok(bytes.clone()),
            Err(f) => Self::Err {
                kind: match f.kind {
                    CallFailureKind::UnknownSource => 0,
                    CallFailureKind::BadArguments => 1,
                    CallFailureKind::Unavailable => 2,
                },
                source_code: f.source_code.clone(),
                message: f.message.clone(),
            },
        }
    }
}

enum TrieNode {
    NonDeterministic,
    Leaf(Reply),
    Ask {
        req: ReqKey,
        branches: HashMap<AnsKey, TrieNode>,
    },
}

pub(crate) enum WalkStep {
    Hit(Reply),
    Ask(ReqKey),
    Miss,
}

/// Sound interaction-tree memoization cache owned by one hostless verification run.
#[derive(Default)]
pub struct TranscriptCache {
    roots: RwLock<HashMap<CallKey, TrieNode>>,
}

impl TranscriptCache {
    pub(crate) fn step(&self, key: &CallKey, path: &[(ReqKey, AnsKey)]) -> WalkStep {
        let guard = self.roots.read().unwrap_or_else(|e| e.into_inner());
        let Some(mut node) = guard.get(key) else {
            return WalkStep::Miss;
        };
        for (req, ans) in path {
            match node {
                TrieNode::Ask {
                    req: expected,
                    branches,
                } if expected == req => match branches.get(ans) {
                    Some(next) => node = next,
                    None => return WalkStep::Miss,
                },
                _ => return WalkStep::Miss,
            }
        }
        match node {
            TrieNode::Leaf(reply) => WalkStep::Hit(reply.clone()),
            TrieNode::Ask { req, .. } => WalkStep::Ask(req.clone()),
            TrieNode::NonDeterministic => WalkStep::Miss,
        }
    }

    pub(crate) fn mark_nondet(&self, key: CallKey) {
        let mut guard = self.roots.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(key, TrieNode::NonDeterministic);
    }

    pub(crate) fn record(&self, key: CallKey, transcript: &[(ReqKey, AnsKey)], reply: Reply) {
        let mut guard = self.roots.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 65_536 && !guard.contains_key(&key) {
            return;
        }
        if let Some(existing) = guard.get_mut(&key) {
            Self::merge_node(existing, transcript, reply);
        } else {
            guard.insert(key, Self::build_node(transcript, reply));
        }
    }

    fn build_node(transcript: &[(ReqKey, AnsKey)], reply: Reply) -> TrieNode {
        let Some(((req, ans), rest)) = transcript.split_first() else {
            return TrieNode::Leaf(reply);
        };
        let mut branches = HashMap::new();
        branches.insert(ans.clone(), Self::build_node(rest, reply));
        TrieNode::Ask {
            req: req.clone(),
            branches,
        }
    }

    fn merge_node(node: &mut TrieNode, transcript: &[(ReqKey, AnsKey)], reply: Reply) {
        if matches!(node, TrieNode::NonDeterministic) {
            return;
        }
        let Some(((req, ans), rest)) = transcript.split_first() else {
            match node {
                TrieNode::Leaf(prev) if *prev == reply => {}
                _ => *node = TrieNode::NonDeterministic,
            }
            return;
        };
        match node {
            TrieNode::Ask {
                req: expected,
                branches,
            } => {
                if expected != req {
                    *node = TrieNode::NonDeterministic;
                    return;
                }
                if let Some(child) = branches.get_mut(ans) {
                    Self::merge_node(child, rest, reply);
                } else {
                    branches.insert(ans.clone(), Self::build_node(rest, reply));
                }
            }
            TrieNode::Leaf(_) | TrieNode::NonDeterministic => {
                *node = TrieNode::NonDeterministic;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::{HostlessCarrier, LocalRequest};
    use exact_engine_api::Kind;
    use exact_js_api::StatelessGrants;
    use exact_js_ibex_compile::compile_module;
    use exact_plan::{builder::PlanBuilder, TypeKind, Value};
    use exact_service_http::{CarrierError, HttpRequest, HttpResponse, HttpTransport};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct NoHttp;
    impl HttpTransport for NoHttp {
        fn resolve_ips(&self, _: &str) -> Result<Vec<std::net::IpAddr>, String> {
            unreachable!()
        }
        fn send_hop(
            &self,
            _: &HttpRequest,
            _: std::net::IpAddr,
            _: &mut dyn FnMut(usize) -> Result<(), CarrierError>,
        ) -> Result<HttpResponse<Box<dyn std::io::Read>>, CarrierError> {
            unreachable!()
        }
    }
    impl crate::JsHttpTransport for NoHttp {}

    fn number_reply(n: f64) -> Reply {
        Reply::Called(Ok(Value::Number(n).to_bytes()))
    }

    #[test]
    fn transcript_cache_replays_live_native_calls_and_branches_on_state() {
        let source = r#"
            let finish;
            export function run(id: number) {
                __exact_turn_host("local/probe#wait", "{}");
                return new Promise(resolve => { finish = resolve; });
            }
            export function __exactLocalPump() {
                const text = __exact_turn_host("poll", "");
                if (!text) return false;
                const val = JSON.parse(text.slice(text.indexOf(":") + 2));
                finish(val * 10);
                return true;
            }
        "#;
        let mut b = PlanBuilder::new(0, 0);
        let num = b.primitive(TypeKind::Number);
        b.source("run", &[num], num);
        let wait = b.source("wait", &[], num);
        b.module(
            wait,
            ("probe", "local/probe"),
            "wait",
            true,
            false,
            "",
            "",
            "",
        );
        let plan_bytes = b.finish().unwrap().encode();
        let ibc = compile_module("probe.ts", source).unwrap().bytes;

        let calls = Arc::new(AtomicUsize::new(0));
        let answer_val = Arc::new(AtomicUsize::new(2));
        let calls_cb = calls.clone();
        let val_cb = answer_val.clone();
        let cache = Arc::new(TranscriptCache::default());
        let mut carrier = HostlessCarrier::open(
            &plan_bytes,
            ibc,
            Arc::new(NoHttp),
            Some(Box::new(move |req: LocalRequest| {
                assert_eq!(req.package, "local/probe");
                assert_eq!(req.operation, "wait");
                calls_cb.fetch_add(1, Ordering::SeqCst);
                let n = val_cb.load(Ordering::SeqCst) as f64;
                Ok(Value::Number(n).to_bytes())
            })),
            None,
        )
        .unwrap()
        .with_transcript_cache(cache);

        let args = Value::list(vec![Value::Number(1.)]).to_bytes();
        let target = ("t", Kind::OneShot);
        assert_eq!(carrier.reply(target, "run", &args), number_reply(20.));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(carrier.app().engine().template_resets(), 1);

        // Second call hits the cache, still invokes the live native model, and skips Ibex.
        assert_eq!(carrier.reply(target, "run", &args), number_reply(20.));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(carrier.app().engine().template_resets(), 1);

        // Native model state changes: replays prefix without double-calling, misses branch,
        // runs Ibex once to learn the new branch.
        answer_val.store(7, Ordering::SeqCst);
        assert_eq!(carrier.reply(target, "run", &args), number_reply(70.));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(carrier.app().engine().template_resets(), 2);

        // New branch is now cached too while still calling native live.
        assert_eq!(carrier.reply(target, "run", &args), number_reply(70.));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(carrier.app().engine().template_resets(), 2);
    }

    #[test]
    fn transcript_cache_refuses_load_time_rng_clock_and_export_rng() {
        let mut b = PlanBuilder::new(0, 0);
        let num = b.primitive(TypeKind::Number);
        b.source("run", &[num], num);
        let plan_bytes = b.finish().unwrap().encode();
        let args = Value::list(vec![Value::Number(1.)]).to_bytes();
        let target = ("t", Kind::OneShot);

        // 1. Top-level Math.random() must NEVER be cached (not even if two loads agreed).
        let top_rng = r#"
            const token = Math.random();
            export function run(id: number) { return token; }
            export function __exactLocalPump() { return false; }
        "#;
        let ibc_rng = compile_module("top_rng.ts", top_rng)
            .unwrap()
            .with_grants(StatelessGrants::CRYPTO_RANDOM)
            .bytes;
        let mut carrier = HostlessCarrier::open(
            &plan_bytes,
            ibc_rng,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap()
        .with_transcript_cache(Arc::new(TranscriptCache::default()));
        let r1 = carrier.reply(target, "run", &args);
        let r2 = carrier.reply(target, "run", &args);
        let r3 = carrier.reply(target, "run", &args);
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        assert_eq!(carrier.app().engine().fresh_fallbacks(), 3);

        // 2. Top-level Date.now() (clock read during module load) must NEVER be cached even if
        //    two back-to-back calls observe the same millisecond.
        let top_clock = r#"
            const bootMs = Date.now();
            export function run(id: number) { return bootMs; }
            export function __exactLocalPump() { return false; }
        "#;
        let ibc_clock = compile_module("top_clock.ts", top_clock)
            .unwrap()
            .with_grants(StatelessGrants::CLOCK)
            .bytes;
        let mut clock_carrier = HostlessCarrier::open(
            &plan_bytes,
            ibc_clock,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap()
        .with_transcript_cache(Arc::new(TranscriptCache::default()));
        let _ = clock_carrier.reply(target, "run", &args);
        let _ = clock_carrier.reply(target, "run", &args);
        let _ = clock_carrier.reply(target, "run", &args);
        assert_eq!(clock_carrier.app().engine().fresh_fallbacks(), 3);

        // 3. Export-level Math.random() must NEVER be cached.
        let exp_rng = r#"
            export function run(id: number) { return Math.random(); }
            export function __exactLocalPump() { return false; }
        "#;
        let ibc_exp = compile_module("exp_rng.ts", exp_rng)
            .unwrap()
            .with_grants(StatelessGrants::CRYPTO_RANDOM)
            .bytes;
        let mut exp_carrier = HostlessCarrier::open(
            &plan_bytes,
            ibc_exp,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap()
        .with_transcript_cache(Arc::new(TranscriptCache::default()));
        let e1 = exp_carrier.reply(target, "run", &args);
        let e2 = exp_carrier.reply(target, "run", &args);
        assert_ne!(e1, e2);
        assert_eq!(exp_carrier.app().engine().template_resets(), 2);
    }

    #[test]
    fn transcript_cache_does_not_hide_1_in_8_load_time_rng_failure() {
        // Regression test for a module whose top-level load fails in 1 of 8 loads:
        // caching after 2 agreeing loads previously masked the failure in ~75% of runs.
        let flaky_load = r#"
            const bad = Math.random() < 0.125;
            export function run(id: number) { return bad ? 0 : 1; }
            export function __exactLocalPump() { return false; }
        "#;
        let mut b = PlanBuilder::new(0, 0);
        let num = b.primitive(TypeKind::Number);
        b.source("run", &[num], num);
        let plan_bytes = b.finish().unwrap().encode();
        let ibc = compile_module("flaky_load.ts", flaky_load)
            .unwrap()
            .with_grants(StatelessGrants::CRYPTO_RANDOM)
            .bytes;
        let cache = Arc::new(TranscriptCache::default());
        let mut carrier = HostlessCarrier::open(
            &plan_bytes,
            ibc,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap()
        .with_transcript_cache(cache);
        let args = Value::list(vec![Value::Number(1.)]).to_bytes();
        let target = ("t", Kind::OneShot);
        let bad = number_reply(0.);
        let mut saw_bad = 0usize;
        for _ in 0..80 {
            if carrier.reply(target, "run", &args) == bad {
                saw_bad += 1;
            }
        }
        // Every single call must re-evaluate fresh (never served from TranscriptCache),
        // and P(0 bad in 80 independent p=0.125 draws) = 0.875^80 < 2.3e-5.
        assert_eq!(carrier.app().engine().fresh_fallbacks(), 80);
        assert!(
            saw_bad > 0,
            "expected at least one 1-in-8 load failure across 80 fresh calls"
        );
    }

    #[test]
    fn fresh_base_template_and_verified_module_are_built_lazily_on_second_fresh_eval() {
        let mut b = PlanBuilder::new(0, 0);
        let num = b.primitive(TypeKind::Number);
        b.source("run", &[num], num);
        let plan_bytes = b.finish().unwrap().encode();
        let args = Value::list(vec![Value::Number(1.)]).to_bytes();
        let target = ("t", Kind::OneShot);

        // 1. Pure cacheable module: never builds FreshBaseTemplate or VerifiedModule.
        let pure_src = r#"
            export function run(id: number) { return id + 1; }
            export function __exactLocalPump() { return false; }
        "#;
        let pure_ibc = compile_module("pure.ts", pure_src).unwrap().bytes;
        let mut pure_carrier = HostlessCarrier::open(
            &plan_bytes,
            pure_ibc,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap();
        assert_eq!(pure_carrier.reply(target, "run", &args), number_reply(2.));
        assert_eq!(
            pure_carrier.app().engine().fresh_eval_prepared(),
            (false, false)
        );
        assert_eq!(pure_carrier.app().engine().template_resets(), 1);

        // 2. FreshEval module: first call skips both verified-module and base-template capture;
        //    second call builds both lazily using the scoped VerifiedModuleCache.
        let nondet_src = r#"
            const token = Math.random();
            export function run(id: number) { return token; }
            export function __exactLocalPump() { return false; }
        "#;
        let nondet_ibc = compile_module("lazy_fresh.ts", nondet_src)
            .unwrap()
            .with_grants(StatelessGrants::CRYPTO_RANDOM)
            .bytes;
        let verified_cache = Arc::new(crate::VerifiedModuleCache::default());
        let mut fresh_carrier = HostlessCarrier::open(
            &plan_bytes,
            nondet_ibc,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap()
        .with_verified_module_cache(verified_cache);
        let _ = fresh_carrier.reply(target, "run", &args);
        assert_eq!(fresh_carrier.app().engine().fresh_fallbacks(), 1);
        assert_eq!(
            fresh_carrier.app().engine().fresh_eval_prepared(),
            (false, false)
        );

        let _ = fresh_carrier.reply(target, "run", &args);
        assert_eq!(fresh_carrier.app().engine().fresh_fallbacks(), 2);
        assert_eq!(
            fresh_carrier.app().engine().fresh_eval_prepared(),
            (true, true)
        );
    }

    #[test]
    fn policy_module_defers_capture_past_first_call_and_caches_from_second() {
        let mut b = PlanBuilder::new(0, 0);
        let num = b.primitive(TypeKind::Number);
        b.source("run", &[num], num);
        let plan_bytes = b.finish().unwrap().encode();
        let args = Value::list(vec![Value::Number(1.)]).to_bytes();
        let target = ("t", Kind::OneShot);
        let fetch_grant = ["net.fetch https://api.example.test".to_owned()];

        // 1. Pure module WITH a net.fetch policy: call 1 skips template capture completely,
        //    call 2 captures once and resets, and call 3+ reuses the template / transcript.
        let pure_src = r#"
            export function run(id: number) { return id + 10; }
            export function __exactLocalPump() { return false; }
        "#;
        let pure_ibc = compile_module("policy_pure.ts", pure_src)
            .unwrap()
            .with_fetch_grants(&fetch_grant)
            .bytes;
        let mut pure_carrier =
            HostlessCarrier::open(&plan_bytes, pure_ibc.clone(), Arc::new(NoHttp), None, None)
                .unwrap();
        assert_eq!(pure_carrier.reply(target, "run", &args), number_reply(11.));
        assert_eq!(pure_carrier.app().engine().template_captures(), 0);
        assert_eq!(pure_carrier.app().engine().template_resets(), 0);
        assert_eq!(pure_carrier.app().engine().fresh_fallbacks(), 1);

        assert_eq!(pure_carrier.reply(target, "run", &args), number_reply(11.));
        assert_eq!(pure_carrier.app().engine().template_captures(), 1);
        assert_eq!(pure_carrier.app().engine().template_resets(), 1);
        assert_eq!(pure_carrier.app().engine().fresh_fallbacks(), 1);

        assert_eq!(pure_carrier.reply(target, "run", &args), number_reply(11.));
        assert_eq!(pure_carrier.app().engine().template_captures(), 1);
        assert_eq!(pure_carrier.app().engine().template_resets(), 2);
        assert_eq!(pure_carrier.app().engine().fresh_fallbacks(), 1);

        // With TranscriptCache attached, call 1 does not blacklist the pure call key, call 2
        // captures + records the transcript, and call 3 hits TranscriptCache without resetting.
        let mut cached_pure = HostlessCarrier::open(
            &plan_bytes,
            pure_ibc,
            Arc::new(NoHttp),
            Some(Box::new(|_| unreachable!())),
            None,
        )
        .unwrap()
        .with_transcript_cache(Arc::new(TranscriptCache::default()));
        assert_eq!(cached_pure.reply(target, "run", &args), number_reply(11.));
        assert_eq!(cached_pure.app().engine().template_captures(), 0);
        assert_eq!(cached_pure.app().engine().fresh_fallbacks(), 1);
        assert_eq!(cached_pure.reply(target, "run", &args), number_reply(11.));
        assert_eq!(cached_pure.app().engine().template_captures(), 1);
        assert_eq!(cached_pure.app().engine().template_resets(), 1);
        assert_eq!(cached_pure.reply(target, "run", &args), number_reply(11.));
        assert_eq!(cached_pure.app().engine().template_resets(), 1);

        // 2. RNG-loading module WITH a net.fetch policy and no shared VerifiedModuleCache:
        //    calls 1..=3 pay zero template capture or eager verification overhead.
        let rng_src = r#"
            const probe = Math.random();
            export function run(id: number) { return probe + id; }
            export function __exactLocalPump() { return false; }
        "#;
        let rng_ibc = compile_module("policy_rng.ts", rng_src)
            .unwrap()
            .with_grants(StatelessGrants::CRYPTO_RANDOM)
            .with_fetch_grants(&fetch_grant)
            .bytes;
        let mut rng_carrier =
            HostlessCarrier::open(&plan_bytes, rng_ibc.clone(), Arc::new(NoHttp), None, None)
                .unwrap();
        let r1 = rng_carrier.reply(target, "run", &args);
        let r2 = rng_carrier.reply(target, "run", &args);
        let r3 = rng_carrier.reply(target, "run", &args);
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        assert_eq!(rng_carrier.app().engine().template_captures(), 0);
        assert_eq!(rng_carrier.app().engine().fresh_fallbacks(), 3);
        assert_eq!(
            rng_carrier.app().engine().fresh_eval_prepared(),
            (false, false)
        );

        // 3. Same RNG-loading policy module WITH an explicit VerifiedModuleCache (verifier):
        //    call 1 runs plain fresh eval (0 captures, not prepared); call 2 prepares lazily.
        let mut verify_rng =
            HostlessCarrier::open(&plan_bytes, rng_ibc, Arc::new(NoHttp), None, None)
                .unwrap()
                .with_verified_module_cache(Arc::new(crate::VerifiedModuleCache::default()));
        let _ = verify_rng.reply(target, "run", &args);
        assert_eq!(verify_rng.app().engine().template_captures(), 0);
        assert_eq!(verify_rng.app().engine().fresh_fallbacks(), 1);
        assert_eq!(
            verify_rng.app().engine().fresh_eval_prepared(),
            (false, false)
        );
        let _ = verify_rng.reply(target, "run", &args);
        assert_eq!(verify_rng.app().engine().template_captures(), 0);
        assert_eq!(verify_rng.app().engine().fresh_fallbacks(), 2);
        assert_eq!(
            verify_rng.app().engine().fresh_eval_prepared(),
            (true, true)
        );
    }
}
