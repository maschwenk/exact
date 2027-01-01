//! Local calls whose provider answers at once, for the hostless runner.

use super::*;
use crate::carrier::transcript::{AnsKey, CallKey, ReqKey, TranscriptCache, WalkStep};
use crate::carrier::{one_shot, refused_reply};
use crate::JsHttpTransport;
use exact_engine_api::Kind;
use std::sync::Arc;

type Answer = dyn Fn(LocalRequest) -> Result<Vec<u8>, CallFailure>;

// Match every request as it arrives. The enclosing promise can settle before
// the next poll, so only delivery can wait for the pump.
struct Immediate {
    host: Rc<RefCell<Host>>,
    answer: Rc<Answer>,
    ready: std::collections::VecDeque<(u64, Result<Vec<u8>, CallFailure>)>,
}

impl TurnHost for Immediate {
    fn request(&mut self, op: &str, text: &str) -> Result<String, String> {
        let mut host = self.host.borrow_mut();
        if op == "poll" {
            if let Some((id, answer)) = self.ready.pop_front() {
                host.complete(id, answer)?;
            }
        }
        let reply = host.request(op, text)?;
        if let Some(request) = host.requests.pop() {
            self.ready.push_back((request.id, (self.answer)(request)));
        }
        Ok(reply)
    }

    fn arrays(&mut self) -> Option<&mut Arrays> {
        None
    }
}

impl IbexAppCarrier {
    fn invoke_immediate(
        &mut self,
        target: Option<&str>,
        source: &str,
        args: &[u8],
        answer: Rc<Answer>,
    ) -> Result<Vec<u8>, RuntimeFault> {
        let turn = crate::TurnCall {
            host: Rc::new(RefCell::new(Immediate {
                host: Host::open(self)?,
                answer,
                ready: Default::default(),
            })),
            pump: "__exactLocalPump".into(),
            entropy_seed: None,
        };
        let signature = self.local_signature(source, args)?.clone();
        let _bound = self
            .engine
            .turn_host
            .as_ref()
            .unwrap()
            .bind(turn.host.clone());
        self.engine.replace_retired_runtime();
        self.engine
            .exec_rooted(
                crate::ModuleRef::Carrier(&self.bytecode),
                source,
                crate::ArgsInput::ValidatedBytes(args),
                Some(&signature),
                |why| Ok(refused_reply(signature.result.as_ref(), why)),
                Some(&turn),
                target,
            )
            .map(|outcome| outcome.value_bytes)
    }
}

/// A carrier whose module operations are answered before the call returns. It belongs to the
/// thread that opened it.
pub struct HostlessCarrier {
    carrier: IbexAppCarrier,
    answers: Option<Rc<Answer>>,
    transcripts: Option<Arc<TranscriptCache>>,
}

impl HostlessCarrier {
    /// `http` serves `exact:http` under the grants and the operations the plan declares.
    /// `local` answers module operations, if the plan has any. `secrets` keeps the secrets the
    /// app's `exact:secrets` import names.
    pub fn open(
        plan_bytes: &[u8],
        ibc_bytes: Vec<u8>,
        http: std::sync::Arc<dyn JsHttpTransport>,
        local: Option<Box<Answer>>,
        secrets: Option<std::sync::Arc<dyn exact_service_secrets::SecretStore>>,
    ) -> Result<Self, String> {
        let mut carrier =
            IbexAppCarrier::from_bytes(plan_bytes, ibc_bytes, crate::EngineConfig::default())?
                .with_http_transport(http)?;
        if let Some(store) = secrets {
            carrier = carrier.with_secret_store(store)?;
        }
        if local.is_some() {
            carrier.engine = carrier.engine.with_turn_host();
        }
        let answers = local.map(Rc::from);
        Ok(Self {
            carrier,
            answers,
            transcripts: None,
        })
    }

    /// Attach a run-scoped interaction-tree memoization cache shared across verification workers.
    pub fn with_transcript_cache(mut self, cache: Arc<TranscriptCache>) -> Self {
        self.transcripts = Some(cache);
        self
    }

    /// Attach a run-scoped verified-module cache shared across verification workers.
    pub fn with_verified_module_cache(mut self, cache: Arc<crate::VerifiedModuleCache>) -> Self {
        self.carrier.engine.set_verified_module_cache(cache);
        self
    }

    /// Select the authored test's date and zone before the first module evaluation.
    #[cfg(feature = "test-zone")]
    pub fn with_test_clock(mut self, clock: crate::TestClock) -> Self {
        self.carrier
            .engine
            .set_clock(crate::clock::Clock::Test(clock));
        self
    }

    /// Bind `exact:app` direct functions and `exact:table` shared tables from opened compiled
    /// libraries.
    #[cfg(feature = "direct")]
    pub fn with_direct_libraries(
        mut self,
        libraries: Vec<exact_library_carrier::Library>,
    ) -> Result<Self, String> {
        self.carrier = self.carrier.with_direct_libraries(libraries)?;
        Ok(self)
    }

    /// As [`IbexAppCarrier::with_local_streams`], for a call that
    /// [`IbexAppCarrier::start_local_answer`] starts.
    pub fn with_local_streams(mut self) -> Self {
        self.carrier = self.carrier.with_local_streams();
        self
    }

    /// The app a session actor starts its calls with.
    pub fn app(&self) -> &IbexAppCarrier {
        &self.carrier
    }

    /// As [`IbexAppCarrier::reply`].
    pub fn reply(&mut self, target: (&str, Kind), source: &str, args: &[u8]) -> Reply {
        let Some(answer) = &self.answers else {
            return self.carrier.reply(Some(target), source, args);
        };
        let target_opt = one_shot(Some(target));
        let Some(cache) = self.transcripts.clone() else {
            let result = (self.carrier).invoke_immediate(target_opt, source, args, answer.clone());
            return Reply::Called(result.map_err(|fault| fault.to_call_failure(source)));
        };
        let key = CallKey {
            target: target_opt.map(str::to_owned),
            source: source.to_owned(),
            args: args.to_vec(),
        };
        let mut prefix_keys: Vec<(ReqKey, AnsKey)> = Vec::new();
        let mut prefix_results: Vec<Result<Vec<u8>, CallFailure>> = Vec::new();
        loop {
            match cache.step(&key, &prefix_keys) {
                WalkStep::Hit(reply) => return reply,
                WalkStep::Ask(req) => {
                    let id = (prefix_keys.len() + 1) as u64;
                    let live = (answer)(LocalRequest {
                        id,
                        package: req.package.clone(),
                        operation: req.operation.clone(),
                        args: req.args.clone(),
                        before_wait: req.before_wait,
                    });
                    let ans_key = AnsKey::from_result(&live);
                    prefix_keys.push((req, ans_key));
                    prefix_results.push(live);
                }
                WalkStep::Miss => break,
            }
        }
        let recorded: Rc<RefCell<Vec<(ReqKey, AnsKey)>>> = Rc::new(RefCell::new(Vec::new()));
        let diverged: Rc<std::cell::Cell<bool>> = Rc::new(std::cell::Cell::new(false));
        let prefix_len = prefix_keys.len();
        let prefix_keys_rc = Rc::new(prefix_keys);
        let prefix_results_rc = Rc::new(prefix_results);
        let recorded_cb = recorded.clone();
        let diverged_cb = diverged.clone();
        let answer_cb = answer.clone();
        let wrapped: Rc<Answer> = Rc::new(move |request: LocalRequest| {
            let req_key = ReqKey {
                package: request.package.clone(),
                operation: request.operation.clone(),
                args: request.args.clone(),
                before_wait: request.before_wait,
            };
            let idx = recorded_cb.borrow().len();
            let res = if !diverged_cb.get() && idx < prefix_len && prefix_keys_rc[idx].0 == req_key
            {
                prefix_results_rc[idx].clone()
            } else {
                if idx < prefix_len {
                    diverged_cb.set(true);
                }
                (answer_cb)(request)
            };
            let ans_key = AnsKey::from_result(&res);
            recorded_cb.borrow_mut().push((req_key, ans_key));
            res
        });
        let result = (self.carrier).invoke_immediate(target_opt, source, args, wrapped);
        let (init_nondet, export_nondet, init_deferred) = self.carrier.engine.last_call_purity();
        let retires = matches!(&result, Err(fault) if fault.retires_vm());
        let reply = Reply::Called(result.map_err(|fault| fault.to_call_failure(source)));
        if diverged.get() || init_nondet || export_nondet {
            cache.mark_nondet(key);
        } else if !retires && !init_deferred {
            let transcript = recorded.borrow();
            cache.record(key, &transcript, reply.clone());
        }
        reply
    }
}
