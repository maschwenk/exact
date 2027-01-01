//! In the failure world, one live HTTP release receives a failure at the end of its turn.
use crate::api::{Claim, Evidence, Fact};
use crate::failure_replay::Candidate;
use crate::world::{Released, World};
use crate::{facts, walk, Seed};
use exact_engine_api::{CallFailureKind, Cause, FailureKind, Ticket, Turn, Verdict, Work};
use exact_session::test_driver::{Failure, TestApp};
use exact_session::{Carries, Provenance};

pub use crate::failure_view::Target;

const FAILURES: [FailureKind; 6] = [
    FailureKind::Network,
    FailureKind::Timeout,
    FailureKind::Refused,
    FailureKind::Status,
    FailureKind::Decode,
    FailureKind::Unsent,
];

/// Whether `target` is a kept mutation, whose requests the interruption checks cover.
fn kept(plan: &exact_plan::Plan, target: &str) -> bool {
    (plan.kept_mutations.iter())
        .any(|row| plan.str(plan.mutations[row.mutation.0 as usize].name) == target)
}

pub(crate) fn refused_after_delivery(turn: &Turn, ticket: Ticket) -> bool {
    turn.verdict != Verdict::Accepted
        && !(matches!(turn.cause, Cause::Deliver(delivered) if delivered == ticket)
            && turn.verdict.delivered())
}

/// A refused turn other than a reply the door spent. A spent reply settled its request as
/// failed, which is part of a session's history whichever request a witness is about.
pub(crate) fn refused_unspent(turn: &Turn) -> bool {
    turn.verdict != Verdict::Accepted
        && !(matches!(turn.cause, Cause::Deliver(_)) && turn.verdict.delivered())
}

/// A failure that the UI did not read needs a replay from this state. It was delivered after
/// `path`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn unobserved<E, M, A>(
    engine: &mut E,
    released: &Released<E::Capability>,
    make: &M,
    path: &[walk::Input],
    ctx: &walk::Context<'_>,
    world: &mut World<A>,
    target: Target,
    seed: Option<Seed>,
) -> Result<Option<(Target, u64)>, String>
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    if seed == Some(Seed::RequestSkipsPresentation)
        || crate::failure_view::failure_read(engine.read_engine(), target, ctx.schema)?
    {
        return Ok(None);
    }
    let (observed, ..) =
        walk::observe_full(engine, released.key(), world.state_key().as_deref(), ctx)?;
    let handled = crate::failure_view::handler_shown(engine, target, path, make, world, ctx)?;
    Ok((!handled).then_some((target, observed.key)))
}

#[derive(Default)]
pub struct Checks {
    requests: u64,
    outcomes: u64,
    cancelled: u64,
    candidates: Vec<Candidate>,
    seed: Option<Seed>,
    gap: Option<String>,
    pub(crate) app: crate::call_failures::Checks,
    #[cfg(test)]
    pub(crate) forks: u64,
    #[cfg(test)]
    replayed_inputs: u64,
    #[cfg(test)]
    extra_witness: bool,
}

pub(crate) enum HttpFailureJob {
    MissingTarget(String),
    Probe {
        state_idx: usize,
        ticket: u64,
        request: Work<exact_engine_api::CapabilityInfo>,
        target: Target,
        kind: FailureKind,
    },
}

#[derive(Default)]
pub(crate) struct HttpFailureOutcome {
    pub outcome: bool,
    pub candidate: Option<Candidate>,
    pub gap: Option<String>,
    #[cfg(test)]
    pub forks: u64,
    #[cfg(test)]
    pub replayed_inputs: u64,
}

pub(crate) fn run_http_job<E, M, A>(
    job: &HttpFailureJob,
    states: &[walk::Seen],
    make: &M,
    world: &mut World<A>,
    ctx: &walk::Context<'_>,
    seed: Option<Seed>,
) -> HttpFailureOutcome
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    match job {
        HttpFailureJob::MissingTarget(msg) => {
            HttpFailureOutcome { gap: Some(msg.clone()), ..HttpFailureOutcome::default() }
        }
        HttpFailureJob::Probe { state_idx, ticket, request, target, kind } => {
            let seen = &states[*state_idx];
            probe_http_one(seen, *ticket, request, *target, *kind, make, world, ctx, seed)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_http_one<E, M, A>(
    seen: &walk::Seen,
    ticket: u64,
    request: &Work<exact_engine_api::CapabilityInfo>,
    target: Target,
    kind: FailureKind,
    make: &M,
    world: &mut World<A>,
    ctx: &walk::Context<'_>,
    seed: Option<Seed>,
) -> HttpFailureOutcome
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let name = format!("HTTP {kind:?} for ticket {ticket} after {}", facts::joined(&seen.path));
    let mut delivered = false;
    #[cfg(test)]
    let mut forks = 0u64;
    #[cfg(test)]
    let mut replayed_inputs = 0u64;
    let run = || -> Result<Option<(Target, u64)>, String> {
        let mut fork = make()?;
        #[cfg(test)]
        {
            forks += 1;
            replayed_inputs += seen.path.len() as u64;
        }
        let mut replayed = walk::drive(&mut fork, world, &seen.path)??;
        let work = replayed.pending.remove(&ticket).ok_or("the HTTP release did not replay")?;
        if !exact_session_host::same_request(request, &work) {
            return Err("the replay released a different request".into());
        }
        let target = target.at_release(fork.read_engine(), &work.target);
        let before = fork.turns(0).len() as u64;
        let verdict = fork.deliver(&work.capability, Failure::Fetch(kind).reply(&work.url));
        replayed.latest.clear();
        world.settle(&mut fork, &mut replayed)?;
        if !verdict.delivered()
            || fork.turns(before).iter().any(|t| refused_after_delivery(t, ticket))
        {
            return Err(format!("failure delivery or a consequent turn was refused ({verdict:?})"));
        }
        delivered = true;
        unobserved(&mut fork, &replayed, make, &seen.path, ctx, world, target, seed)
    };
    let mut out = HttpFailureOutcome::default();
    match ctx.probe(&name, run) {
        Ok(Some((failed, key))) => {
            out.candidate = Some(Candidate {
                target: failed,
                path: seen.path.clone(),
                base: seen.observed.key,
                key,
                kind: Failure::Fetch(kind),
                work: request.clone(),
            });
        }
        Err(why) => out.gap = Some(format!("{name}: {why}")),
        Ok(None) => {}
    }
    out.outcome = delivered;
    #[cfg(test)]
    {
        out.forks = forks;
        out.replayed_inputs = replayed_inputs;
    }
    out
}

impl Checks {
    pub(crate) fn set_seed(&mut self, seed: Option<Seed>) {
        #[cfg(test)]
        {
            self.extra_witness = seed == Some(Seed::RequestExtraWitness);
        }
        self.seed = seed;
    }

    pub(crate) fn plan_http_jobs(
        &mut self,
        state_idx: usize,
        released: &crate::world::ReleasedSummary,
        ctx: &walk::Context<'_>,
        _seed: Option<Seed>,
        out: &mut Vec<HttpFailureJob>,
    ) {
        for &ticket in &released.latest {
            let Some(request) = released.pending.get(&ticket) else {
                self.cancelled += 1;
                continue;
            };
            if kept(ctx.plan, &request.target) {
                continue;
            }
            self.requests += 1;
            let Some(target) = Target::of(ctx.plan, &request.target) else {
                out.push(HttpFailureJob::MissingTarget(format!(
                    "release for {} has no declared failure target",
                    request.target
                )));
                continue;
            };
            let failures = FAILURES.into_iter();
            #[cfg(test)]
            let failures = failures
                .chain((_seed == Some(Seed::RequestExtraFailure)).then_some(FailureKind::Network));
            for kind in failures {
                out.push(HttpFailureJob::Probe {
                    state_idx,
                    ticket,
                    request: request.clone(),
                    target,
                    kind,
                });
            }
        }
    }

    pub(crate) fn apply_http(&mut self, outcome: HttpFailureOutcome) {
        if outcome.outcome {
            self.outcomes += 1;
        }
        if let Some(candidate) = outcome.candidate {
            self.candidates.push(candidate);
        }
        if let Some(gap) = outcome.gap {
            self.gap.get_or_insert(gap);
        }
        #[cfg(test)]
        {
            self.forks += outcome.forks;
            self.replayed_inputs += outcome.replayed_inputs;
        }
    }

    pub fn check<E, M, A>(
        &mut self,
        seen: &walk::Seen,
        released: &Released<E::Capability>,
        make: &M,
        world: &mut World<A>,
        ctx: &walk::Context<'_>,
        seed: Option<Seed>,
    ) where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        self.set_seed(seed);
        self.app.check(seen, &released.calls, make, world, ctx, seed);
        for &ticket in &released.latest {
            let Some(request) = released.pending.get(&ticket) else {
                self.cancelled += 1;
                continue;
            };
            if kept(ctx.plan, &request.target) {
                continue;
            }
            self.requests += 1;
            let Some(target) = Target::of(ctx.plan, &request.target) else {
                self.gap.get_or_insert_with(|| {
                    format!("release for {} has no declared failure target", request.target)
                });
                continue;
            };
            let req_meta = Work {
                capability: E::info(&request.capability),
                target: request.target.clone(),
                method: request.method.clone(),
                url: request.url.clone(),
                headers: request.headers.clone(),
                body: request.body.clone(),
                forced: request.forced,
                cacheable: request.cacheable,
            };
            let failures = FAILURES.into_iter();
            #[cfg(test)]
            let failures = failures
                .chain((seed == Some(Seed::RequestExtraFailure)).then_some(FailureKind::Network));
            for kind in failures {
                let outcome =
                    probe_http_one(seen, ticket, &req_meta, target, kind, make, world, ctx, seed);
                self.apply_http(outcome);
            }
        }
    }

    pub fn claim(
        &self,
        walk: &walk::Walk,
        replay: facts::Replay<'_>,
        app: TestApp<'_>,
        ctx: &walk::Context<'_>,
        calls: bool,
    ) -> Claim {
        let mut walked = walk.walked.clone();
        let requests = if ctx.plan.kept_mutations.is_empty() { "HTTP" } else { "ordinary HTTP" };
        walked.varied.push(format!("each live {requests} capability receives one Network, Timeout, Refused, Status, Decode or Unsent failure in a separate fork"));
        if !ctx.plan.kept_mutations.is_empty() {
            walked.fixed.push("kept mutation requests belong to kept-interruptions and receive no ordinary failure probe".into());
        }
        walked.fixed.retain(|x| !x.starts_with("HTTP answers"));
        walked.fixed.push("one failure per path; every other HTTP reply is withheld; inspect the settled scene before more input; a release already cancelled at the turn boundary gets no failure".into());
        let mut coverage = format!("{} failure outcomes delivered for {} live HTTP releases; {} already cancelled at their release boundary", self.outcomes, self.requests, self.cancelled);
        if calls || self.app.releases > 0 {
            walked.varied.push("each live app call receives one UnknownSource, BadArguments or Unavailable failure in a separate fork".into());
            walked.fixed.push(if ctx.native.is_some() {
                "app.ts uses a fresh native model before the chosen app-call release batch; all other app-call answers withheld from that batch onward"
            } else if calls {
                "cached carrier answers before the chosen app-call release batch; all other app-call answers withheld from that batch onward"
            } else {
                "every other native call left waiting"
            }.into());
            coverage += &format!("; {} app-call failure outcomes delivered for {} live app-call releases; {} already cancelled at their release boundary", self.app.outcomes, self.app.releases, self.app.cancelled);
        }
        if self.app.unnamed > 0 {
            coverage += &format!(
                "; native calls that answer nothing, which no app can show as failed: {}",
                self.app.unnamed
            );
        }
        let evidence = Evidence::of(walked);
        let mut obligations = vec![];
        if !walk.scene_limits.is_empty() {
            obligations.push("a scene that can offer inputs from every reached state".into());
        }
        let candidates = self.candidates.iter().chain(&self.app.candidates);
        #[cfg(test)]
        let candidates = candidates
            .flat_map(|failure| std::iter::repeat_n(failure, 1 + usize::from(self.extra_witness)));
        let limits: Vec<_> = self
            .gap
            .iter()
            .chain(&self.app.gap)
            .map(|why| format!("unread outcome in a failure probe: {why}"))
            .collect();
        let mut replay_gaps = std::collections::BTreeMap::new();
        for failure in candidates {
            let written = match (self.seed, failure.kind) {
                (Some(Seed::RequestWrongFailureWord), Failure::Fetch(FailureKind::Network)) => {
                    Failure::Fetch(FailureKind::Timeout)
                }
                (Some(Seed::RequestWrongFailureWord), Failure::Fetch(_)) => {
                    Failure::Fetch(FailureKind::Network)
                }
                (
                    Some(Seed::RequestWrongFailureWord),
                    Failure::Call(CallFailureKind::Unavailable),
                ) => Failure::Call(CallFailureKind::BadArguments),
                (Some(Seed::RequestWrongFailureWord), Failure::Call(_)) => {
                    Failure::Call(CallFailureKind::Unavailable)
                }
                _ => failure.kind,
            };
            let detail = format!(
                "{}; its settled scene had no active failure presentation; {coverage}",
                failure.detail()
            );
            match failure.reproduce(replay, app, ctx, written) {
                Ok(test) => return Claim::refuted(Fact::Requests, evidence, test, detail, limits),
                Err(why) => {
                    replay_gaps
                        .entry(why)
                        .or_insert_with(std::collections::BTreeSet::new)
                        .insert(failure.work.target.as_str());
                    if self.seed == Some(Seed::RequestStopsAtFirstFailure) {
                        break;
                    }
                }
            }
        }
        if !replay_gaps.is_empty() {
            let reasons = replay_gaps
                .into_iter()
                .map(|(why, targets)| {
                    let names = targets.into_iter().collect::<Vec<_>>().join(", ");
                    format!("{why} (targets: {names})")
                })
                .collect::<Vec<_>>()
                .join("; ");
            obligations.push(format!("a replayable failure-presentation test ({reasons})"));
            coverage
                .push_str("; no active failure presentation for at least one delivered outcome");
        }
        for why in self.gap.iter().chain(&self.app.gap) {
            obligations
                .push(format!("a settled failure presentation the session can inspect ({why})"));
        }
        if !obligations.is_empty() {
            return Claim::unknown(Fact::Requests, obligations.join("; "), coverage)
                .assuming(&limits);
        }
        Claim::held(Fact::Requests, evidence, coverage, vec![])
    }
}

#[cfg(test)]
#[path = "requests_tests.rs"]
mod tests;
