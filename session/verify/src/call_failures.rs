//! Probe the app-call reply family's failures through the same door as the carrier.
use crate::failure_replay::Candidate;
use crate::requests::{refused_after_delivery, unobserved, Target};
use crate::walk::{self, Context, Seen};
use crate::world::{CallMeta, CallReleases, CallReleasesSummary, World};
use crate::{facts, Seed};
use exact_engine_api::{CallFailureKind, Work};
use exact_session::test_driver::Failure;
use exact_session::{Carries, Provenance};

const OUTCOMES: [CallFailureKind; 3] =
    [CallFailureKind::UnknownSource, CallFailureKind::BadArguments, CallFailureKind::Unavailable];

#[derive(Default)]
pub struct Checks {
    pub releases: u64,
    pub outcomes: u64,
    pub cancelled: u64,
    /// Calls that answer nothing: the app names no mutation whose failure it could show.
    pub unnamed: u64,
    pub candidates: Vec<Candidate>,
    pub gap: Option<String>,
    #[cfg(test)]
    pub work: (u64, u64, u64),
}

pub(crate) enum CallFailureJob {
    MissingTarget(String),
    Probe { state_idx: usize, ticket: u64, call: CallMeta, target: Target, kind: CallFailureKind },
}

#[derive(Default)]
pub(crate) struct CallFailureOutcome {
    pub outcome: bool,
    pub candidate: Option<Candidate>,
    pub gap: Option<String>,
    #[cfg(test)]
    pub work: (u64, u64, u64),
}

pub(crate) fn run_job<E, M, A>(
    job: &CallFailureJob,
    states: &[Seen],
    make: &M,
    world: &mut World<A>,
    ctx: &Context<'_>,
    seed: Option<Seed>,
) -> CallFailureOutcome
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    match job {
        CallFailureJob::MissingTarget(msg) => {
            CallFailureOutcome { gap: Some(msg.clone()), ..CallFailureOutcome::default() }
        }
        CallFailureJob::Probe { state_idx, ticket, call, target, kind } => {
            let seen = &states[*state_idx];
            probe_one(seen, *ticket, call, *target, *kind, make, world, ctx, seed)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_one<E, M, A>(
    seen: &Seen,
    ticket: u64,
    call: &CallMeta,
    target: Target,
    kind: CallFailureKind,
    make: &M,
    world: &mut World<A>,
    ctx: &Context<'_>,
    seed: Option<Seed>,
) -> CallFailureOutcome
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let at = format!(
        "app call {} ({}) ticket {ticket} with {kind:?} after {}",
        call.source,
        call.target,
        facts::joined(&seen.path)
    );
    let mut delivered = false;
    #[cfg(test)]
    let mut work = (0u64, 0u64, 0u64);
    let run = || -> Result<Option<(Target, u64)>, String> {
        let mut engine = make()?;
        let mut released =
            walk::drive_calls(&mut engine, world, &seen.path, CallReleases::stop_at(ticket))??;
        let actual = released.calls.all.get(&ticket).ok_or("the call did not replay")?;
        if !call.matches(actual) || released.calls.cancelled.contains(&ticket) {
            return Err("the replay did not leave the same call live".into());
        }
        #[cfg(test)]
        {
            work.0 += 1;
            work.1 += seen.path.len() as u64;
        }
        let target = target.at_release(engine.read_engine(), &actual.target);
        let before = engine.turns(0).len() as u64;
        let verdict = engine.deliver(&actual.capability, Failure::Call(kind).reply(&call.source));
        world.settle(&mut engine, &mut released)?;
        #[cfg(test)]
        {
            work.2 += released.calls.answered;
        }
        if !verdict.delivered()
            || engine.turns(before).iter().any(|t| refused_after_delivery(t, ticket))
        {
            return Err(format!("failure delivery was {verdict:?}"));
        }
        delivered = true;
        unobserved(&mut engine, &released, make, &seen.path, ctx, world, target, seed)
    };
    let mut out = CallFailureOutcome {
        outcome: false,
        candidate: None,
        gap: None,
        #[cfg(test)]
        work: (0, 0, 0),
    };
    match ctx.probe(&at, run) {
        Ok(None) => {}
        Ok(Some((failed, key))) => {
            let work_info = Work {
                capability: call.info.clone(),
                target: call.target.clone(),
                method: "call".into(),
                url: call.source.clone(),
                headers: vec![],
                body: call.args.clone(),
                forced: false,
                cacheable: false,
            };
            out.candidate = Some(Candidate {
                target: failed,
                path: seen.path.clone(),
                base: seen.observed.key,
                key,
                kind: Failure::Call(kind),
                work: work_info,
            });
        }
        Err(why) => {
            out.gap = Some(format!("{at}: {why}"));
        }
    }
    out.outcome = delivered;
    #[cfg(test)]
    {
        out.work = work;
    }
    out
}

impl Checks {
    pub(crate) fn plan_jobs(
        &mut self,
        state_idx: usize,
        calls: &CallReleasesSummary,
        ctx: &Context<'_>,
        seed: Option<Seed>,
        out: &mut Vec<CallFailureJob>,
    ) {
        let cancelled = if seed == Some(Seed::CallSkipsLaterCancelled) {
            &calls.cancelled
        } else {
            &calls.cancelled_at_release
        };
        for &ticket in &calls.latest {
            if cancelled.contains(&ticket) {
                self.cancelled += 1;
                continue;
            }
            let call = &calls.all[&ticket];
            if call.target == contract_lower::EFFECTS {
                self.unnamed += 1;
                continue;
            }
            self.releases += 1;
            let Some(target) = Target::of(ctx.plan, &call.target) else {
                out.push(CallFailureJob::MissingTarget(format!(
                    "app call {} has no declared failure target {}",
                    call.source, call.target
                )));
                continue;
            };
            let outcomes = OUTCOMES.into_iter();
            #[cfg(test)]
            let outcomes = outcomes.chain(
                (seed == Some(Seed::CallExtraFailure)).then_some(CallFailureKind::Unavailable),
            );
            for kind in outcomes {
                out.push(CallFailureJob::Probe {
                    state_idx,
                    ticket,
                    call: call.clone(),
                    target,
                    kind,
                });
            }
        }
    }

    pub(crate) fn apply(&mut self, outcome: CallFailureOutcome) {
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
            self.work.0 += outcome.work.0;
            self.work.1 += outcome.work.1;
            self.work.2 += outcome.work.2;
        }
    }

    pub fn check<E, M, A>(
        &mut self,
        seen: &Seen,
        calls: &CallReleases<E::Capability>,
        make: &M,
        world: &mut World<A>,
        ctx: &Context<'_>,
        seed: Option<Seed>,
    ) where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        let cancelled = if seed == Some(Seed::CallSkipsLaterCancelled) {
            &calls.cancelled
        } else {
            &calls.cancelled_at_release
        };
        for &ticket in &calls.latest {
            if cancelled.contains(&ticket) {
                self.cancelled += 1;
                continue;
            }
            let call = &calls.all[&ticket];
            if call.target == contract_lower::EFFECTS {
                self.unnamed += 1;
                continue;
            }
            self.releases += 1;
            let Some(target) = Target::of(ctx.plan, &call.target) else {
                self.gap.get_or_insert_with(|| {
                    format!(
                        "app call {} has no declared failure target {}",
                        call.source, call.target
                    )
                });
                continue;
            };
            let call_meta = CallMeta::from_call::<E>(call);
            let outcomes = OUTCOMES.into_iter();
            #[cfg(test)]
            let outcomes = outcomes.chain(
                (seed == Some(Seed::CallExtraFailure)).then_some(CallFailureKind::Unavailable),
            );
            for kind in outcomes {
                let outcome =
                    probe_one(seen, ticket, &call_meta, target, kind, make, world, ctx, seed);
                self.apply(outcome);
            }
        }
    }
}
