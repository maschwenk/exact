//! Schedules for one-shot app calls, replayed through the engine's completion door.
use crate::results::{has_effects, retired_verdict, Fault};
use crate::walk::{self, Context, Seen};
use crate::world::{CallMeta, CallReleases, CallReleasesSummary, Released, World};
use crate::{facts, Options, Seed};
use exact_engine_api::{Call, Engine, Event, Reply, Verdict};
use exact_session::{Carries, Provenance};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Checks {
    schedules: u64,
    late: u64,
    duplicates: u64,
    pairs: u64,
    superseded: u64,
    unpaired: BTreeMap<String, u64>,
    pub violation: Option<String>,
    pub restore: Option<String>,
    pub gap: Option<String>,
    roots: BTreeMap<(u64, String, String), (String, Vec<u8>)>,
    tried_restore: bool,
    #[cfg(test)]
    pub work: (u64, u64, u64, u64),
}

pub(crate) enum CallOrderingJob {
    Schedule { state_idx: usize, ticket: u64, call: CallMeta, earlier: Option<(u64, CallMeta)> },
    Restore { old_url: String, old_args: Vec<u8>, state_idx: usize, ticket: u64, call: CallMeta },
}

#[derive(Default)]
pub(crate) struct CallOrderingOutcome {
    pub schedules: u64,
    pub late: u64,
    pub duplicates: u64,
    pub pairs: u64,
    pub superseded: u64,
    pub unpaired_target: Option<String>,
    pub gap_unpaired: Option<String>,
    pub fault: Option<(String, Fault)>,
    pub is_restore: bool,
    pub restore_violation: Option<String>,
    pub restore_gap: Option<String>,
    #[cfg(test)]
    pub work: (u64, u64, u64, u64),
}

pub(crate) fn run_job<E, M, A>(
    job: &CallOrderingJob,
    states: &[Seen],
    make: &M,
    world: &mut World<A>,
    ctx: &Context<'_>,
    options: &Options,
) -> CallOrderingOutcome
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    match job {
        CallOrderingJob::Schedule { state_idx, ticket, call, earlier } => {
            let seen = &states[*state_idx];
            probe_schedule(seen, *ticket, call, earlier.as_ref(), make, world, ctx, options)
        }
        CallOrderingJob::Restore { old_url, old_args, state_idx, ticket, call } => {
            let seen = &states[*state_idx];
            let name = format!(
                "app-call restore for ticket {ticket} from {old_url} to {}",
                seen.observed.url
            );
            let run = || restore(old_url, old_args, seen, *ticket, call, make, world, options);
            let mut out =
                CallOrderingOutcome { is_restore: true, ..CallOrderingOutcome::default() };
            match ctx.probe(&name, run) {
                Ok(violation) => out.restore_violation = violation,
                Err(why) => out.restore_gap = Some(format!("{name}: {why}")),
            }
            out
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_schedule<E, M, A>(
    seen: &Seen,
    ticket: u64,
    call: &CallMeta,
    earlier: Option<&(u64, CallMeta)>,
    make: &M,
    world: &mut World<A>,
    ctx: &Context<'_>,
    options: &Options,
) -> CallOrderingOutcome
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let name = format!(
        "app-call ordering for {} ({}) ticket {ticket} after {}",
        call.source,
        call.target,
        facts::joined(&seen.path)
    );
    let mut out = CallOrderingOutcome::default();
    let run = || -> Result<(), Fault> {
        let mut replay = |hold| -> Result<_, String> {
            let mut engine = make()?;
            #[cfg(test)]
            {
                out.work.0 += 1;
                out.work.1 += seen.path.len() as u64;
            }
            let holding = CallReleases::holding(ticket, hold);
            let mut released = walk::drive_calls(&mut engine, world, &seen.path, holding)??;
            let mut late = false;
            if seen.path.len() <= options.depth as usize {
                let tick = Event::Clock { by_ms: Some(0.) };
                late = walk::post(&mut engine, tick) == Verdict::Accepted;
                world.settle(&mut engine, &mut released)?;
            }
            let capability = matching(&released.calls, ticket, call)?.capability.clone();
            out.late += u64::from(late);
            Ok((engine, released, capability))
        };
        let earlier_ticket = earlier.map(|(t, _)| *t);
        let mut paired = earlier;
        let (mut engine, mut released, capability) = match (replay(earlier_ticket), earlier_ticket)
        {
            // An input or the newer call may need the older reply. The pair stays
            // unknown, and the newer reply is checked alone.
            (Err(why), Some(older)) => {
                out.unpaired_target = Some(call.target.clone());
                out.gap_unpaired = Some(format!("{name} while holding ticket {older}: {why}"));
                paired = None;
                replay(None)?
            }
            (replayed, _) => replayed?,
        };
        let reply = world.arrival_meta(call);
        let mut turn = engine.turns(0).len() as u64;
        let mut fork = Arrival {
            engine: &mut engine,
            world,
            released: &mut released,
            ctx,
            turn: &mut turn,
            key: None,
        };
        let cancelled = fork.released.calls.cancelled.contains(&ticket);
        arrive(
            &mut fork,
            ticket,
            (&capability, reply.clone()),
            cancelled.then_some("cancelled"),
            #[cfg(test)]
            &mut out.work.3,
        )?;
        let redirect = (options.seed == Some(Seed::ResultRedirectsDuplicate))
            .then(|| fork.released.calls.held.iter().next().copied())
            .flatten();
        let duplicate =
            redirect.map_or(&capability, |id| &fork.released.calls.all[&id].capability).clone();
        out.duplicates += 1;
        arrive(
            &mut fork,
            ticket,
            (&duplicate, reply.clone()),
            Some("duplicate"),
            #[cfg(test)]
            &mut out.work.3,
        )?;
        #[cfg(test)]
        if options.seed == Some(Seed::ResultExtraArrival) {
            arrive(&mut fork, ticket, (&capability, reply), Some("duplicate"), &mut out.work.3)?;
        }
        if let Some((older, older_meta)) = paired {
            let older_call = matching(&fork.released.calls, *older, older_meta)?;
            let capability = older_call.capability.clone();
            let reply = fork.world.arrival(older_call, E::info(&capability));
            let superseded = fork.released.calls.cancelled.contains(older);
            out.pairs += 1;
            out.superseded += u64::from(superseded);
            arrive(
                &mut fork,
                *older,
                (&capability, reply),
                superseded.then_some("superseded"),
                #[cfg(test)]
                &mut out.work.3,
            )?;
        }
        #[cfg(test)]
        {
            out.work.2 += released.calls.answered;
        }
        out.schedules += 1;
        Ok(())
    };
    if let Err(fault) = ctx.probe(&name, run) {
        out.fault = Some((name, fault));
    }
    out
}

impl Checks {
    pub fn ran(&self) -> bool {
        self.schedules > 0
    }

    pub fn coverage(&self) -> String {
        let mut report = format!(
            "{} app-call schedules, {} late, {} duplicate, {} newer-first ({} superseded), {} restore pairs",
            self.schedules, self.late, self.duplicates, self.pairs, self.superseded,
            u8::from(self.tried_restore),
        );
        if !self.unpaired.is_empty() {
            let targets = self
                .unpaired
                .iter()
                .map(|(target, count)| format!("{target} ({count})"))
                .collect::<Vec<_>>();
            report.push_str(&format!(
                "; unresolved newer-first pairs by target: {}",
                targets.join(", ")
            ));
        }
        report
    }

    pub(crate) fn plan_jobs(
        &mut self,
        state_idx: usize,
        seen: &Seen,
        calls: &CallReleasesSummary,
        out: &mut Vec<CallOrderingJob>,
    ) {
        for &ticket in &calls.latest {
            let call = &calls.all[&ticket];
            let earlier = calls.earlier.get(&ticket).map(|&t| (t, calls.all[&t].clone()));
            out.push(CallOrderingJob::Schedule { state_idx, ticket, call: call.clone(), earlier });
            if seen.path.len() == 1 && !self.tried_restore && !calls.cancelled.contains(&ticket) {
                let key = (ticket, call.target.clone(), call.source.clone());
                let oldest = self
                    .roots
                    .entry(key)
                    .or_insert_with(|| (seen.observed.url.clone(), call.args.clone()));
                if oldest.0 != seen.observed.url && oldest.1 != call.args {
                    self.tried_restore = true;
                    out.push(CallOrderingJob::Restore {
                        old_url: oldest.0.clone(),
                        old_args: oldest.1.clone(),
                        state_idx,
                        ticket,
                        call: call.clone(),
                    });
                }
            }
        }
    }

    pub(crate) fn apply(&mut self, out: CallOrderingOutcome) {
        if out.is_restore {
            if let Some(why) = out.restore_gap {
                self.gap.get_or_insert(why);
            } else {
                self.restore = out.restore_violation;
            }
            return;
        }
        self.schedules += out.schedules;
        self.late += out.late;
        self.duplicates += out.duplicates;
        self.pairs += out.pairs;
        self.superseded += out.superseded;
        if let Some(target) = out.unpaired_target {
            *self.unpaired.entry(target).or_default() += 1;
        }
        if let Some(gap) = out.gap_unpaired {
            self.gap.get_or_insert(gap);
        }
        if let Some((name, fault)) = out.fault {
            fault.record(&name, &mut self.gap, &mut self.violation);
        }
        #[cfg(test)]
        {
            self.work.0 += out.work.0;
            self.work.1 += out.work.1;
            self.work.2 += out.work.2;
            self.work.3 += out.work.3;
        }
    }

    pub fn check<E, M, A>(
        &mut self,
        seen: &Seen,
        calls: &CallReleases<E::Capability>,
        make: &M,
        world: &mut World<A>,
        ctx: &Context<'_>,
        options: &Options,
    ) where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        for &ticket in &calls.latest {
            let call = &calls.all[&ticket];
            let call_meta = CallMeta::from_call::<E>(call);
            let earlier =
                calls.earlier.get(&ticket).map(|&t| (t, CallMeta::from_call::<E>(&calls.all[&t])));
            let out = probe_schedule(
                seen,
                ticket,
                &call_meta,
                earlier.as_ref(),
                make,
                world,
                ctx,
                options,
            );
            self.apply(out);
            if seen.path.len() == 1 && !self.tried_restore && !calls.cancelled.contains(&ticket) {
                let key = (ticket, call.target.clone(), call.source.clone());
                let oldest = self
                    .roots
                    .entry(key)
                    .or_insert_with(|| (seen.observed.url.clone(), call.args.clone()));
                if oldest.0 != seen.observed.url && oldest.1 != call.args {
                    self.tried_restore = true;
                    let name = format!(
                        "app-call restore for ticket {ticket} from {} to {}",
                        oldest.0, seen.observed.url
                    );
                    let run = || {
                        restore(
                            &oldest.0, &oldest.1, seen, ticket, &call_meta, make, world, options,
                        )
                    };
                    match ctx.probe(&name, run) {
                        Ok(violation) => self.restore = violation,
                        Err(why) => {
                            self.gap.get_or_insert_with(|| format!("{name}: {why}"));
                        }
                    }
                }
            }
        }
    }
}

fn arrive<E, A>(
    fork: &mut Arrival<'_, E, A>,
    ticket: u64,
    (capability, reply): (&E::Capability, Reply),
    retired: Option<&str>,
    #[cfg(test)] arrivals: &mut u64,
) -> Result<(), Fault>
where
    E: Carries + Provenance,
    A: crate::Answers + ?Sized,
{
    let observe = |engine: &mut E, work: &Released<_>| {
        walk::observe(engine, work.key(), fork.ctx).map(|state| state.key)
    };
    let key = fork.key.take();
    let before =
        retired.map(|_| key.map_or_else(|| observe(fork.engine, fork.released), Ok)).transpose()?;
    #[cfg(test)]
    {
        *arrivals += 1;
    }
    let verdict = fork.engine.deliver(capability, reply);
    if retired.is_none() && verdict.delivered() {
        fork.released.calls.held.remove(&ticket);
    }
    fork.world.settle(fork.engine, fork.released)?;
    let turns = fork.engine.turns(*fork.turn);
    *fork.turn += turns.len() as u64;
    if let Some((kind, before)) = retired.zip(before) {
        let after = observe(fork.engine, fork.released)?;
        if verdict.delivered() || turns.iter().any(has_effects) || after != before {
            return Err(Fault::Landed(format!(
                "{kind} app-call reply changed the state for ticket {ticket} ({verdict:?})"
            )));
        }
        if !retired_verdict(verdict) {
            return Err(Fault::Gap(format!("{kind} app-call reply was {verdict:?}")));
        }
        fork.key = Some(after);
    } else if !verdict.delivered() {
        return Err(Fault::Gap(format!("live app-call reply was {verdict:?}")));
    }
    Ok(())
}

struct Arrival<'a, E: Engine, A: crate::Answers + ?Sized> {
    engine: &'a mut E,
    world: &'a mut World<A>,
    released: &'a mut Released<E::Capability>,
    ctx: &'a Context<'a>,
    turn: &'a mut u64,
    /// The projection immediately after the previous unchanged retirement.
    key: Option<u64>,
}

fn matching<'a, C>(
    releases: &'a CallReleases<C>,
    ticket: u64,
    expected: &CallMeta,
) -> Result<&'a Call<C>, String> {
    releases
        .all
        .get(&ticket)
        .filter(|actual| expected.matches(actual))
        .filter(|_| releases.held.contains(&ticket) || releases.cancelled.contains(&ticket))
        .ok_or_else(|| {
            format!("the deferred replay did not release the same call for ticket {ticket}")
        })
}

/// A restore to before launch rebuilds the engine with the same session identity.
/// The carrier's epoch guard is outside this engine probe.
#[allow(clippy::too_many_arguments)]
fn restore<E, M, A>(
    old_url: &str,
    old_args: &[u8],
    seen: &Seen,
    ticket: u64,
    call: &CallMeta,
    make: &M,
    world: &mut World<A>,
    _options: &Options,
) -> Result<Option<String>, String>
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let mut older = make()?;
    let old = walk::drive_calls(
        &mut older,
        world,
        &[walk::Input::Open(old_url.into())],
        CallReleases::stop_at(ticket),
    )??;
    let captured = old
        .calls
        .all
        .get(&ticket)
        .filter(|c| c.args == old_args && c.source == call.source && c.target == call.target)
        .filter(|_| old.calls.held.contains(&ticket))
        .ok_or("the restore did not replay the earlier live call")?;
    let mut newer = make()?;
    let new = walk::drive_calls(&mut newer, world, &seen.path, CallReleases::stop_at(ticket))??;
    let _ = matching(&new.calls, ticket, call)?;
    if !new.calls.held.contains(&ticket) {
        return Err("the restore did not leave the newer call live".into());
    }
    let reply = world.arrival(captured, E::info(&captured.capability));
    let before = newer.turns(0).len() as u64;
    let capability = &captured.capability;
    #[cfg(test)]
    let capability = if _options.seed == Some(Seed::ResultRedirectsRetiredCall) {
        &new.calls.all[&ticket].capability
    } else {
        capability
    };
    let verdict = newer.deliver(capability, reply);
    let turns = newer.turns(before);
    if verdict.delivered() || turns.iter().any(has_effects) {
        let writes: Vec<_> = turns
            .into_iter()
            .flat_map(|t| t.writes)
            .map(|w| format!("{} = {}", w.slot, w.value))
            .collect();
        Ok(Some(format!(
            "a retired app-call reply landed after engine restore from {old_url} to {}: {} ticket {ticket} was {verdict:?}; writes: {}",
            seen.observed.url, call.target, writes.join(", "),
        )))
    } else if retired_verdict(verdict) {
        Ok(None)
    } else {
        Err(format!("the restored engine refused the old answer with {verdict:?}"))
    }
}
