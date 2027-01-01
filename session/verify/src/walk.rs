//! The bounded walk: breadth first from each root URL, over the inputs the scene offers in
//! each state (a press on each control that takes one, a scroll to the end of each list and
//! scroll view, and Back). A fork is a replay: each
//! state is reached by building a fresh engine and replaying its inputs from launch.
use crate::canonical::{CanonicalState, ExactStateIndex};
use crate::child::Journal;
use crate::key::{self, Observed};
use crate::scene_checks::{check_pointer_reachability, OccludedControl};
use crate::symmetry::{canonicalize_orbit, OrbitState, OrbitValue, SymmetryReport};
use crate::world::{CallReleases, Released, World};
use crate::{kept_grid, requests, results, urls, Options};
use contract_syntax::PropertyKind;
use exact_core_engine::CanonicalCoreOptions;
use exact_engine_api::{Deadline, Deadlines, Engine, Event, ScrollMotion, Verdict};
use exact_session::{Carries, Provenance};
use exact_session_verify_api::{Merge, Walked};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Display, Formatter};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

/// One input the walk issues, as the record names a target by node.
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    Open(String),
    Press(u32),
    /// A scroll to the end of a list or scroll view, which runs its edge actions.
    Scroll(u32),
    Back,
    Timer(f64),
}

impl Input {
    /// The event that issues it after an open.
    pub fn event(&self) -> Option<Event> {
        match self {
            Input::Open(_) => None,
            Input::Press(node) => Some(Event::Press { node: *node }),
            Input::Scroll(node) => {
                Some(Event::Scroll { node: *node, motion: ScrollMotion::End, position: None })
            }
            Input::Back => Some(Event::Back),
            Input::Timer(by_ms) => Some(Event::Clock { by_ms: Some(*by_ms) }),
        }
    }
}

impl Display for Input {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Input::Open(url) => write!(f, "open {url}"),
            Input::Press(node) => write!(f, "press node {node}"),
            Input::Scroll(node) => write!(f, "scroll node {node} to its end"),
            Input::Back => write!(f, "back"),
            Input::Timer(by_ms) => write!(f, "clock +{by_ms}"),
        }
    }
}

/// A state the walk visited: the inputs that first reached it, and what it showed.
pub struct Seen {
    pub path: Vec<Input>,
    pub observed: Observed,
    pub writes: BTreeMap<String, String>,
    pub occluded: Vec<OccludedControl>,
    deadline: Option<Deadline>,
}

type Actions = [Option<String>; 2];

/// An accepted input that can trigger an `after` property. Rebuild its path from the
/// parent only for a counterexample. The replay key belongs to this particular path.
pub struct Arrival {
    pub parent: usize,
    pub to: usize,
    pub input: Input,
    pub key: u64,
    actions: Actions,
}

impl Arrival {
    /// A child's action is recorded as `name#N`, or as `Component::name` in a shared body.
    pub fn ran(&self, action: impl Fn(&str) -> bool) -> bool {
        self.actions.iter().flatten().any(|name| action(name))
    }

    pub fn triggers(&self, kind: &PropertyKind) -> bool {
        match kind {
            PropertyKind::After(name) => self.ran(|action| {
                let action = action.rsplit("::").next().unwrap_or(action);
                action.split('#').next() == Some(name)
            }),
            PropertyKind::Clock => matches!(self.input, Input::Timer(_)),
            _ => false,
        }
    }
}

/// Static symmetry context attached when an app declares opaque `Id<T>` slots (`LLP 1196` D2a).
#[derive(Clone, Debug)]
pub struct SymmetryContext {
    pub report: SymmetryReport,
    /// Map from state slot name -> opaque `Id<Entity>` tag.
    pub id_slots: BTreeMap<String, String>,
}

pub struct Walk {
    pub states: Vec<Seen>,
    pub arrivals: Vec<Arrival>,
    /// Each root URL whose open was refused, with why.
    pub refused: Vec<(String, String)>,
    /// Each input sequence on which the engine panicked, with its message.
    pub panicked: Vec<(Vec<Input>, String)>,
    /// Each input sequence whose last input the engine refused, with why.
    pub declined: Vec<(Vec<Input>, String)>,
    pub walked: Walked,
    pub scene_limits: Vec<String>,
    /// V13 orbit symmetry scope when `Merge::ExactState` ran with eligible `Id<T>` symmetry.
    pub orbit_scope: Option<String>,
    pub urls: urls::Checks,
    pub requests: requests::Checks,
    pub kept: kept_grid::Checks,
    pub results: results::Checks,
    #[cfg(test)]
    timer_steps: u64,
}

#[derive(Default)]
struct Found {
    states: Vec<Seen>,
    arrivals: Vec<Arrival>,
    refused: Vec<(String, String)>,
    panicked: Vec<(Vec<Input>, String)>,
    declined: Vec<(Vec<Input>, String)>,
    queue: VecDeque<usize>,
    seen: BTreeMap<(u64, Option<(u64, u64)>), usize>,
    exact: ExactStateIndex,
    exact_degraded: BTreeSet<String>,
    orbit_max_k: BTreeMap<String, usize>,
    orbit_max_stored: usize,
    events: u64,
    cut: u64,
    #[cfg(test)]
    timer_steps: u64,
    urls: urls::Checks,
    requests: requests::Checks,
    kept: kept_grid::Checks,
    results: results::Checks,
}

fn canonical_options(seed: Option<crate::Seed>) -> CanonicalCoreOptions {
    CanonicalCoreOptions {
        include_raw_epoch_seed: seed == Some(crate::Seed::ExactRawEpoch),
        omit_stamp_relation_seed: seed == Some(crate::Seed::ExactOmitStampRelation),
        omit_first_slot_seed: seed == Some(crate::Seed::ExactLossySlot),
        omit_cached_resources_seed: seed == Some(crate::Seed::ExactOmitCachedResources),
        force_opaque_seed: seed == Some(crate::Seed::ExactForceOpaque),
        quadratic_rescan_seed: seed == Some(crate::Seed::ExactQuadraticRescan),
    }
}

/// What one replay gave: the state with its path, why it reached none, or nothing when the
/// engine panicked (kept apart).
struct Fork<E: Engine> {
    observed: Observed,
    writes: BTreeMap<String, String>,
    actions: Actions,
    shown: Result<key::Snapshot, String>,
    engine: E,
    released: Released<E::Capability>,
    declined_last: Option<String>,
}

type Ran<E> = Option<Result<(Vec<Input>, Fork<E>), String>>;

struct ForkSummary {
    observed: Observed,
    writes: BTreeMap<String, String>,
    actions: Actions,
    shown: Result<key::Snapshot, String>,
    deadline: Option<Deadline>,
    canonical: Option<CanonicalState>,
    released: crate::world::ReleasedSummary,
    url_live: urls::LiveInfo,
    declined_last: Option<String>,
}

enum PathOutcome {
    Reached(Box<ForkSummary>),
    Refused(String),
    Panicked(String),
}

fn occluded_from(shown: &Result<key::Snapshot, String>) -> Vec<OccludedControl> {
    match shown {
        Ok(key::Snapshot::Core(snap)) => check_pointer_reachability(snap, &|_| (0.0, 0.0))
            .occluded
            .into_iter()
            // Require at least one sample to hit a distinct live sibling (not pure off-screen clip).
            .filter(|o| o.hits_observed.iter().any(|h| h.is_some()))
            .collect(),
        _ => vec![],
    }
}

pub struct Context<'a> {
    pub native: Option<crate::native::Sessions>,
    pub router: &'a str,
    pub journal: &'a Journal,
    pub urls: &'a urls::Projection<'a>,
    pub plan: &'a exact_plan::Plan,
    pub schema: key::Schema,
    pub symmetry: Option<SymmetryContext>,
    pub after: Vec<&'a PropertyKind>,
}

impl<'a> Context<'a> {
    pub fn new(
        router: &'a str,
        journal: &'a Journal,
        urls: &'a urls::Projection<'a>,
        plan: &'a exact_plan::Plan,
    ) -> Self {
        let schema = key::Schema::of(plan);
        Self { native: None, router, journal, urls, plan, schema, symmetry: None, after: vec![] }
    }

    pub fn probe<T, E: From<String>>(
        &self,
        name: &str,
        run: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if let Some(why) = self.journal.panicked(name) {
            return Err(format!("the engine panicked ({why})").into());
        }
        self.journal.fork(name);
        let result = catch_unwind(AssertUnwindSafe(run));
        self.journal.done();
        result.unwrap_or_else(|_| Err("the engine panicked".to_owned().into()))
    }
}

impl Found {
    /// [`run`], keeping a panic of the engine as what that path does.
    fn run<E, M, A>(
        &mut self,
        make: &M,
        world: &mut World<A>,
        path: Vec<Input>,
        ctx: &Context<'_>,
        allow_refused: bool,
    ) -> Result<Ran<E>, String>
    where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        // A fork that ended an earlier process (a release build's child) is not run again.
        let named = crate::facts::joined(&path);
        if let Some(message) = ctx.journal.panicked(&named) {
            self.panicked.push((path, message.clone()));
            return Ok(None);
        }
        ctx.journal.fork(&named);
        let ran = catch_unwind(AssertUnwindSafe(|| run(make, world, &path, ctx, allow_refused)));
        ctx.journal.done();
        match ran {
            Ok(ran) => Ok(ran?.map(|reached| (path, reached)).into()),
            Err(panic) => {
                let message = panic.downcast_ref::<String>().cloned();
                let message =
                    message.or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()));
                self.panicked
                    .push((path, message.unwrap_or_else(|| "a panic without a message".into())));
                Ok(None)
            }
        }
    }

    /// Standing merge-falsification replay backstop (LLP 1196 D1a): replay one offered step
    /// from both merged prefixes and verify identical post-step observations and canonical bytes.
    fn check_merge_falsification<E, M, A>(
        &mut self,
        existing_idx: usize,
        merged_path: &[Input],
        (make, world, ctx): (&M, &mut World<A>, &Context<'_>),
        options: &Options,
    ) where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        let existing = &self.states[existing_idx];
        let probe = existing
            .observed
            .presses
            .first()
            .map(|&n| Input::Press(n))
            .or_else(|| existing.observed.scrolls.first().map(|&n| Input::Scroll(n)))
            .or_else(|| existing.deadline.map(|d| Input::Timer((d.at_ms - d.now_ms).max(0.))))
            .unwrap_or(Input::Back);
        let mut p1 = existing.path.clone();
        p1.push(probe.clone());
        let mut p2 = merged_path.to_vec();
        p2.push(probe.clone());

        let step =
            |p: &[Input], w: &mut World<A>| -> Result<(Option<String>, u64, Vec<u8>), String> {
                match run(make, w, p, ctx, true)? {
                    Ok(fork) => {
                        let c = CanonicalState::from_core(
                            fork.engine.read_engine().canonical(canonical_options(options.seed)),
                            w.state_key().as_deref(),
                            false,
                        );
                        Ok((fork.declined_last, fork.observed.key, c.bytes))
                    }
                    Err(why) => Ok((Some(why), 0, Vec::new())),
                }
            };

        match (step(&p1, world), step(&p2, world)) {
            (Ok(a), Ok(b)) if a == b => {}
            _ => {
                self.exact_degraded.insert(format!(
                    "merge falsified: `{}` vs `{}` diverged after `{probe}`",
                    crate::facts::joined(&existing.path),
                    crate::facts::joined(merged_path),
                ));
            }
        }
    }

    /// Keep a state, unless the walk merges it with one it has or its budget is spent.
    fn visit<E, M, A>(
        &mut self,
        (path, Fork { mut observed, writes, actions, shown, engine, released, declined_last }): (
            Vec<Input>,
            Fork<E>,
        ),
        parent: Option<usize>,
        (make, world, ctx): (&M, &mut World<A>, &Context<'_>),
        options: &Options,
    ) where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        let accepted = declined_last.is_none();
        if let Some(why) = declined_last {
            self.declined.push((path.clone(), why));
        }
        let deadline =
            if ctx.plan.timers.is_empty() { None } else { engine.read_engine().deadline() };
        let time = deadline.map(|d| (d.at_ms.to_bits(), d.now_ms.to_bits()));
        let mut merged = None;
        let mut pending_key = None;
        let mut exact_occluded = None;
        if options.merge == Merge::Key {
            let key = (observed.key, time);
            if let Some(&existing) = self.seen.get(&key) {
                merged = Some(existing);
            } else {
                pending_key = Some(key);
            }
        }
        if options.merge == Merge::ExactState {
            match catch_unwind(AssertUnwindSafe(|| occluded_from(&shown))) {
                Ok(occluded) => exact_occluded = Some(occluded),
                Err(panic) => {
                    self.panicked.push((path, panic_message(panic)));
                    return;
                }
            }
            let force_collision = options.seed == Some(crate::Seed::ExactForceHashCollision);
            let mut canon = CanonicalState::from_core(
                engine.read_engine().canonical(canonical_options(options.seed)),
                world.state_key().as_deref(),
                force_collision,
            );
            if let Some(sym) = ctx.symmetry.as_ref().filter(|s| s.report.eligible()) {
                let orbit = orbit_state_for(&writes, sym);
                let rep = canonicalize_orbit(&orbit);
                for (entity, k) in &rep.distinct_ids {
                    let e = self.orbit_max_k.entry(entity.clone()).or_insert(0);
                    *e = (*e).max(*k);
                }
                self.orbit_max_stored = self.orbit_max_stored.max(rep.stored_ids);
                if !rep.distinct_ids.is_empty() {
                    canon.bytes.extend_from_slice(&rep.bytes);
                }
            }
            for name in &canon.opaque {
                self.exact_degraded.insert(format!("opaque: {name}"));
            }
            for name in &canon.boundary_violations {
                self.exact_degraded.insert(format!("non-quiescent boundary: {name}"));
            }
            if let Some(existing_idx) = self.exact.lookup_or_insert(canon, self.states.len()) {
                let sample = matches!(
                    options.seed,
                    Some(crate::Seed::ExactForceFalsificationSample | crate::Seed::ExactLossySlot)
                ) || self.exact.merges() <= 8
                    || self.exact.merges() % 16 == 0;
                // A state the budget cut is indexed and not kept, so it has no path to replay.
                if sample && existing_idx < self.states.len() {
                    self.check_merge_falsification(
                        existing_idx,
                        &path,
                        (make, world, ctx),
                        options,
                    );
                }
                merged = Some(existing_idx);
            }
        }
        // Both indexes remember cut states so each counts once.
        let to = merged.unwrap_or(self.states.len());
        if to as u64 + self.kept.spent >= options.budget {
            if let Some(key) = pending_key {
                self.seen.insert(key, to);
            }
            self.cut += u64::from(merged.is_none());
            return;
        }
        if let Some(parent) = parent.filter(|_| accepted && !ctx.after.is_empty()) {
            let input = path.last().expect("an input after launch").clone();
            let arrival = Arrival { parent, to, input, key: observed.key, actions };
            if ctx.after.iter().any(|kind| arrival.triggers(kind)) {
                self.arrivals.push(arrival);
            }
        }
        if merged.is_some() {
            return;
        }
        let occluded = match exact_occluded {
            Some(occluded) => occluded,
            None => match catch_unwind(AssertUnwindSafe(|| occluded_from(&shown))) {
                Ok(occluded) => occluded,
                Err(panic) => {
                    self.panicked.push((path, panic_message(panic)));
                    return;
                }
            },
        };
        if let Some(key) = pending_key {
            self.seen.insert(key, to);
        }
        self.queue.push_back(to);
        if options.seed == Some(crate::Seed::SceneSkipsUnread) {
            observed.unread = None;
        }
        let state = Seen { path, observed, writes, occluded, deadline };
        let live = ctx.urls.live_info(&engine, shown.as_ref().is_ok_and(|s| s.draws()));
        let url_out = urls::check_live(&live, &state, make, world, ctx, options.seed);
        self.urls.apply(url_out);
        self.requests.check::<E, M, A>(&state, &released, make, world, ctx, options.seed);
        self.kept.check(
            &state,
            |name| released.sends(name),
            engine.read_engine(),
            world,
            ctx,
            options,
            to as u64 + 1,
        );
        self.results.check::<E, M, A>(&state, &released, make, world, ctx, options);
        self.states.push(state);
    }

    /// Parallel-walk equivalent of [`visit`]: records state & enqueues kept metadata for batch probing.
    fn visit_summary<E, M, A>(
        &mut self,
        path: Vec<Input>,
        summary: ForkSummary,
        parent: Option<usize>,
        (make, world, ctx): (&M, &mut World<A>, &Context<'_>),
        options: &Options,
        reached: Option<&exact_core_engine::CoreEngine>,
        kept_meta: &mut Vec<(urls::LiveInfo, crate::world::ReleasedSummary)>,
    ) where
        E: Carries + Provenance,
        M: Fn() -> Result<E, String>,
        A: crate::Answers + ?Sized,
    {
        let ForkSummary {
            mut observed,
            writes,
            actions,
            shown,
            deadline,
            canonical,
            released,
            url_live,
            declined_last,
        } = summary;
        let accepted = declined_last.is_none();
        if let Some(why) = declined_last {
            self.declined.push((path.clone(), why));
        }
        let time = deadline.map(|d| (d.at_ms.to_bits(), d.now_ms.to_bits()));
        let mut merged = None;
        let mut pending_key = None;
        let mut exact_occluded = None;
        if options.merge == Merge::Key {
            let key = (observed.key, time);
            if let Some(&existing) = self.seen.get(&key) {
                merged = Some(existing);
            } else {
                pending_key = Some(key);
            }
        }
        if options.merge == Merge::ExactState {
            match catch_unwind(AssertUnwindSafe(|| occluded_from(&shown))) {
                Ok(occluded) => exact_occluded = Some(occluded),
                Err(panic) => {
                    self.panicked.push((path, panic_message(panic)));
                    return;
                }
            }
            let mut canon = canonical.expect("canonical state collected for ExactState");
            if let Some(sym) = ctx.symmetry.as_ref().filter(|s| s.report.eligible()) {
                let orbit = orbit_state_for(&writes, sym);
                let rep = canonicalize_orbit(&orbit);
                for (entity, k) in &rep.distinct_ids {
                    let e = self.orbit_max_k.entry(entity.clone()).or_insert(0);
                    *e = (*e).max(*k);
                }
                self.orbit_max_stored = self.orbit_max_stored.max(rep.stored_ids);
                if !rep.distinct_ids.is_empty() {
                    canon.bytes.extend_from_slice(&rep.bytes);
                }
            }
            for name in &canon.opaque {
                self.exact_degraded.insert(format!("opaque: {name}"));
            }
            for name in &canon.boundary_violations {
                self.exact_degraded.insert(format!("non-quiescent boundary: {name}"));
            }
            if let Some(existing_idx) = self.exact.lookup_or_insert(canon, self.states.len()) {
                let sample = matches!(
                    options.seed,
                    Some(crate::Seed::ExactForceFalsificationSample | crate::Seed::ExactLossySlot)
                ) || self.exact.merges() <= 8
                    || self.exact.merges() % 16 == 0;
                if sample && existing_idx < self.states.len() {
                    self.check_merge_falsification(
                        existing_idx,
                        &path,
                        (make, world, ctx),
                        options,
                    );
                }
                merged = Some(existing_idx);
            }
        }
        let to = merged.unwrap_or(self.states.len());
        if to as u64 + self.kept.spent >= options.budget {
            if let Some(key) = pending_key {
                self.seen.insert(key, to);
            }
            self.cut += u64::from(merged.is_none());
            return;
        }
        if let Some(parent) = parent.filter(|_| accepted && !ctx.after.is_empty()) {
            let input = path.last().expect("an input after launch").clone();
            let arrival = Arrival { parent, to, input, key: observed.key, actions };
            if ctx.after.iter().any(|kind| arrival.triggers(kind)) {
                self.arrivals.push(arrival);
            }
        }
        if merged.is_some() {
            return;
        }
        let occluded = match exact_occluded {
            Some(occluded) => occluded,
            None => match catch_unwind(AssertUnwindSafe(|| occluded_from(&shown))) {
                Ok(occluded) => occluded,
                Err(panic) => {
                    self.panicked.push((path, panic_message(panic)));
                    return;
                }
            },
        };
        if let Some(key) = pending_key {
            self.seen.insert(key, to);
        }
        self.queue.push_back(to);
        if options.seed == Some(crate::Seed::SceneSkipsUnread) {
            observed.unread = None;
        }
        let state = Seen { path, observed, writes, occluded, deadline };
        // Its cells spend the walk's budget, so they run here, in the order of the walk.
        if let Some(reached) = reached {
            let sends = |name: &str| released.sends(name);
            self.kept.check(&state, sends, reached, world, ctx, options, to as u64 + 1);
        }
        self.states.push(state);
        kept_meta.push((url_live, released));
    }

    fn finish<A: crate::Answers + ?Sized>(
        mut self,
        roots: &[String],
        world: &World<A>,
        ctx: &Context<'_>,
        options: &Options,
        start: Instant,
    ) -> Walk {
        if options.seed == Some(crate::Seed::CutClaimsWhole) {
            self.cut = 0;
        }
        let deepest = self.states.iter().map(|s| depth(&s.path)).max().unwrap_or(0);
        let mut walked = Walked {
            roots: roots.to_vec(),
            depth: options.depth,
            budget: options.budget,
            states: self.states.len() as u64,
            deepest,
            events: self.events,
            cut: self.cut,
            merge: options.merge,
            exact_degraded: self.exact_degraded.into_iter().collect(),
            varied: vec![
                "a press on each control that takes one".into(),
                "a scroll to the end of each list and scroll view".into(),
                "Back".into(),
                "each declared route's URL, opened from launch".into(),
            ],
            fixed: world.fixed(),
            elapsed_ms: start.elapsed().as_millis() as u64,
        };
        let mut orbit_scope = None;
        if options.merge == Merge::ExactState {
            walked.fixed.push(
                "process statics fixed across walk; read-only door journal (`Interim.turns`) excluded"
                    .into(),
            );
            if let Some(sym) = ctx.symmetry.as_ref().filter(|s| s.report.eligible()) {
                let k = self.orbit_max_k.values().copied().max().unwrap_or(0);
                let entities = sym
                    .report
                    .entities
                    .iter()
                    .map(|e| format!("Id<{e}>"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let scope = format!(
                    "bounded; symmetric in {entities} up to k={k}, <= {} stored ids; assumes runner equivariance under Id<T> renaming",
                    self.orbit_max_stored
                );
                walked.fixed.push(scope.clone());
                orbit_scope = Some(scope);
            }
        }
        if !ctx.plan.timers.is_empty() {
            walked.fixed.retain(|what| what != "time");
            walked.fixed.push("the clock moves only to the next deadline".into());
            walked.varied.push("advance to the next engine deadline for declared timers".into());
        }
        let scene_limits = self
            .states
            .iter()
            .filter_map(|s| s.observed.unread.as_deref())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|why| format!("unread scene part: {why}"))
            .collect();
        Walk {
            states: self.states,
            arrivals: self.arrivals,
            refused: self.refused,
            panicked: self.panicked,
            declined: self.declined,
            walked,
            scene_limits,
            orbit_scope,
            urls: self.urls,
            requests: self.requests,
            kept: self.kept,
            results: self.results,
            #[cfg(test)]
            timer_steps: self.timer_steps,
        }
    }
}

fn orbit_state_for(writes: &BTreeMap<String, String>, sym: &SymmetryContext) -> OrbitState {
    let mut slots = Vec::new();
    for (name, val) in writes {
        let short = name.rsplit('.').next().unwrap_or(name.as_str());
        if let Some(entity) = sym.id_slots.get(short).or_else(|| sym.id_slots.get(name)) {
            slots.push(OrbitValue::Id { entity: entity.clone(), spelling: val.clone() });
        } else {
            slots.push(OrbitValue::Plain(exact_plan::Value::from(val.as_str())));
        }
    }
    OrbitState { slots, url_params: vec![], requests: vec![], world_events: vec![] }
}

/// Inputs after the open; the root is depth 0.
fn depth(path: &[Input]) -> u32 {
    path.len() as u32 - 1
}

/// Walk from each root within `options`' bound.
pub fn walk<E, M, A>(
    make: &M,
    world: &mut World<A>,
    roots: &[String],
    ctx: &Context<'_>,
    options: &Options,
) -> Result<Walk, String>
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let start = Instant::now();
    let make = &|| {
        options.wanted()?;
        make()
    };
    let mut found = Found::default();
    let allow_refused = options.merge == Merge::ExactState;
    for url in roots {
        let path = vec![Input::Open(url.clone())];
        match found.run(make, world, path, ctx, false)? {
            Some(Ok(reached)) => found.visit(reached, None, (make, world, ctx), options),
            Some(Err(why)) => found.refused.push((url.clone(), why)),
            None => {}
        }
    }
    while let Some(at) = found.queue.pop_front() {
        if depth(&found.states[at].path) >= options.depth {
            continue;
        }
        let state = &found.states[at];
        let presses = state.observed.presses.iter().map(|&n| Input::Press(n));
        let scrolls = state.observed.scrolls.iter().map(|&n| Input::Scroll(n));
        let timer = if options.seed == Some(crate::Seed::TimerSkipsDeadline) {
            None
        } else {
            state.deadline.map(|d| Input::Timer((d.at_ms - d.now_ms).max(0.)))
        };
        #[cfg(test)]
        let duplicate =
            timer.clone().filter(|_| options.seed == Some(crate::Seed::TimerExtraInput));
        #[cfg(not(test))]
        let duplicate = None;
        let offered = presses.chain(scrolls).chain([Input::Back]).chain(timer).chain(duplicate);
        for input in offered.collect::<Vec<_>>() {
            found.events += 1;
            #[cfg(test)]
            if matches!(input, Input::Timer(_)) {
                found.timer_steps += 1;
            }
            let mut path = found.states[at].path.clone();
            path.push(input);
            // Under ExactState, a refused non-open input is visited so non-atomic refusals
            // explore suffix inputs while atomic refusals merge cleanly into their parent.
            match found.run(make, world, path.clone(), ctx, allow_refused)? {
                Some(Ok(reached)) => found.visit(reached, Some(at), (make, world, ctx), options),
                Some(Err(why)) => found.declined.push((path, why)),
                None => {}
            }
        }
    }
    Ok(found.finish(roots, world, ctx, options, start))
}

pub(crate) fn worker_stack_size() -> usize {
    std::env::var("RUST_MIN_STACK")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(64 * 1024 * 1024)
        .max(16 * 1024 * 1024)
}

fn panic_message(panic: Box<dyn std::any::Any + Send>) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "a panic without a message".into())
}

fn par_map<T, R, S, F, Init>(
    worlds: &mut [World<dyn crate::Answers + Send>],
    items: &[T],
    init_worker: &Init,
    f: F,
) -> Result<Vec<R>, String>
where
    T: Sync,
    R: Send,
    Init: Fn() -> S + Sync,
    F: Fn(&T, &mut World<dyn crate::Answers + Send>, &S) -> Result<R, String> + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if worlds.len() <= 1 || items.len() == 1 {
        let state = init_worker();
        return items.iter().map(|item| f(item, &mut worlds[0], &state)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let first_err = std::sync::atomic::AtomicUsize::new(usize::MAX);
    let n = items.len();
    let n_workers = worlds.len().min(n);
    let stack = worker_stack_size();
    let f_ref = &f;
    let next_ref = &next;
    let first_err_ref = &first_err;
    let mut per_worker: Vec<Result<Vec<(usize, R)>, (usize, String)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(n_workers);
        for (wi, world) in worlds[..n_workers].iter_mut().enumerate() {
            let handle = std::thread::Builder::new()
                .name(format!("exact-verify-{wi}"))
                .stack_size(stack)
                .spawn_scoped(s, move || {
                    let state = init_worker();
                    let mut local = Vec::new();
                    loop {
                        let i = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n || i >= first_err_ref.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        match f_ref(&items[i], world, &state) {
                            Ok(val) => local.push((i, val)),
                            Err(err) => {
                                first_err_ref.fetch_min(i, std::sync::atomic::Ordering::AcqRel);
                                return Err((i, err));
                            }
                        }
                    }
                    Ok(local)
                })
                .expect("spawn exact-verify worker");
            handles.push(handle);
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| Err((usize::MAX, "verify worker panicked".into())))
            })
            .collect()
    });
    let mut earliest_err: Option<(usize, String)> = None;
    let mut slots: Vec<Option<R>> = (0..n).map(|_| None).collect();
    for chunk in per_worker.drain(..) {
        match chunk {
            Ok(pairs) => {
                if earliest_err.is_none() {
                    for (i, val) in pairs {
                        slots[i] = Some(val);
                    }
                }
            }
            Err((idx, msg)) => {
                if earliest_err.as_ref().is_none_or(|(best, _)| idx < *best) {
                    earliest_err = Some((idx, msg));
                }
            }
        }
    }
    if let Some((_, msg)) = earliest_err {
        return Err(msg);
    }
    Ok(slots.into_iter().map(|v| v.expect("all items processed")).collect())
}

fn run_path_summary<E, M, A>(
    make: &M,
    world: &mut World<A>,
    path: &[Input],
    ctx: &Context<'_>,
    options: &Options,
    allow_refused: bool,
) -> Result<PathOutcome, String>
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let named = crate::facts::joined(path);
    if let Some(message) = ctx.journal.panicked(&named) {
        return Ok(PathOutcome::Panicked(message.clone()));
    }
    let ran = catch_unwind(AssertUnwindSafe(|| run(make, world, path, ctx, allow_refused)));
    match ran {
        Ok(Ok(Ok(fork))) => {
            let deadline = if ctx.plan.timers.is_empty() {
                None
            } else {
                fork.engine.read_engine().deadline()
            };
            let canonical = (options.merge == Merge::ExactState).then(|| {
                let force_collision = options.seed == Some(crate::Seed::ExactForceHashCollision);
                CanonicalState::from_core(
                    fork.engine.read_engine().canonical(canonical_options(options.seed)),
                    world.state_key().as_deref(),
                    force_collision,
                )
            });
            let released = crate::world::ReleasedSummary::from_released::<E>(&fork.released);
            let url_live =
                ctx.urls.live_info(&fork.engine, fork.shown.as_ref().is_ok_and(|s| s.draws()));
            Ok(PathOutcome::Reached(Box::new(ForkSummary {
                observed: fork.observed,
                writes: fork.writes,
                actions: fork.actions,
                shown: fork.shown,
                deadline,
                canonical,
                released,
                url_live,
                declined_last: fork.declined_last,
            })))
        }
        Ok(Ok(Err(why))) => Ok(PathOutcome::Refused(why)),
        Ok(Err(err)) => Err(err),
        Err(panic) => {
            let message = panic.downcast_ref::<String>().cloned();
            let message = message.or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()));
            Ok(PathOutcome::Panicked(message.unwrap_or_else(|| "a panic without a message".into())))
        }
    }
}

/// Deterministic multi-core walk over `worlds`: parallelizes roots, BFS frontier waves
/// (in bounded chunks to keep peak memory small), and all per-kept-state probes (`urls`,
/// `requests`/`call_failures`, `results`/`call_ordering`), reducing every result in exact
/// sequential order so the receipt matches a single-threaded walk.
pub fn walk_parallel<E, F, M>(
    make_worker: &F,
    worlds: &mut [World<dyn crate::Answers + Send>],
    roots: &[String],
    ctx: &Context<'_>,
    options: &Options,
) -> Result<Walk, String>
where
    E: Carries + Provenance,
    F: Fn() -> M + Sync,
    M: Fn() -> Result<E, String>,
{
    let main_make_raw = make_worker();
    if worlds.len() <= 1 || ctx.journal.is_active() {
        return walk(&main_make_raw, &mut worlds[0], roots, ctx, options);
    }
    let start = Instant::now();
    let main_make = &|| {
        options.wanted()?;
        main_make_raw()
    };
    let init_worker = || {
        let local = make_worker();
        move || {
            options.wanted()?;
            local()
        }
    };
    let mut found = Found::default();
    let allow_refused = options.merge == Merge::ExactState;
    let mut kept_meta: Vec<(urls::LiveInfo, crate::world::ReleasedSummary)> = Vec::new();
    let keeper = (!ctx.plan.kept_mutations.is_empty()).then(main_make).transpose()?;
    let reached = keeper.as_ref().map(|engine| engine.read_engine());

    // Stage 1: Roots in parallel, visited in exact original root order.
    let root_paths: Vec<Vec<Input>> = roots.iter().map(|u| vec![Input::Open(u.clone())]).collect();
    let root_outcomes = par_map(worlds, &root_paths, &init_worker, |path, w, make| {
        run_path_summary(make, w, path, ctx, options, false)
    })?;
    for (url, (path, outcome)) in roots.iter().zip(root_paths.into_iter().zip(root_outcomes)) {
        match outcome {
            PathOutcome::Reached(summary) => {
                found.visit_summary(
                    path,
                    *summary,
                    None,
                    (main_make, &mut worlds[0], ctx),
                    options,
                    reached,
                    &mut kept_meta,
                );
            }
            PathOutcome::Refused(why) => found.refused.push((url.clone(), why)),
            PathOutcome::Panicked(msg) => found.panicked.push((path, msg)),
        }
    }

    // Stage 2: BFS frontier waves in parallel, processed in bounded chunks so discarded
    // snapshots are freed promptly while preserving exact sequential (parent, input) order.
    let wave_chunk = (worlds.len() * 16).max(64);
    while !found.queue.is_empty() {
        let wave_states: Vec<usize> = found.queue.drain(..).collect();
        let mut wave_tasks: Vec<(usize, Vec<Input>)> = Vec::new();
        for at in wave_states {
            if depth(&found.states[at].path) >= options.depth {
                continue;
            }
            let state = &found.states[at];
            let presses = state.observed.presses.iter().map(|&n| Input::Press(n));
            let scrolls = state.observed.scrolls.iter().map(|&n| Input::Scroll(n));
            let timer = if options.seed == Some(crate::Seed::TimerSkipsDeadline) {
                None
            } else {
                state.deadline.map(|d| Input::Timer((d.at_ms - d.now_ms).max(0.)))
            };
            #[cfg(test)]
            let duplicate =
                timer.clone().filter(|_| options.seed == Some(crate::Seed::TimerExtraInput));
            #[cfg(not(test))]
            let duplicate = None;
            let offered = presses.chain(scrolls).chain([Input::Back]).chain(timer).chain(duplicate);
            for input in offered {
                found.events += 1;
                #[cfg(test)]
                if matches!(input, Input::Timer(_)) {
                    found.timer_steps += 1;
                }
                let mut path = state.path.clone();
                path.push(input);
                wave_tasks.push((at, path));
            }
        }
        if wave_tasks.is_empty() {
            break;
        }
        let mut iter = wave_tasks.into_iter();
        loop {
            let chunk: Vec<(usize, Vec<Input>)> = iter.by_ref().take(wave_chunk).collect();
            if chunk.is_empty() {
                break;
            }
            let outcomes = par_map(worlds, &chunk, &init_worker, |(_, path), w, make| {
                run_path_summary(make, w, path, ctx, options, allow_refused)
            })?;
            for ((at, path), outcome) in chunk.into_iter().zip(outcomes) {
                match outcome {
                    PathOutcome::Reached(summary) => {
                        found.visit_summary(
                            path,
                            *summary,
                            Some(at),
                            (main_make, &mut worlds[0], ctx),
                            options,
                            reached,
                            &mut kept_meta,
                        );
                    }
                    PathOutcome::Refused(why) => found.declined.push((path, why)),
                    PathOutcome::Panicked(msg) => found.panicked.push((path, msg)),
                }
            }
        }
    }

    // Stage 3: All per-kept-state probes (URLs, call failures, HTTP failures, call ordering,
    // HTTP ordering) in one work-stealing batch, reduced in exact deterministic state/ticket order.
    enum ProbeJob {
        Url(usize),
        CallFailure(crate::call_failures::CallFailureJob),
        HttpFailure(requests::HttpFailureJob),
        CallOrdering(crate::call_ordering::CallOrderingJob),
        HttpOrdering(results::HttpOrderingJob),
    }
    enum ProbeOutcome {
        Url(urls::UrlOutcome),
        CallFailure(crate::call_failures::CallFailureOutcome),
        HttpFailure(requests::HttpFailureOutcome),
        CallOrdering(crate::call_ordering::CallOrderingOutcome),
        HttpOrdering(results::HttpOrderingOutcome),
    }
    found.requests.set_seed(options.seed);
    let mut jobs: Vec<ProbeJob> = Vec::new();
    for (state_idx, (_, released)) in kept_meta.iter().enumerate() {
        jobs.push(ProbeJob::Url(state_idx));
        let mut cf = Vec::new();
        found.requests.app.plan_jobs(state_idx, &released.calls, ctx, options.seed, &mut cf);
        jobs.extend(cf.into_iter().map(ProbeJob::CallFailure));
        let mut hf = Vec::new();
        found.requests.plan_http_jobs(state_idx, released, ctx, options.seed, &mut hf);
        jobs.extend(hf.into_iter().map(ProbeJob::HttpFailure));
        let mut co = Vec::new();
        found.results.app.plan_jobs(state_idx, &found.states[state_idx], &released.calls, &mut co);
        jobs.extend(co.into_iter().map(ProbeJob::CallOrdering));
        let mut ho = Vec::new();
        found.results.plan_http_jobs(state_idx, &found.states[state_idx], released, &mut ho);
        jobs.extend(ho.into_iter().map(ProbeJob::HttpOrdering));
    }
    let states_ref = &found.states;
    let kept_ref = &kept_meta;
    let probe_outcomes =
        par_map(worlds, &jobs, &init_worker, |job, w, make| {
            options.wanted()?;
            Ok(match job {
                ProbeJob::Url(idx) => ProbeOutcome::Url(urls::check_live(
                    &kept_ref[*idx].0,
                    &states_ref[*idx],
                    make,
                    w,
                    ctx,
                    options.seed,
                )),
                ProbeJob::CallFailure(j) => ProbeOutcome::CallFailure(
                    crate::call_failures::run_job(j, states_ref, make, w, ctx, options.seed),
                ),
                ProbeJob::HttpFailure(j) => ProbeOutcome::HttpFailure(requests::run_http_job(
                    j,
                    states_ref,
                    make,
                    w,
                    ctx,
                    options.seed,
                )),
                ProbeJob::CallOrdering(j) => ProbeOutcome::CallOrdering(
                    crate::call_ordering::run_job(j, states_ref, make, w, ctx, options),
                ),
                ProbeJob::HttpOrdering(j) => ProbeOutcome::HttpOrdering(results::run_http_job(
                    j, states_ref, make, w, ctx, options,
                )),
            })
        })?;
    for outcome in probe_outcomes {
        match outcome {
            ProbeOutcome::Url(o) => found.urls.apply(o),
            ProbeOutcome::CallFailure(o) => found.requests.app.apply(o),
            ProbeOutcome::HttpFailure(o) => found.requests.apply_http(o),
            ProbeOutcome::CallOrdering(o) => found.results.app.apply(o),
            ProbeOutcome::HttpOrdering(o) => found.results.apply_http(o),
        }
    }

    // Merge worker world summaries (unanswered sources, kept replies) into worlds[0].
    let (first, rest) = worlds.split_first_mut().expect("at least one worker world");
    for w in rest {
        let taken = std::mem::take(w);
        first.merge_from(taken);
    }
    Ok(found.finish(roots, first, ctx, options, start))
}

/// Build a fresh engine and replay `path`: the state it reaches, or why its last input
/// reached none (a refused open, or an input the engine did not accept). An earlier input
/// that is not accepted is an error: its path was accepted when the walk found it.
fn run<E, M, A>(
    make: &M,
    world: &mut World<A>,
    path: &[Input],
    ctx: &Context<'_>,
    allow_refused: bool,
) -> Result<Result<Fork<E>, String>, String>
where
    E: Carries + Provenance,
    M: Fn() -> Result<E, String>,
    A: crate::Answers + ?Sized,
{
    let mut engine = make()?;
    let (released, declined_last) = match drive_calls_inner(
        &mut engine,
        world,
        path,
        CallReleases::default(),
        allow_refused,
    )? {
        Ok(done) => done,
        Err(why) => return Ok(Err(why)),
    };
    let _ = engine.resize(exact_engine_api::DEFAULT_VIEWPORT);
    let (observed, writes, actions, shown) =
        observe_core(&mut engine, released.key(), world.state_key().as_deref(), ctx)?;
    Ok(Ok(Fork { observed, writes, actions, shown, engine, released, declined_last }))
}

pub fn observe<E>(engine: &mut E, work: key::Work, ctx: &Context<'_>) -> Result<Observed, String>
where
    E: Engine + Provenance,
{
    observe_core(engine, work, None, ctx).map(|(obs, ..)| obs)
}

fn observe_core<E>(
    engine: &mut E,
    work: key::Work,
    provider: Option<&[u8]>,
    ctx: &Context<'_>,
) -> Result<(Observed, BTreeMap<String, String>, Actions, Result<key::Snapshot, String>), String>
where
    E: Engine + Provenance,
{
    let shown = ctx.schema.read(engine.read_engine());
    let turns = engine.turns(0);
    let actions = turns
        .last()
        .and_then(|t| engine.detail(t.index))
        .map(|d| [d.handler, d.change_handler])
        .unwrap_or_default();
    let mut writes = BTreeMap::new();
    let mut pairs = Vec::new();
    for t in turns {
        for w in t.writes {
            writes.insert(w.slot.clone(), w.value.clone());
            pairs.push((w.slot, w.value));
        }
    }
    let observed = key::observe(
        engine.url(),
        shown.as_ref(),
        pairs.into_iter(),
        work,
        provider,
        ctx.router,
        engine.read_engine().scrollable(),
    )?;
    Ok((observed, writes, actions, shown))
}

pub(crate) fn observe_full<E>(
    engine: &mut E,
    work: key::Work,
    provider: Option<&[u8]>,
    ctx: &Context<'_>,
) -> Result<(Observed, BTreeMap<String, String>, Actions, Vec<OccludedControl>), String>
where
    E: Engine + Provenance,
{
    let (observed, writes, actions, _shown) = observe_core(engine, work, provider, ctx)?;
    Ok((observed, writes, actions, vec![]))
}

pub fn drive<E, A>(
    engine: &mut E,
    world: &mut World<A>,
    path: &[Input],
) -> Result<Result<Released<E::Capability>, String>, String>
where
    E: Carries + Provenance,
    A: crate::Answers + ?Sized,
{
    drive_calls(engine, world, path, CallReleases::default())
}

pub fn drive_calls<E, A>(
    engine: &mut E,
    world: &mut World<A>,
    path: &[Input],
    calls: CallReleases<E::Capability>,
) -> Result<Result<Released<E::Capability>, String>, String>
where
    E: Carries + Provenance,
    A: crate::Answers + ?Sized,
{
    Ok(drive_calls_inner(engine, world, path, calls, false)?.map(|(work, _)| work))
}

fn drive_calls_inner<E, A>(
    engine: &mut E,
    world: &mut World<A>,
    path: &[Input],
    calls: CallReleases<E::Capability>,
    allow_refused: bool,
) -> Result<Result<(Released<E::Capability>, Option<String>), String>, String>
where
    E: Carries + Provenance,
    A: crate::Answers + ?Sized,
{
    world.reset();
    let mut work = Released::default();
    work.calls = calls;
    let mut next_turn = 0;
    let mut declined_last = None;
    for (i, input) in path.iter().enumerate() {
        let verdict = match input {
            Input::Open(url) => match engine.open(url) {
                Ok(_) => Verdict::Accepted,
                Err(r) => return Ok(Err(format!("{}: {}", r.detail, r.fix))),
            },
            other => post(engine, other.event().ok_or("an open after launch")?),
        };
        let turns = engine.turns(next_turn);
        let turn = turns.first().map(|t| (t.index, t.verdict));
        next_turn += turns.len() as u64;
        let turned = turn.map(|t| t.1);
        work.latest.clear();
        work.calls.latest.clear();
        world.settle(engine, &mut work)?;
        if i + 1 < path.len() {
            next_turn += engine.turns(next_turn).len() as u64;
        }
        if verdict != Verdict::Accepted || turned != Some(Verdict::Accepted) {
            let refusal = turn.and_then(|(index, _)| engine.detail(index)?.refusal);
            let why = refusal
                .map_or(format!("{verdict:?}, turn {turned:?}"), |r| format!("{turned:?}, {r}"));
            let why = format!("`{input}` was not accepted: {why}");
            if allow_refused && !matches!(input, Input::Open(_)) {
                if i + 1 == path.len() {
                    declined_last = Some(why);
                }
                continue;
            }
            match i + 1 == path.len() {
                true => return Ok(Err(why)),
                false => return Err(format!("the replay diverged: {why}")),
            }
        }
    }
    Ok(Ok((work, declined_last)))
}

pub fn post<E: Engine>(engine: &mut E, event: Event) -> Verdict {
    match engine.post(event) {
        Verdict::Queued => engine.run(),
        refused => refused,
    }
}

#[cfg(test)]
#[path = "walk_tests.rs"]
mod tests;
