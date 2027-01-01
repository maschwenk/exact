//! The walk leaves HTTP requests outstanding. It caches app replies (LLP 1172.005 E20)
//! unless the provider marks the source as stateful.
use crate::key;
use exact_engine_api::{Call, CallFailure, CallFailureKind, CapabilityInfo, Engine, Reply, Work};
use exact_engine_carrier::{Asked, Carrier, Given, Heard, Need, Nothing, SourceHost};
use exact_session::{test_driver::VERIFY_CALL_TIMEOUT, Carries, Issued, ModuleWorker};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

type KeptKey = (String, Vec<u8>, Option<String>);

enum KeptSlot {
    InFlight,
    Ready(Option<Reply>),
}

/// Synchronized single-flight ask-once answer store shared across parallel worker threads
/// so every `(source, args, target)` key is asked at most once across an entire walk run.
#[derive(Default)]
pub(crate) struct SharedKept {
    entries: Mutex<BTreeMap<KeptKey, KeptSlot>>,
    ready: Condvar,
}

impl SharedKept {
    fn get_or_insert_with(
        &self,
        key: KeptKey,
        compute: impl FnOnce() -> Option<Reply>,
    ) -> Option<Reply> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match guard.get(&key) {
                Some(KeptSlot::Ready(reply)) => return reply.clone(),
                Some(KeptSlot::InFlight) => {
                    guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                None => {
                    guard.insert(key.clone(), KeptSlot::InFlight);
                    break;
                }
            }
        }
        drop(guard);

        struct InFlightGuard<'a> {
            shared: &'a SharedKept,
            key: Option<KeptKey>,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if let Some(key) = self.key.take() {
                    let mut guard = self.shared.entries.lock().unwrap_or_else(|e| e.into_inner());
                    guard.remove(&key);
                    self.shared.ready.notify_all();
                }
            }
        }
        let mut pending = InFlightGuard { shared: self, key: Some(key) };
        let reply = compute();
        let key = pending.key.take().expect("key held until completion");
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(key, KeptSlot::Ready(reply.clone()));
        self.ready.notify_all();
        reply
    }

    fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|slot| matches!(slot, KeptSlot::Ready(_)))
            .count()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn merge_from(&self, other: &SharedKept) {
        let other_ready: Vec<(KeptKey, Option<Reply>)> = other
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|(k, v)| match v {
                KeptSlot::Ready(reply) => Some((k.clone(), reply.clone())),
                KeptSlot::InFlight => None,
            })
            .collect();
        if other_ready.is_empty() {
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for (k, v) in other_ready {
            guard.entry(k).or_insert(KeptSlot::Ready(v));
        }
    }
}

/// What answers an app call.
pub trait Answers {
    fn answer(&mut self, source: &str, args: &[u8]) -> Reply;
    /// Answer a call issued for a resource or mutation, or give nothing where the call sends
    /// an HTTP request. The walk withholds that reply as it does a Contract source's.
    fn issued(&mut self, _issued: Issued, source: &str, args: &[u8]) -> Option<Reply> {
        Some(self.answer(source, args))
    }
    /// Whether a reply can depend on the resource or mutation the call was issued for.
    fn reads_target(&self) -> bool {
        false
    }
    /// Whether `source` carries provider state whose replies depend on prior calls or
    /// external transitions (LLP 1172.008 E12). Stateful sources bypass argument-only
    /// caching in [`World`].
    fn stateful(&self, _source: &str) -> bool {
        false
    }
    /// Future-relevant provider state folded into the verifier's state key so equal
    /// visible UI with distinct provider state does not merge (LLP 1172.008 E12).
    fn state_key(&self) -> Option<Vec<u8>> {
        None
    }
    /// Reset stateful provider state before replaying a fresh fork from launch.
    fn reset(&mut self) {}
}

impl<F: FnMut(&str, &[u8]) -> Reply> Answers for F {
    fn answer(&mut self, source: &str, args: &[u8]) -> Reply {
        self(source, args)
    }
}

/// A script or compiled library answering the walk’s calls.
pub struct Module(pub ModuleWorker);

impl Answers for Module {
    fn answer(&mut self, _: &str, _: &[u8]) -> Reply {
        unreachable!("the walk issues each call for a target")
    }
    fn issued(&mut self, issued: Issued, source: &str, args: &[u8]) -> Option<Reply> {
        (self.0)(issued, source.to_owned(), args.to_vec())
    }
    fn reads_target(&self) -> bool {
        true
    }
}

/// The app's carrier process, asked one call at a time.
pub struct Process {
    carrier: Carrier,
    heard: mpsc::Receiver<Heard>,
    key: u64,
}

impl Process {
    pub fn start(command: Command) -> Result<Process, String> {
        let (tell, heard) = mpsc::channel();
        let carrier = Carrier::start(command, move |h| drop(tell.send(h)))?;
        Ok(Process { carrier, heard, key: 0 })
    }
}

/// As for a script: every store is empty and keeps no write.
fn empty(need: Need) -> Given {
    match need {
        Need::Read(_) => Given::Secrets(Default::default()),
        Need::Keep(_) => Given::Kept,
        Need::Storage(_) => Nothing.give(need),
    }
}

impl Answers for Process {
    fn answer(&mut self, source: &str, args: &[u8]) -> Reply {
        self.key += 1;
        let (key, source, args) = (self.key, source.to_string(), args.to_vec());
        let failed = |why: String| {
            let (kind, message) = (CallFailureKind::Unavailable, format!("{source}: {why}"));
            Reply::Called(Err(CallFailure::new(kind, message)))
        };
        let asked = Asked { key, source: source.clone(), args };
        if let Err(why) = self.carrier.ask(&asked) {
            return failed(why);
        }
        loop {
            match self.heard.recv_timeout(VERIFY_CALL_TIMEOUT) {
                Ok(Heard::Answered(a)) if a.key == key => return a.reply,
                Ok(Heard::Answered(_) | Heard::Woke) => continue,
                Ok(Heard::Needs(_, need)) => drop(self.carrier.give(empty(need))),
                Ok(Heard::Ended(e) | Heard::WriteFailed(e)) => return failed(e),
                Err(_) => {
                    return failed(format!("no answer within {} s", VERIFY_CALL_TIMEOUT.as_secs()))
                }
            }
        }
    }
}

pub struct World<A: ?Sized = dyn Answers> {
    /// Sources of calls left pending because nothing in this world answers them.
    pub(crate) unanswered: BTreeSet<String>,
    /// Sources that native code answers. `answers` runs only the app's own functions.
    pub(crate) module_sources: BTreeSet<String>,
    /// Answers calls that Contract makes to native code.
    pub(crate) direct: Option<exact_session::test_driver::DirectAnswers>,
    pub(crate) accounts: std::collections::HashMap<String, Reply>,
    answers: Option<Box<A>>,
    /// By source, arguments and, where the reply depends on it, target.
    kept: Arc<SharedKept>,
    #[cfg(test)]
    pub(crate) seed_cache_stateful: bool,
    #[cfg(test)]
    pub(crate) seed_omit_state_key: bool,
}

impl<A: ?Sized> Default for World<A> {
    fn default() -> Self {
        Self {
            unanswered: BTreeSet::new(),
            module_sources: BTreeSet::new(),
            direct: None,
            accounts: std::collections::HashMap::new(),
            answers: None,
            kept: Arc::default(),
            #[cfg(test)]
            seed_cache_stateful: false,
            #[cfg(test)]
            seed_omit_state_key: false,
        }
    }
}

/// Released work carried in one fork. Tickets of the last input are in release order.
pub struct Released<C> {
    pub pending: BTreeMap<u64, Work<C>>,
    pub latest: Vec<u64>,
    pub retired: BTreeMap<u64, Work<C>>,
    pub earlier: BTreeMap<u64, u64>,
    pub calls: CallReleases<C>,
    last_by_target: BTreeMap<String, u64>,
    last: Option<u64>,
}

pub struct CallReleases<C> {
    pub latest: Vec<u64>,
    pub all: BTreeMap<u64, Call<C>>,
    pub cancelled: BTreeSet<u64>,
    pub cancelled_at_release: BTreeSet<u64>,
    pub held: BTreeSet<u64>,
    /// Calls that wait for HTTP or for native code.
    withheld: BTreeSet<u64>,
    pub earlier: BTreeMap<u64, u64>,
    last_by_target: BTreeMap<String, u64>,
    stop_at: Option<u64>,
    stopped: bool,
    hold: Option<u64>,
    #[cfg(test)]
    pub answered: u64,
}

impl<C> Default for CallReleases<C> {
    fn default() -> Self {
        Self {
            latest: vec![],
            all: BTreeMap::new(),
            cancelled: BTreeSet::new(),
            cancelled_at_release: BTreeSet::new(),
            held: BTreeSet::new(),
            withheld: BTreeSet::new(),
            earlier: BTreeMap::new(),
            last_by_target: BTreeMap::new(),
            stop_at: None,
            stopped: false,
            hold: None,
            #[cfg(test)]
            answered: 0,
        }
    }
}

impl<C> CallReleases<C> {
    /// Replay with carrier answers up to the batch that releases this call.
    pub fn stop_at(ticket: u64) -> Self {
        Self { stop_at: Some(ticket), ..Self::default() }
    }

    pub fn holding(ticket: u64, earlier: Option<u64>) -> Self {
        Self { hold: earlier, ..Self::stop_at(ticket) }
    }

    fn record(&mut self, ticket: u64, call: Call<C>, sibling: Option<u64>) {
        if let Some(earlier) = self.last_by_target.insert(call.target.clone(), ticket).or(sibling) {
            self.earlier.insert(ticket, earlier);
        }
        if self.cancelled.contains(&ticket) {
            self.cancelled_at_release.insert(ticket);
        }
        self.latest.push(ticket);
        self.all.insert(ticket, call);
    }
}

/// Thread-safe metadata for one released app call (capability stripped to `CapabilityInfo`).
#[derive(Clone, Debug)]
pub(crate) struct CallMeta {
    pub target: String,
    pub source: String,
    pub args: Vec<u8>,
    pub info: CapabilityInfo,
}

impl CallMeta {
    pub(crate) fn from_call<E: Carries>(call: &Call<E::Capability>) -> Self {
        Self {
            target: call.target.clone(),
            source: call.source.clone(),
            args: call.args.clone(),
            info: E::info(&call.capability),
        }
    }

    pub(crate) fn matches<C>(&self, actual: &Call<C>) -> bool {
        self.target == actual.target && self.source == actual.source && self.args == actual.args
    }
}

/// Thread-safe metadata snapshot of [`CallReleases`] for parallel probe scheduling.
#[derive(Clone, Default)]
pub(crate) struct CallReleasesSummary {
    pub latest: Vec<u64>,
    pub all: BTreeMap<u64, CallMeta>,
    pub cancelled: BTreeSet<u64>,
    pub cancelled_at_release: BTreeSet<u64>,
    pub earlier: BTreeMap<u64, u64>,
}

/// Thread-safe metadata snapshot of [`Released`] for parallel probe scheduling.
#[derive(Clone, Default)]
pub(crate) struct ReleasedSummary {
    pub latest: Vec<u64>,
    pub pending: BTreeMap<u64, Work<CapabilityInfo>>,
    pub retired: BTreeMap<u64, Work<CapabilityInfo>>,
    pub earlier: BTreeMap<u64, u64>,
    pub calls: CallReleasesSummary,
}

impl ReleasedSummary {
    pub(crate) fn from_released<E: Carries>(r: &Released<E::Capability>) -> Self {
        let map_work = |w: &Work<E::Capability>| Work {
            capability: E::info(&w.capability),
            target: w.target.clone(),
            method: w.method.clone(),
            url: w.url.clone(),
            headers: w.headers.clone(),
            body: w.body.clone(),
            forced: w.forced,
            cacheable: w.cacheable,
        };
        Self {
            latest: r.latest.clone(),
            pending: r.pending.iter().map(|(&k, w)| (k, map_work(w))).collect(),
            retired: r.retired.iter().map(|(&k, w)| (k, map_work(w))).collect(),
            earlier: r.earlier.clone(),
            calls: CallReleasesSummary {
                latest: r.calls.latest.clone(),
                all: r.calls.all.iter().map(|(&k, c)| (k, CallMeta::from_call::<E>(c))).collect(),
                cancelled: r.calls.cancelled.clone(),
                cancelled_at_release: r.calls.cancelled_at_release.clone(),
                earlier: r.calls.earlier.clone(),
            },
        }
    }

    pub(crate) fn get(&self, ticket: u64) -> Option<&Work<CapabilityInfo>> {
        self.pending.get(&ticket).or_else(|| self.retired.get(&ticket))
    }

    /// Whether the last input released a request for `target`.
    pub(crate) fn sends(&self, target: &str) -> bool {
        self.latest.iter().any(|&t| self.get(t).is_some_and(|work| work.target == target))
    }
}

impl<C> Default for Released<C> {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            latest: vec![],
            retired: BTreeMap::new(),
            earlier: BTreeMap::new(),
            calls: CallReleases::default(),
            last_by_target: BTreeMap::new(),
            last: None,
        }
    }
}

impl<C> Released<C> {
    fn release(&mut self, ticket: u64, work: Work<C>) {
        if let Some(earlier) = self.last_by_target.insert(work.target.clone(), ticket).or(self.last)
        {
            self.earlier.insert(ticket, earlier);
        }
        self.last = Some(ticket);
        self.latest.push(ticket);
        self.pending.insert(ticket, work);
    }

    fn cancel(&mut self, ticket: u64) {
        if let Some(work) = self.pending.remove(&ticket) {
            self.retired.insert(ticket, work);
        }
    }

    pub fn get(&self, ticket: u64) -> Option<&Work<C>> {
        self.pending.get(&ticket).or_else(|| self.retired.get(&ticket))
    }

    /// Whether the last input released a request for `target`.
    pub(crate) fn sends(&self, target: &str) -> bool {
        self.latest.iter().any(|&t| self.get(t).is_some_and(|work| work.target == target))
    }

    pub fn key(&self) -> key::Work {
        let requests = self.pending.iter().map(|(&ticket, w)| {
            (ticket, (w.method.clone(), w.url.clone(), w.target.clone(), w.body.clone()))
        });
        let calls = self.calls.withheld.iter().map(|ticket| {
            let call = &self.calls.all[ticket];
            let (source, target) = (call.source.clone(), call.target.clone());
            (*ticket, ("call".to_owned(), source, target, call.args.clone()))
        });
        requests.chain(calls).collect()
    }
}

/// Rounds of calls one input may cause before the walk calls them unsettled.
const ROUNDS: usize = 64;

impl World<dyn Answers> {
    /// A world whose calls `answers` answers; with none, a call stays pending.
    pub fn new(answers: Option<Box<dyn Answers>>) -> World {
        World { answers, ..World::default() }
    }
}

impl World<dyn Answers + Send> {
    pub(crate) fn new_send(answers: Option<Box<dyn Answers + Send>>) -> Self {
        Self { answers, ..Self::default() }
    }

    pub(crate) fn with_shared_kept(
        answers: Option<Box<dyn Answers + Send>>,
        kept: Arc<SharedKept>,
    ) -> Self {
        Self { answers, kept, ..Self::default() }
    }
}

impl<A: Answers + ?Sized> World<A> {
    pub(crate) fn merge_from<B: ?Sized>(&mut self, other: World<B>) {
        self.unanswered.extend(other.unanswered);
        if !Arc::ptr_eq(&self.kept, &other.kept) {
            self.kept.merge_from(&other.kept);
        }
    }

    pub fn reset(&mut self) {
        if let Some(answers) = self.answers.as_mut() {
            answers.reset();
        }
    }

    pub fn state_key(&self) -> Option<Vec<u8>> {
        #[cfg(test)]
        if self.seed_omit_state_key {
            return None;
        }
        self.answers.as_deref().and_then(Answers::state_key)
    }

    /// Answer every call the engine released, and the calls those answers release, then
    /// take its HTTP work and cancellations.
    pub fn settle<E: Engine + Carries>(
        &mut self,
        engine: &mut E,
        work: &mut Released<E::Capability>,
    ) -> Result<(), String> {
        let mut until = None;
        loop {
            self.settle_available(engine, work)?;
            if !engine.collection_waits() {
                return Ok(());
            }
            let until =
                *until.get_or_insert_with(|| std::time::Instant::now() + Duration::from_secs(5));
            if std::time::Instant::now() >= until {
                return Err("the private store did not settle within 5 s".into());
            }
            std::thread::park_timeout(Duration::from_micros(100));
        }
    }

    pub(crate) fn settle_available<E: Engine + Carries>(
        &mut self,
        engine: &mut E,
        work: &mut Released<E::Capability>,
    ) -> Result<(), String> {
        for _ in 0..ROUNDS {
            engine.settle_collection()?;
            for w in engine.take_work() {
                let info = E::info(&w.capability);
                work.release(info.ticket, w);
            }
            let cancelled = engine.take_cancelled();
            for &ticket in &cancelled {
                work.cancel(ticket);
                work.calls.held.remove(&ticket);
                work.calls.withheld.remove(&ticket);
            }
            work.calls.cancelled.extend(cancelled);
            let calls = engine.take_calls();
            if calls.is_empty() {
                return Ok(());
            }
            work.calls.stopped |= work.calls.stop_at.is_some_and(|ticket| {
                calls.iter().any(|call| E::info(&call.capability).ticket == ticket)
            });
            let mut sibling = None;
            for call in calls {
                let ticket = E::info(&call.capability).ticket;
                if !work.calls.cancelled.contains(&ticket) {
                    if work.calls.stopped || work.calls.hold == Some(ticket) {
                        work.calls.held.insert(ticket);
                    } else {
                        match self.answer(&call, E::info(&call.capability)) {
                            Ok(Some(reply)) => {
                                engine.deliver(&call.capability, reply);
                                #[cfg(test)]
                                {
                                    work.calls.answered += 1;
                                }
                            }
                            Ok(None) | Err(_) => drop(work.calls.withheld.insert(ticket)),
                        }
                    }
                }
                work.calls.record(ticket, call, sibling);
                sibling = Some(ticket);
            }
        }
        Err(format!("the app's calls did not settle within {ROUNDS} rounds"))
    }

    /// The reply an ordering schedule delivers. A call that waits for HTTP or for native code
    /// gets a refusal, as a mutation's own request does.
    pub fn arrival<C>(&mut self, call: &Call<C>, info: CapabilityInfo) -> Reply {
        self.answer(call, info).ok().flatten().unwrap_or_else(|| {
            let why = format!("{}: the reply is withheld", call.source);
            Reply::Called(Err(CallFailure::new(CallFailureKind::Unavailable, why)))
        })
    }

    pub(crate) fn arrival_meta(&mut self, call: &CallMeta) -> Reply {
        let dummy = Call {
            capability: (),
            target: call.target.clone(),
            source: call.source.clone(),
            args: call.args.clone(),
        };
        self.arrival(&dummy, call.info.clone())
    }

    /// `None` leaves the call waiting for HTTP.
    fn answer<C>(
        &mut self,
        call: &Call<C>,
        capability: CapabilityInfo,
    ) -> Result<Option<Reply>, String> {
        #[cfg(test)]
        let cache_stateful = self.seed_cache_stateful;
        #[cfg(not(test))]
        let cache_stateful = false;
        if let Some(reply) = self.accounts.get(&call.source) {
            return Ok(Some(reply.clone()));
        }
        let direct = self.direct.as_ref().and_then(|answer| answer(&call.source, &call.args));
        if direct.is_some() {
            return Ok(direct);
        }
        let Some(answers) =
            self.answers.as_mut().filter(|_| !self.module_sources.contains(&call.source))
        else {
            self.unanswered.insert(call.source.clone());
            return Err(format!("no provider for `{}`", call.source));
        };
        let issued = Issued { capability, target: call.target.clone() };
        if !cache_stateful && answers.stateful(&call.source) {
            return Ok(answers.issued(issued, &call.source, &call.args));
        }
        let target = answers.reads_target();
        let asked = (call.source.clone(), call.args.clone(), target.then(|| call.target.clone()));
        let reply = self
            .kept
            .get_or_insert_with(asked, || answers.issued(issued, &call.source, &call.args));
        Ok(reply)
    }

    /// What the walk does not vary, as its evidence names it.
    pub fn fixed(&self) -> Vec<String> {
        let mut fixed = vec![
            "typed text".to_string(),
            "scroll positions short of an end".into(),
            "time".into(),
            "HTTP answers (none arrives)".into(),
        ];
        if !self.kept.is_empty() {
            fixed.push(format!(
                "app call answers ({} asked once of the carrier and reused)",
                self.kept.len()
            ));
        }
        fixed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn shared_kept_asks_once_and_never_mixes_answers_across_16_threads() {
        for run in 0..60u64 {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = Arc::new(SharedKept::default());
            let mut worlds: Vec<World<dyn Answers + Send>> = (0..16)
                .map(|wi| {
                    let calls = calls.clone();
                    let answer_fn = move |_source: &str, _args: &[u8]| {
                        let seq = calls.fetch_add(1, Ordering::SeqCst);
                        // Return a value that varies with every invocation if asked more than once.
                        let val = ((run as usize) ^ wi ^ (seq * 97)) as f64;
                        Reply::Called(Ok(exact_plan::Value::Number(val).to_bytes()))
                    };
                    World::with_shared_kept(Some(Box::new(answer_fn)), shared.clone())
                })
                .collect();
            let barrier = Arc::new(std::sync::Barrier::new(16));
            let observed: Vec<Option<Reply>> = std::thread::scope(|s| {
                worlds
                    .iter_mut()
                    .map(|w| {
                        let b = barrier.clone();
                        s.spawn(move || {
                            b.wait();
                            let call = Call {
                                capability: (),
                                target: "res".to_owned(),
                                source: "pick".to_owned(),
                                args: vec![1, 2, 3],
                            };
                            w.answer(
                                &call,
                                CapabilityInfo {
                                    ticket: 1,
                                    session: 1,
                                    generation: 1,
                                    owner: 1,
                                    kind: exact_engine_api::Kind::OneShot,
                                },
                            )
                            .unwrap()
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect()
            });
            assert_eq!(calls.load(Ordering::SeqCst), 1, "run {run} asked more than once");
            let first = &observed[0];
            assert!(
                observed.iter().all(|reply| reply == first),
                "run {run} observed mixed answers across threads"
            );
            assert_eq!(shared.len(), 1);
        }
    }
}
