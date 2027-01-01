use super::*;
use crate::{replay, Seed};
use exact_core_engine::{Compiled, CoreEngine};

fn timer_law(seed: Option<Seed>) -> Result<(), String> {
    let dir = replay::Dir(replay::fresh()?);
    let app = dir.0.join("app.contract");
    std::fs::write(&app, "component Ticks\n  state count = 0\n  action tick\n    count = count + 1\n  task ticker mount\n    every(10, tick)\n  view\n    text `${count}`\n")
        .map_err(|e| e.to_string())?;
    let compiled = Compiled::new(&app)?;
    let plan = compiled.plan();
    let projection = urls::Projection::new(plan)?;
    let journal = Journal::default();
    let context = Context::new("", &journal, &projection, plan);
    let make = || CoreEngine::compiled(&compiled, crate::SESSION);
    let mut errors = vec![];
    for budget in [1, 8] {
        let options = Options { depth: 16, budget, seed, ..Options::default() };
        let start = Instant::now();
        let walked = walk(&make, &mut World::new(None), &["/".into()], &context, &options)?;
        let states = walked.walked.states;
        let steps = walked.timer_steps;
        println!("{states} reached states, {steps} due inputs in {:?}", start.elapsed());
        if states != budget || steps != states {
            errors.push(format!(
                "{states} reached states, {steps} due inputs, expected {budget} each"
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[test]
fn one_due_input_is_offered_for_each_eligible_state() {
    timer_law(None).unwrap();
}

#[test]
fn seeded_extra_timer_input_is_refused_at_both_sizes() {
    assert_eq!(
        timer_law(Some(Seed::TimerExtraInput)).unwrap_err(),
        "1 reached states, 2 due inputs, expected 1 each; 8 reached states, 16 due inputs, expected 8 each"
    );
}

struct StatefulDouble {
    stage: u8,
}

impl crate::world::Answers for StatefulDouble {
    fn answer(&mut self, source: &str, _args: &[u8]) -> exact_engine_api::Reply {
        assert_eq!(source, "check");
        self.stage = self.stage.saturating_add(1);
        let label = if self.stage >= 3 { "settled" } else { "pending" };
        exact_engine_api::Reply::Called(Ok(exact_plan::Value::record(vec![
            exact_plan::Value::str(label),
        ])
        .to_bytes()))
    }

    fn stateful(&self, source: &str) -> bool {
        source == "check"
    }

    fn state_key(&self) -> Option<Vec<u8>> {
        Some(vec![self.stage])
    }

    fn reset(&mut self) {
        self.stage = 0;
    }
}

fn stateful_provider_law(cache_stateful: bool, omit_state_key: bool) -> Result<(), String> {
    let dir = replay::Dir(replay::fresh()?);
    let app = dir.0.join("app.contract");
    std::fs::write(
        &app,
        "type Status = {\n  label: string,\n}\n\ncomponent Probe:\n  mutation status as shape Status\n  derive shown = match status { case some(s) => s.label, case none => \"idle\" }\n  action step:\n    send status = check()\n  view:\n    column:\n      text shown\n      button \"Step\" press=step\n",
    )
    .map_err(|e| e.to_string())?;
    let compiled = Compiled::new(&app)?;
    let plan = compiled.plan();
    let projection = urls::Projection::new(plan)?;
    let journal = Journal::default();
    let context = Context::new("", &journal, &projection, plan);
    let make = || CoreEngine::compiled(&compiled, crate::SESSION);
    let mut world = World::new(Some(Box::new(StatefulDouble { stage: 0 })));
    world.seed_cache_stateful = cache_stateful;
    world.seed_omit_state_key = omit_state_key;
    let options = Options { depth: 4, budget: 16, merge: Merge::Key, ..Options::default() };
    let walked = walk(&make, &mut world, &["/".into()], &context, &options)?;
    // Stages 0 (idle), 1 (pending), 2 (pending with distinct provider state), 3 (settled).
    let keys: BTreeSet<_> = walked.states.iter().map(|s| s.observed.key).collect();
    if walked.states.len() < 4 || keys.len() < 4 {
        return Err(format!(
            "stateful provider collapsed equal-UI states: visited {} distinct states, expected at least 4",
            walked.states.len()
        ));
    }
    let settled = walked.states.iter().any(|s| {
        let mut engine = make().unwrap();
        let Ok(Ok(_)) = drive(&mut engine, &mut world, &s.path) else { return false };
        engine.turns(0).into_iter().flat_map(|t| t.writes).any(|w| w.value.contains("settled"))
    });
    if !settled {
        return Err("stateful provider never reached settled state after 3 calls".into());
    }
    Ok(())
}

#[test]
fn stateful_provider_bypasses_argument_cache_and_splits_state_key() {
    stateful_provider_law(false, false).unwrap();
}

#[test]
fn seeded_stateful_provider_cache_or_key_collapse_hides_settled_state() {
    let cached = stateful_provider_law(true, false).unwrap_err();
    assert!(
        cached.contains("never reached settled") || cached.contains("collapsed"),
        "unexpected cache-seed error: {cached}"
    );
    let collapsed = stateful_provider_law(false, true).unwrap_err();
    assert!(collapsed.contains("collapsed"), "unexpected key-collapse-seed error: {collapsed}");
}

/// The third engine the walk asks for cancels it, and it builds no fourth.
#[test]
fn a_cancelled_walk_builds_no_other_engine() {
    let dir = replay::Dir(replay::fresh().unwrap());
    let app = dir.0.join("app.contract");
    std::fs::write(&app, "component Count:\n  state count = 0\n  action add:\n    count = count + 1\n  view:\n    button `Add ${count}` press=add\n").unwrap();
    let compiled = Compiled::new(&app).unwrap();
    let projection = urls::Projection::new(compiled.plan()).unwrap();
    let journal = Journal::default();
    let context = Context::new("", &journal, &projection, compiled.plan());
    let options = Options::default();
    let built = std::cell::Cell::new(0);
    let make = || {
        built.set(built.get() + 1);
        options.cancelled.store(built.get() == 3, std::sync::atomic::Ordering::Relaxed);
        CoreEngine::compiled(&compiled, crate::SESSION)
    };
    let ended = walk(&make, &mut World::new(None), &["/".into()], &context, &options);
    assert_eq!(ended.err().as_deref(), Some("the walk was cancelled"));
    assert_eq!(built.get(), 3);
}

#[test]
fn after_checks_only_its_components_action() {
    let dir = replay::Dir(replay::fresh().unwrap());
    let source = r#"component App:
  state n = 0
  action flip:
    n = n + 2
  after "flip" "the app adds two":
    expect n == old(n) + 2
  view:
    column:
      Child(step=1)
      button "App" testId="app" press=flip
component Child(step: number):
  state n = 0
  action flip:
    n = n + step
  after "flip" "a child adds one":
    expect n == old(n) + 1
  view:
    button "Child" testId="child" press=flip
"#;
    let twice = source.replace("Child(step=1)", "Child(step=1)\n      Child(step=1)");
    let wrong_child = source.replace("Child(step=1)", "Child(step=3)");
    let wrong_app = source.replace("n + 2\n  after", "n + 1\n  after");
    for (source, expected) in [
        (source, ["held", "held"]),
        (&wrong_child, ["held", "false"]),
        (&wrong_app, ["false", "held"]),
        (&twice, ["held", "unknown"]),
    ] {
        std::fs::write(dir.0.join("app.contract"), source).unwrap();
        let receipt = crate::verify(
            &dir.0,
            &Options { depth: 2, ..Options::default() },
            exact_session::built_carrier(),
            None,
        )
        .unwrap();
        let verdicts: Vec<_> = receipt.properties().iter().map(|p| p.verdict()).collect();
        assert_eq!(verdicts, expected, "{:?}", receipt.properties());
        if source == twice {
            assert!(receipt.properties()[1].detail().contains("`a child adds one`"));
        }
    }
}

#[test]
fn a_property_reads_only_its_components_state() {
    let dir = replay::Dir(replay::fresh().unwrap());
    let source = r#"component App:
  state on = false
  action toggle:
    on = !on
  always "app never on":
    expect !on
  view:
    column:
      Child()
      button "Toggle parent" testId="parent" press=toggle
component Child:
  state on = false
  action flip:
    on = !on
  always "child never on":
    expect !on
  view:
    button "Toggle child" testId="child" press=flip
"#;
    for (action, expected) in [("toggle", ["held", "false"]), ("flip", ["false", "held"])] {
        let app = source.replace(
            &format!("action {action}:\n    on = !on"),
            &format!("action {action}:\n    on = false"),
        );
        std::fs::write(dir.0.join("app.contract"), app).unwrap();
        let receipt = crate::verify(
            &dir.0,
            &Options { depth: 2, ..Options::default() },
            exact_session::built_carrier(),
            None,
        )
        .unwrap();
        let verdicts: Vec<_> = receipt.properties().iter().map(|p| p.verdict()).collect();
        assert_eq!(verdicts, expected, "{:?}", receipt.properties());
    }
}

/// A multi-worker parallel walk produces the exact same states, paths, keys, counts and
/// arrivals as a serial walk under both `Merge::Key` and `Merge::ExactState`.
#[test]
fn parallel_walk_matches_serial_walk() {
    let dir = replay::Dir(replay::fresh().unwrap());
    let app = dir.0.join("app.contract");
    std::fs::write(
        &app,
        r#"component Counter:
  state count = 0
  state note = "start"
  action inc:
    count = count + 1
  action dec:
    count = count - 1
  action mark:
    note = `at-${count}`
  view:
    column:
      text `${count}:${note}`
      button "Inc" testId="inc" press=inc
      button "Dec" testId="dec" press=dec
      button "Mark" testId="mark" press=mark
"#,
    )
    .unwrap();
    let compiled = Compiled::new(&app).unwrap();
    let plan = compiled.plan();
    let projection = urls::Projection::new(plan).unwrap();
    let journal = Journal::default();
    let context = Context::new("", &journal, &projection, plan);
    for merge in [Merge::Key, Merge::ExactState] {
        let options = Options { depth: 3, budget: 32, merge, ..Options::default() };
        let reuse = exact_core_engine::ForkReuse::new();
        let make_serial =
            || CoreEngine::compiled_for_verification_with_reuse(&compiled, crate::SESSION, &reuse);
        let serial =
            walk(&make_serial, &mut World::new(None), &["/".into()], &context, &options).unwrap();
        let compiled_ref = &compiled;
        let make_worker = || {
            let reuse = exact_core_engine::ForkReuse::new();
            move || {
                CoreEngine::compiled_for_verification_with_reuse(
                    compiled_ref,
                    crate::SESSION,
                    &reuse,
                )
            }
        };
        let mut worlds: Vec<World<dyn crate::Answers + Send>> =
            (0..8).map(|_| World::new_send(None)).collect();
        let parallel =
            walk_parallel(&make_worker, &mut worlds, &["/".into()], &context, &options).unwrap();

        assert_eq!(parallel.walked.states, serial.walked.states, "{merge:?}");
        assert_eq!(parallel.walked.deepest, serial.walked.deepest, "{merge:?}");
        assert_eq!(parallel.walked.events, serial.walked.events, "{merge:?}");
        assert_eq!(parallel.walked.cut, serial.walked.cut, "{merge:?}");
        assert_eq!(parallel.refused, serial.refused, "{merge:?}");
        assert_eq!(parallel.declined, serial.declined, "{merge:?}");
        assert_eq!(parallel.panicked, serial.panicked, "{merge:?}");
        let s_states: Vec<_> =
            serial.states.iter().map(|s| (&s.path, s.observed.key, &s.writes)).collect();
        let p_states: Vec<_> =
            parallel.states.iter().map(|s| (&s.path, s.observed.key, &s.writes)).collect();
        assert_eq!(p_states, s_states, "{merge:?}");
    }
}

/// When multiple items fail on different worker threads, `par_map` deterministically reports
/// the lowest-index error regardless of which thread failed first.
#[test]
fn par_map_returns_lowest_index_error_deterministically() {
    let items: Vec<usize> = (0..16).collect();
    for _ in 0..10 {
        let mut worlds: Vec<World<dyn crate::Answers + Send>> =
            (0..8).map(|_| World::new_send(None)).collect();
        let err = par_map(&mut worlds, &items, &|| (), |&idx, _w, _| {
            if idx == 2 {
                std::thread::sleep(std::time::Duration::from_millis(15));
                return Err("err-2".to_owned());
            }
            if idx == 5 {
                return Err("err-5".to_owned());
            }
            Ok(idx)
        })
        .unwrap_err();
        assert_eq!(err, "err-2");
    }
}

/// Parallel verification sharing one `SharedKept` ask-once store never mixes two different
/// replies from a nondeterministic app function within a single walk run.
#[test]
fn parallel_walk_asks_nondeterministic_source_once_across_16_threads() {
    let dir = replay::Dir(replay::fresh().unwrap());
    let app = dir.0.join("app.contract");
    std::fs::write(
        &app,
        r#"type Pick = {
  tag: string,
}

component App:
  state step = 0
  state on = false
  mutation res as shape Pick
  derive label = match res { case some(v) => v.tag, case none => "idle" }
  action ask:
    send res = pick()
  action next:
    step = step + 1
  action flip:
    on = !on
  view:
    column:
      text `${label}:${step}:${on}`
      button "Ask" testId="ask" press=ask
      button "Next" testId="next" press=next
      button "Flip" testId="flip" press=flip
"#,
    )
    .unwrap();
    let compiled = Compiled::new(&app).unwrap();
    let plan = compiled.plan();
    let projection = urls::Projection::new(plan).unwrap();
    let journal = Journal::default();
    let context = Context::new("", &journal, &projection, plan);
    let options = Options { depth: 3, budget: 16, merge: Merge::Key, ..Options::default() };

    for run in 0..60usize {
        let shared = std::sync::Arc::new(crate::world::SharedKept::default());
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut worlds: Vec<World<dyn crate::Answers + Send>> = (0..16)
            .map(|wi| {
                let counter = counter.clone();
                let answer = move |_source: &str, _args: &[u8]| {
                    let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let tag = if (run + wi + n).is_multiple_of(2) { "alpha" } else { "beta" };
                    exact_engine_api::Reply::Called(Ok(exact_plan::Value::record(vec![
                        exact_plan::Value::str(tag),
                    ])
                    .to_bytes()))
                };
                World::with_shared_kept(Some(Box::new(answer)), shared.clone())
            })
            .collect();
        let compiled_ref = &compiled;
        let make_worker = || {
            let reuse = exact_core_engine::ForkReuse::new();
            move || {
                CoreEngine::compiled_for_verification_with_reuse(
                    compiled_ref,
                    crate::SESSION,
                    &reuse,
                )
            }
        };
        let walked =
            walk_parallel(&make_worker, &mut worlds, &["/".into()], &context, &options).unwrap();
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1, "run {run}");
        let mut seen_tags = BTreeSet::new();
        for s in &walked.states {
            for v in s.writes.values() {
                if v.contains("alpha") {
                    seen_tags.insert("alpha");
                }
                if v.contains("beta") {
                    seen_tags.insert("beta");
                }
            }
        }
        assert!(seen_tags.len() <= 1, "run {run} mixed tags: {seen_tags:?}");
    }
}
