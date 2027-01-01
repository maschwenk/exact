use super::*;
use crate::{child::Journal, urls::Projection};
use exact_core_engine::{Compiled, CoreEngine};
use std::time::Instant;

#[test]
#[ignore = "hourly: seeds the app-call restore probe"]
fn hourly_seeded_retired_app_call_landing_is_reported() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/apps/call-stale");
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path();
    exact_session::copy_app(&fixture, app).unwrap();
    let options =
        Options { depth: 1, seed: Some(Seed::ResultRedirectsRetiredCall), ..Options::default() };
    let receipt = crate::verify(app, &options, exact_session::built_carrier(), None).unwrap();
    let claim = serde_json::to_value(receipt.claim(Fact::SingleResults)).unwrap();
    assert_eq!(claim["verdict"], "unknown", "{claim}");
    let detail = claim["detail"].as_str().unwrap();
    assert!(
        detail.contains("a retired app-call reply landed after engine restore from / to /next")
            && detail.contains(r#"was Accepted; writes: item = ["old"]"#),
        "{claim}"
    );
    assert!(claim["obligation"].as_str().unwrap().contains("Contract completion step"), "{claim}");
    println!("retired app-call seed: unknown; Accepted; item = [\"old\"]");
}

fn arrivals_law(seed: Option<Seed>) -> Result<(), String> {
    let mut errors = vec![];
    for requests in [1, 8] {
        let dir = replay::Dir(replay::fresh()?);
        let app = dir.0.join("app.contract");
        let mut text = String::from("type Item = {\n  title: string,\n}\n\nsource load(id: string) -> Item:\n  url \"https://fixture.example/{id}\"\n\ncomponent Requests:\n");
        for n in 0..requests {
            text += &format!("  resource item{n} = load(\"{n}\") as shape Item else empty()\n");
        }
        text += "  view:\n    column:\n";
        for n in 0..requests {
            text += &format!("      text item{n}.title\n");
        }
        std::fs::write(&app, text).map_err(|e| e.to_string())?;
        let compiled = Compiled::new(&app)?;
        let plan = compiled.plan();
        let projection = Projection::new(plan)?;
        let journal = Journal::default();
        let context = walk::Context::new("", &journal, &projection, plan);
        let opts = Options { depth: 1, budget: 1, seed, ..Options::default() };
        let make = || CoreEngine::compiled(&compiled, crate::SESSION);
        let start = Instant::now();
        let walk = walk::walk(&make, &mut World::new(None), &["/".into()], &context, &opts)?;
        let w = &walk.results;
        let actual = (w.forks, w.late, w.duplicates, w.pairs, w.arrivals);
        let expected = (requests, requests, requests, requests - 1, 3 * requests - 1);
        println!(
            "forks, later turns, duplicates, reordered pairs, deliveries {actual:?}, {:?} elapsed",
            start.elapsed()
        );
        if actual != expected || w.violation.is_some() || w.gaps.is_some() {
            errors.push(format!("expected {expected:?}, counted {actual:?}, gap {:?}", w.gaps));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[test]
fn delivery_schedules_are_bounded_by_releases() {
    arrivals_law(None).unwrap();
}

#[test]
fn seeded_an_extra_delivery_is_refused_at_both_sizes() {
    assert_eq!(
        arrivals_law(Some(Seed::ResultExtraArrival)).unwrap_err(),
        "expected (1, 1, 1, 0, 2), counted (1, 1, 1, 0, 3), gap None; expected (8, 8, 8, 7, 23), counted (8, 8, 8, 7, 31), gap None"
    );
}

// N independent calls in one release batch, from one open. One fork and
// one zero-time turn per call, two deliveries per call and one earlier
// delivery per call after the first. No ordinary carrier deliveries in probes.
fn app_arrival_law(seed: Option<Seed>) -> Result<(), String> {
    let mut errors = vec![];
    for calls in [1, 8] {
        let dir = replay::Dir(replay::fresh()?);
        let app = dir.0.join("app.contract");
        let mut text = String::from("type Item = {\n  title: string,\n}\n\ncomponent Calls:\n");
        for n in 0..calls {
            text += &format!("  resource item{n} = load(\"{n}\") as shape Item else empty()\n");
        }
        text += "  view:\n    column:\n";
        for n in 0..calls {
            text += &format!("      text item{n}.title\n");
        }
        std::fs::write(&app, text).map_err(|e| e.to_string())?;
        let compiled = Compiled::new(&app)?;
        let plan = compiled.plan();
        let projection = Projection::new(plan)?;
        let journal = Journal::default();
        let ctx = walk::Context::new("", &journal, &projection, plan);
        let opts = Options { depth: 1, budget: 1, seed, ..Options::default() };
        let make = || CoreEngine::compiled(&compiled, crate::SESSION);
        let answer = |_: &str, _: &[u8]| {
            Reply::Called(Ok(
                exact_plan::Value::record(vec![exact_plan::Value::from("Loaded")]).to_bytes()
            ))
        };
        let start = Instant::now();
        let walked =
            walk::walk(&make, &mut World::new(Some(Box::new(answer))), &["/".into()], &ctx, &opts)?;
        let claim = walked.results.claim(
            &walked.walked,
            TestApp::new(&dir.0, &exact_session::built_carrier()),
            &ctx,
            true,
        );
        let expected = format!(
            "{calls} app-call schedules, {calls} late, {calls} duplicate, {} newer-first",
            calls - 1
        );
        let actual = walked.results.app.work;
        let counts = (calls, calls, 0, 3 * calls - 1);
        println!(
            "{calls} calls: {actual:?} (forks, opens, carrier deliveries, arrivals), {:?}",
            start.elapsed()
        );
        if claim.verdict() != "held" || !claim.to_string().contains(&expected) || actual != counts {
            errors.push(format!("expected {counts:?}; counted {actual:?}; {claim}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

#[test]
fn app_call_arrival_work_is_bounded_by_releases() {
    app_arrival_law(None).unwrap();
}

#[test]
fn seeded_an_extra_app_call_arrival_is_refused() {
    let why = app_arrival_law(Some(Seed::ResultExtraArrival)).unwrap_err();
    assert!(why.contains("expected (1, 1, 0, 2); counted (1, 1, 0, 3)"), "{why}");
    assert!(why.contains("expected (8, 8, 0, 23); counted (8, 8, 0, 31)"), "{why}");
    println!("{why}");
}

const IMPOSSIBLE: &str = "2 app-call schedules, 2 late, 2 duplicate, 0 newer-first (0 superseded), 0 restore pairs; 1 newer-first pairs cannot occur";

#[test]
fn a_press_that_needs_the_first_reply_to_show_its_control_leaves_no_pair() -> Result<(), String> {
    check_dependent_press(
        2,
        r#"if item.title == "Loaded" && page == "first":
        button "Next" press=advance"#,
        "held",
        &[IMPOSSIBLE],
    )
}

#[test]
fn a_press_that_needs_the_first_reply_to_make_its_call_leaves_no_pair() -> Result<(), String> {
    check_dependent_press(
        2,
        r#"if page == "first":
        button "Next" press=advance"#,
        "held",
        &[IMPOSSIBLE],
    )
}

#[test]
fn a_control_that_the_first_reply_remounts_is_pressed_before_it() -> Result<(), String> {
    check_dependent_press(
        2,
        r#"if page == "first":
        for title in [item.title] key=title
          button "Next" press=skip"#,
        "held",
        &["3 app-call schedules, 3 late, 3 duplicate, 1 newer-first (1 superseded)"],
    )
}

#[test]
fn another_control_can_make_the_second_call_before_the_first_reply() -> Result<(), String> {
    check_dependent_press(
        2,
        r#"if item.title == "Loaded" && page == "first":
        button "Next" press=skip
      if item.title == "":
        button "Skip" press=skip"#,
        "held",
        &["3 app-call schedules, 3 late, 3 duplicate, 1 newer-first (1 superseded)"],
    )
}

#[test]
fn a_press_before_the_last_can_depend_on_the_first_reply() -> Result<(), String> {
    check_dependent_press(
        3,
        r#"if item.title == "Loaded" && !ready:
        button "Reveal" press=reveal
      if ready && page == "first":
        button "Next" press=advance"#,
        "unknown",
        &[
            "while holding ticket 1: the replay diverged",
            "2 app-call schedules, 2 late, 2 duplicate, 0 newer-first",
            "unresolved newer-first pairs by target: item (1)",
        ],
    )
}

#[test]
fn an_input_between_the_calls_that_needs_the_first_reply_keeps_the_ordering_gap(
) -> Result<(), String> {
    check_dependent_press(
        3,
        r#"if !ready:
        button "Prepare" press=prepare
      if ready && page == "first":
        button "Next" press=skip"#,
        "unknown",
        &["while holding ticket 1: ", "unresolved newer-first pairs by target: item (1)"],
    )
}

/// The press that makes the second call fails or makes no call while the first reply is held.
fn check_dependent_press(
    depth: u32,
    controls: &str,
    verdict: &str,
    coverage: &[&str],
) -> Result<(), String> {
    let dir = replay::Dir(replay::fresh()?);
    let app = dir.0.join("app.contract");
    std::fs::write(
        &app,
        r#"type Item = {
  title: string,
}

component Catalog:
  state page = "first"
  resource item = load(page) as shape Item else empty()
  state ready = false
  action reveal:
    ready = true
  action skip:
    page = "next"
  action prepare:
    if item.title == "Loaded":
      ready = true
  action advance:
    if item.title == "Loaded":
      page = "next"
  view:
    column:
      text item.title
      CONTROLS
"#
        .replace("CONTROLS", controls),
    )
    .map_err(|e| e.to_string())?;
    let compiled = Compiled::new(&app)?;
    let plan = compiled.plan();
    let projection = Projection::new(plan)?;
    let journal = Journal::default();
    let ctx = walk::Context::new("", &journal, &projection, plan);
    let opts = Options { depth, budget: 8, ..Options::default() };
    let make = || CoreEngine::compiled(&compiled, crate::SESSION);
    let answer = |_: &str, _: &[u8]| {
        Reply::Called(Ok(
            exact_plan::Value::record(vec![exact_plan::Value::from("Loaded")]).to_bytes()
        ))
    };
    let walked =
        walk::walk(&make, &mut World::new(Some(Box::new(answer))), &["/".into()], &ctx, &opts)?;
    let claim = walked.results.claim(
        &walked.walked,
        TestApp::new(&dir.0, &exact_session::built_carrier()),
        &ctx,
        true,
    );
    assert_eq!(claim.verdict(), verdict, "{claim}");
    let report = claim.to_string();
    for part in coverage {
        assert!(report.contains(part), "{report}");
    }
    Ok(())
}
