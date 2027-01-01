//! Plan admission & boot entrypoints (`Admitted`, `boot_selected`, `boot_product`, `boot_linked`)
//! split from `state.rs` to stay under the 1,500-line source cap.
use super::*;

/// Boot only with the evaluator and launch roots supplied by this product.
pub fn boot_selected(
    p: impl crate::IntoPlan,
    id: impl Into<exact_core::layout_seam::SessionInputs>,
    space: Constraints,
    location: &str,
    now_ms: f64,
    links: crate::Links,
) -> Result<Session, String> {
    boot_product::<true>(p, id, space, location, now_ms, links)
}

/// Boot a product with data selected from the presence of its emitted source link.
pub fn boot_product<const DATA: bool>(
    p: impl crate::IntoPlan,
    id: impl Into<exact_core::layout_seam::SessionInputs>,
    space: Constraints,
    location: &str,
    now_ms: f64,
    links: crate::Links,
) -> Result<Session<DATA>, String> {
    boot_linked::<DATA, { u32::MAX }>(p, id, space, location, now_ms, links)
}

pub fn boot_linked<const DATA: bool, const SELECT: u32>(
    p: impl crate::IntoPlan,
    id: impl Into<exact_core::layout_seam::SessionInputs>,
    space: Constraints,
    location: &str,
    now_ms: f64,
    links: crate::Links,
) -> Result<Session<DATA, SELECT>, String> {
    launchable(now_ms, links)?;
    Admitted::<DATA, SELECT>::new(p, links)?.boot(id, space, location, now_ms)
}

pub(super) fn launchable(now_ms: f64, links: crate::Links) -> Result<(), String> {
    if !(0. ..=MAX_CLOCK).contains(&now_ms) {
        return Err("launch clock must fit the exact nonnegative millisecond range".into());
    }
    if links.style_column.is_none() {
        return Err("supply the host metric column before boot".into());
    }
    Ok(())
}

impl crate::Links {
    /// A request session keeps the view for validation and projection.
    /// Products always mount their admitted scene.
    #[inline]
    pub fn mounts_scene(&self) -> bool {
        cfg!(exact_core_product) || self.layout.is_some()
    }
}

/// Launch inputs that only development and test engines supply. One pointer holds them,
/// so an engine without them grows by no more than that.
#[cfg(not(exact_core_product))]
#[derive(Clone, Default)]
pub struct DevelopmentLaunch {
    /// A reload supplies its visits before guards and initial tasks run.
    pub router: Option<exact_core_eval::routes::Router>,
    /// Keep the latest arguments and send count for authored test assertions.
    pub watch_sends: bool,
}

/// Whether an action can read from the last layout at all, and whether it can read the
/// language around an element, the numbers of a scroller or the boxes under a point.
#[cfg(not(exact_core_no_std))]
#[derive(Clone, Copy, Default)]
pub struct LayoutReads {
    pub any: bool,
    pub langs: bool,
    #[cfg(any(exact_scroll_metrics, not(exact_core_product)))]
    pub scrollers: bool,
    #[cfg(any(exact_point_reads, not(exact_core_product)))]
    pub points: bool,
}

#[cfg(not(exact_core_no_std))]
impl LayoutReads {
    /// Contract permits layout reads only in actions. Ordinary calls are
    /// inlined. A shared component callback may resolve to any of its bindings.
    /// Visit those actions once, even when callbacks form a cycle.
    pub(super) fn action(plan: &Plan, root: ActionsId) -> bool {
        use exact_plan::Stdlib::*;
        let mut todo = vec![root];
        let mut next = 0;
        while let Some(&id) = todo.get(next) {
            next += 1;
            let mut enqueue = |action| {
                if !todo.contains(&action) {
                    todo.push(action);
                }
            };
            if let Some((def, index)) = plan.component_action_prop(id) {
                for frame in &plan.component_use_frames {
                    if plan.component_use(frame.use_id).def == def {
                        if let Some(arg) = frame.action_args.iter().nth(index as usize) {
                            enqueue(plan.component_use_action(arg).target);
                        }
                    }
                }
            }
            // A result can run a receiver chosen by the previous visit.
            #[cfg(exact_route_results)]
            if plan.route_results.iter().any(|r| r.action == id) {
                return true;
            }
            let body = plan.code_at(plan.action(id).body);
            for step in exact_plan::bytecode::transitive_instructions(plan, &body) {
                let step = step.expect("validated action");
                match step.op {
                    Opcode::CallActionProp => enqueue(ActionsId(step.args[0] as u32)),
                    Opcode::Call => {
                        let call = exact_plan::Stdlib::from_wire(step.args[0] as u8);
                        if matches!(
                            call,
                            Some(
                                Frame
                                    | Measure
                                    | RangeFrame
                                    | ScrollMetrics
                                    | LangOf
                                    | ElementFromPoint
                                    | ElementsFromPoint
                            )
                        ) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// Collections keep the reader for hooks that evaluate arguments outside the plan.
    pub const LINKED: bool = cfg!(exact_layout_reads);

    pub fn of(used: &crate::Counts) -> Self {
        let langs = used.contains_key("stdlib.langOf");
        let reads = ["frame", "measure", "rangeFrame", "scrollMetrics"];
        let points = crate::support::POINT_KEYS
            .iter()
            .any(|key| used.contains_key(*key));
        let mut names = used.keys().filter_map(|key| key.strip_prefix("stdlib."));
        Self {
            any: langs || points || names.any(|name| reads.contains(&name)),
            langs,
            #[cfg(any(exact_scroll_metrics, not(exact_core_product)))]
            scrollers: used.contains_key("stdlib.scrollMetrics"),
            #[cfg(any(exact_point_reads, not(exact_core_product)))]
            points,
        }
    }
}

#[cfg(not(exact_core_no_std))]
type PooledRegionProgram = (crate::RegionLinks, Box<dyn core::any::Any>);

#[cfg(not(exact_core_no_std))]
struct RegionProgramPool {
    entries: Vec<(alloc::sync::Weak<BootCache>, u32, Vec<PooledRegionProgram>)>,
}

/// Caller-scoped, single-thread pool for reusing immutable lowered region programs across
/// repeated boots of the same [`Admitted`] plan (e.g. per verification worker thread).
/// Holds zero process-wide or thread-local static state (P12).
#[cfg(not(exact_core_no_std))]
pub struct RegionReuse {
    pool: core::cell::RefCell<RegionProgramPool>,
}

#[cfg(not(exact_core_no_std))]
impl Default for RegionReuse {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(exact_core_no_std))]
impl RegionReuse {
    pub fn new() -> Self {
        Self {
            pool: core::cell::RefCell::new(RegionProgramPool {
                entries: Vec::new(),
            }),
        }
    }

    pub(super) fn take(
        &self,
        cache: &alloc::sync::Arc<BootCache>,
        select: u32,
    ) -> Option<PooledRegionProgram> {
        let probe = alloc::sync::Arc::downgrade(cache);
        let mut pool = self.pool.borrow_mut();
        pool.entries.retain(|(weak, _, _)| weak.strong_count() > 0);
        pool.entries
            .iter_mut()
            .find(|(weak, sel, _)| *sel == select && weak.ptr_eq(&probe))
            .and_then(|(_, _, items)| items.pop())
    }

    pub(super) fn put(
        &self,
        cache: &alloc::sync::Arc<BootCache>,
        select: u32,
        link: crate::RegionLinks,
        program: Box<dyn core::any::Any>,
    ) {
        crate::tabs::reset_pooled_program(program.as_ref());
        let probe = alloc::sync::Arc::downgrade(cache);
        let Ok(mut pool) = self.pool.try_borrow_mut() else {
            return;
        };
        pool.entries.retain(|(weak, _, _)| weak.strong_count() > 0);
        if let Some((_, _, items)) = pool
            .entries
            .iter_mut()
            .find(|(weak, sel, _)| *sel == select && weak.ptr_eq(&probe))
        {
            if items.len() < 4 {
                items.push((link, program));
            }
            return;
        }
        if pool.entries.len() >= 2 {
            pool.entries.remove(0);
        }
        pool.entries.push((probe, select, vec![(link, program)]));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pool
            .borrow()
            .entries
            .iter()
            .map(|(_, _, items)| items.len())
            .sum()
    }
}

#[cfg(not(exact_core_no_std))]
pub(crate) struct BootCache {
    pub(super) bodies: alloc::sync::Arc<exact_core_regions::mounted::SharedBodies>,
    pub(super) schedule: std::sync::OnceLock<(
        Vec<exact_plan::NodesId>,
        Option<(exact_plan::NodesId, usize)>,
    )>,
    pub(super) derive_order: std::sync::OnceLock<Result<(Vec<usize>, Vec<usize>), &'static str>>,
    pub(super) failure_readers: std::sync::OnceLock<Vec<usize>>,
    pub(super) counts: std::sync::OnceLock<(usize, usize, usize, usize)>,
    pub(super) baked: std::sync::OnceLock<
        Option<alloc::sync::Arc<dyn exact_core::style_ir::literal::Baked + Send + Sync>>,
    >,
    pub(super) window_regions: std::sync::OnceLock<BTreeSet<u32>>,
    paint_rows: std::sync::Mutex<Vec<crate::paint::PaintRows>>,
}

#[cfg(not(exact_core_no_std))]
impl BootCache {
    fn new(lower: fn(&[u8]) -> Result<Vec<exact_core_eval::Step>, String>) -> Self {
        Self {
            bodies: alloc::sync::Arc::new(exact_core_regions::mounted::SharedBodies::new(lower)),
            schedule: std::sync::OnceLock::new(),
            derive_order: std::sync::OnceLock::new(),
            failure_readers: std::sync::OnceLock::new(),
            counts: std::sync::OnceLock::new(),
            baked: std::sync::OnceLock::new(),
            window_regions: std::sync::OnceLock::new(),
            paint_rows: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn take_paint_rows(&self) -> Option<crate::paint::PaintRows> {
        self.paint_rows.lock().ok()?.pop()
    }

    pub(crate) fn return_paint_rows(&self, paint: crate::paint::PaintRows) {
        if let Ok(mut items) = self.paint_rows.lock() {
            if items.len() < 32 {
                items.push(paint);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn paint_rows_len(&self) -> usize {
        self.paint_rows.lock().map_or(0, |items| items.len())
    }
}

/// A plan these links admitted under this selection, with the constructs admission
/// counted. It boots that plan alone, under those links: admission is a function of the
/// plan, the links and the selection, so a product that admitted its plan when it was
/// built boots without inspecting it again, and no count is paired with another plan.
/// The plan is shared by reference count with each session it boots.
#[derive(Clone)]
pub struct Admitted<const DATA: bool, const SELECT: u32> {
    pub(super) plan: crate::PlanRef,
    pub(super) links: crate::Links,
    pub(super) used: crate::Counts,
    #[cfg(not(exact_core_no_std))]
    pub(super) boot_cache: alloc::sync::Arc<BootCache>,
    #[cfg(not(exact_core_product))]
    pub development: Option<Box<DevelopmentLaunch>>,
    #[cfg(not(exact_core_no_std))]
    pub(super) settings: Option<alloc::sync::Arc<dyn hooks::RootSettings>>,
}

impl<const DATA: bool, const SELECT: u32> Admitted<DATA, SELECT> {
    /// Admit `p` under `links`, refusing a construct the links do not support.
    pub fn new(p: impl crate::IntoPlan, links: crate::Links) -> Result<Self, String> {
        Self::admit::<false>(p, links)
    }

    /// A document settles its root graph without publishing a scene revision.
    /// The caller must validate the view separately. This path skips scene
    /// checks for nodes, bindings, regions, components and control looks.
    #[cfg(not(exact_core_product))]
    pub fn document_graph(
        p: impl crate::IntoPlan,
        mut links: crate::Links,
    ) -> Result<Self, String> {
        links.layout = None;
        Self::admit::<true>(p, links)
    }

    fn admit<const DOCUMENT: bool>(
        p: impl crate::IntoPlan,
        links: crate::Links,
    ) -> Result<Self, String> {
        let input = p.into_input();
        let admission = links.inspect_input::<DATA, SELECT, DOCUMENT>(input.view())?;
        if DOCUMENT && !admission.missing.is_empty() {
            let features = admission
                .missing
                .keys()
                .map(|key| match key.split_once('.') {
                    Some(("routes", field))
                        if field.starts_with("activate.") || field.starts_with("paint.") =>
                    {
                        field.replace('.', "=")
                    }
                    _ if key == "table.profiles" => "color-profile".into(),
                    _ if key == "resources.stand-in" => {
                        "resources.stand-in (reduce the nesting or size of the reply type)".into()
                    }
                    _ => key.clone(),
                })
                .collect::<Vec<_>>();
            return Err(features.join(", "));
        }
        crate::require_supported::<SELECT>(&admission)?;
        Ok(Self {
            plan: crate::IntoPlan::into_plan(input),
            links,
            used: admission.used,
            #[cfg(not(exact_core_no_std))]
            boot_cache: alloc::sync::Arc::new(BootCache::new(links.body.lower)),
            #[cfg(not(exact_core_product))]
            development: None,
            #[cfg(not(exact_core_no_std))]
            settings: None,
        })
    }
    /// The shared plan and the links that admitted it.
    pub fn selection(&self) -> (crate::PlanRef, crate::Links) {
        (self.plan.clone(), self.links)
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn links(&self) -> &crate::Links {
        &self.links
    }
    /// The constructs admission counted.
    pub fn used(&self) -> &crate::Counts {
        &self.used
    }

    /// Boot the admitted plan.
    pub fn boot(
        &self,
        id: impl Into<exact_core::layout_seam::SessionInputs>,
        space: Constraints,
        location: &str,
        now_ms: f64,
    ) -> Result<Session<DATA, SELECT>, String> {
        self.boot_with_facts(id, space, location, now_ms, None)
    }

    /// Boot the admitted plan with initial host-owned facts (`exactTime`, `exactDelivery`,
    /// `exactActivities`, `exactSurface`, and `<time datetime=...>` wall-clock context).
    pub fn boot_with_facts(
        &self,
        id: impl Into<exact_core::layout_seam::SessionInputs>,
        space: Constraints,
        location: &str,
        now_ms: f64,
        host_facts: Option<exact_core_data::host_facts::HostFacts>,
    ) -> Result<Session<DATA, SELECT>, String> {
        let width_px = u32::try_from((space.width / 64).max(0)).unwrap_or(0);
        self.boot_with_kept(
            id,
            space,
            location,
            now_ms,
            None,
            exact_core_eval::routes::ViewportGeometry::new(width_px, false),
            host_facts,
            None,
        )
    }

    /// Boot with an optional rooted secondary window, initial split geometry (LLP 1212.003 D1),
    /// host-owned facts and optional commit-0 kept answers (LLP 1240.002 D4).
    #[allow(clippy::too_many_arguments)]
    pub fn boot_with_kept(
        &self,
        id: impl Into<exact_core::layout_seam::SessionInputs>,
        space: Constraints,
        location: &str,
        now_ms: f64,
        launch_rooted: Option<crate::LaunchRoute>,
        split_geom: exact_core_eval::routes::ViewportGeometry,
        host_facts: Option<exact_core_data::host_facts::HostFacts>,
        kept_seed: Option<&exact_core_data::kept::KeptImage>,
    ) -> Result<Session<DATA, SELECT>, String> {
        #[cfg(not(exact_core_no_std))]
        {
            self.boot_with_kept_reusing(
                id,
                space,
                location,
                now_ms,
                launch_rooted,
                split_geom,
                host_facts,
                kept_seed,
                None,
            )
        }
        #[cfg(exact_core_no_std)]
        {
            crate::theme::in_batch(&self.links, &self.plan, || {
                mount::boot_admitted::<DATA, SELECT, false>(
                    self,
                    id.into(),
                    space,
                    location,
                    now_ms,
                    launch_rooted,
                    split_geom,
                    host_facts,
                    kept_seed,
                    None,
                )
            })
        }
    }

    /// As [`Self::boot_with_kept`], optionally borrowing/returning lowered region programs from
    /// a caller-scoped [`RegionReuse`] pool.
    #[cfg(not(exact_core_no_std))]
    #[allow(clippy::too_many_arguments)]
    pub fn boot_with_kept_reusing(
        &self,
        id: impl Into<exact_core::layout_seam::SessionInputs>,
        space: Constraints,
        location: &str,
        now_ms: f64,
        launch_rooted: Option<crate::LaunchRoute>,
        split_geom: exact_core_eval::routes::ViewportGeometry,
        host_facts: Option<exact_core_data::host_facts::HostFacts>,
        kept_seed: Option<&exact_core_data::kept::KeptImage>,
        region_reuse: Option<&alloc::rc::Rc<RegionReuse>>,
    ) -> Result<Session<DATA, SELECT>, String> {
        crate::theme::in_batch(&self.links, &self.plan, || {
            mount::boot_admitted::<DATA, SELECT, false>(
                self,
                id.into(),
                space,
                location,
                now_ms,
                launch_rooted,
                split_geom,
                host_facts,
                kept_seed,
                None,
                region_reuse,
            )
        })
    }
}

#[cfg(all(test, not(exact_core_no_std)))]
mod pool_tests {
    use super::*;
    use alloc::rc::Rc;

    /// Dropping a session normally recycles its pooled `PaintRows` and `RegionProgram`, whereas
    /// unwinding from a panic discards both so crashed state is never reused by later sessions.
    #[test]
    fn panicking_session_never_recycles_paint_rows_or_region_program() {
        let source = r##"component App:
  state shown = true
  view:
    column:
      background-color="#ffffff"
      if shown:
        text "hello"
"##;
        let plan = Plan::decode(&contract::compile(source).unwrap().encode()).unwrap();
        let admitted = Admitted::<false, { u32::MAX }>::new(plan, crate::tests::DYNAMIC).unwrap();
        let reuse = Rc::new(RegionReuse::new());
        let space = Constraints::new(390 * 64, 844 * 64);

        // Normal boot + drop recycles both PaintRows and RegionProgram.
        {
            let _session = admitted
                .boot_with_kept_reusing(
                    1u64,
                    space,
                    "/",
                    0.0,
                    None,
                    exact_core_eval::routes::ViewportGeometry::new(390, false),
                    None,
                    None,
                    Some(&reuse),
                )
                .unwrap();
        }
        assert_eq!(admitted.boot_cache.paint_rows_len(), 1);
        assert_eq!(reuse.len(), 1);

        // Borrow both pooled items in a session that panics during unwind.
        let panicking = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _session = admitted
                .boot_with_kept_reusing(
                    2u64,
                    space,
                    "/",
                    0.0,
                    None,
                    exact_core_eval::routes::ViewportGeometry::new(390, false),
                    None,
                    None,
                    Some(&reuse),
                )
                .unwrap();
            assert_eq!(admitted.boot_cache.paint_rows_len(), 0);
            assert_eq!(reuse.len(), 0);
            panic!("simulated session crash");
        }));
        assert!(panicking.is_err());
        assert_eq!(
            admitted.boot_cache.paint_rows_len(),
            0,
            "panicking session must not recycle PaintRows"
        );
        assert_eq!(
            reuse.len(),
            0,
            "panicking session must not recycle RegionProgram"
        );
    }
}
