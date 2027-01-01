//! Immutable per-plan shell state and caller-scoped per-thread fork reuse for repeated
//! development and verification engine boots (`P12`: zero process-wide or thread-local statics).

use super::*;
use alloc::rc::Rc;

/// Per-thread, caller-scoped pool that lets repeated verification forks on the same thread
/// reuse lowered immutable region programs without thread-local static storage.
#[derive(Default)]
pub struct ForkReuse(Rc<exact_core_plan::RegionReuse>);

impl ForkReuse {
    pub fn new() -> Self {
        Self(Rc::new(exact_core_plan::RegionReuse::new()))
    }

    pub(crate) fn inner(&self) -> &Rc<exact_core_plan::RegionReuse> {
        &self.0
    }
}

/// Immutable per-plan shell state prepared once for an admitted plan so repeated
/// development/verification forks skip re-scanning routes, authored sites, styles,
/// password fields, and wake/window/orientation bindings on every boot.
pub(crate) struct PreparedShell<const DATA: bool, const SELECT: u32> {
    admitted: Admitted<DATA, SELECT>,
    sites: publication::SitesTemplate<SELECT>,
    uses_data: bool,
    #[cfg(any(exact_native, exact_engine_development))]
    passwords: Option<Box<input::fields::Passwords>>,
    moves: bool,
    #[cfg(all(exact_motion_results, not(exact_native)))]
    awaits_exits: bool,
    fades: bool,
    #[cfg(exact_visible_visits)]
    visible_visits: bool,
    #[cfg(any(exact_wakelock, feature = "development"))]
    wake_bound: bool,
    #[cfg(any(exact_window_requests, feature = "development"))]
    window_flags: Option<(bool, bool)>,
    #[cfg(any(exact_orientationlock, feature = "development"))]
    orientation_bound: bool,
}

impl<const DATA: bool, const EDITS: bool, const ROUTES: bool, const SELECT: u32>
    CoreEngine<DATA, EDITS, ROUTES, SELECT>
{
    pub(crate) fn prepare_shell(
        admitted: Admitted<DATA, SELECT>,
    ) -> Result<PreparedShell<DATA, SELECT>, String> {
        let (shared, links) = admitted.selection();
        let plan = &*shared;
        let used = admitted.used();
        if ROUTES && links.routes.is_some() && plan.router.is_some() {
            exact_core_route::canonical_url(plan, None).map_err(|e| e.to_string())?;
        }
        let tabs = links.property_mask & exact_core_plan::TABS != 0;
        if ROUTES && !tabs && exact_core_plan::tabs(plan) != 0 {
            return Err("routes.tab: regenerate the product links with its tabs".into());
        }
        let sites = publication::Sites::new(shared.clone(), used, links)?.into_template();
        let uses_data = DATA && exact_core_plan::uses_data(plan, used);
        #[cfg(any(exact_native, exact_engine_development))]
        let passwords = match input::fields::typed(SELECT) && used.contains_key("prop.type") {
            true => input::fields::declared::<SELECT>(plan),
            false => None,
        };
        let moves = crate::terminal_motion::declared(plan, used);
        #[cfg(all(exact_motion_results, not(exact_native)))]
        let awaits_exits =
            used.contains_key("style.exit_animation") && exact_core_plan::uses_motion_results(plan);
        let fades = used.contains_key("style.opacity");
        #[cfg(exact_visible_visits)]
        let visible_visits = exact_core_plan::host_facts::reads_visible_visits(plan);
        #[cfg(any(exact_wakelock, feature = "development"))]
        let wake_bound = wake::Holders::of(plan).is_bound();
        #[cfg(any(exact_window_requests, feature = "development"))]
        let window_flags = window_requests::Window::of(plan).map(|w| w.flags());
        #[cfg(any(exact_orientationlock, feature = "development"))]
        let orientation_bound = orientation::Holders::of(plan).is_bound();
        Ok(PreparedShell {
            admitted,
            sites,
            uses_data,
            #[cfg(any(exact_native, exact_engine_development))]
            passwords,
            moves,
            #[cfg(all(exact_motion_results, not(exact_native)))]
            awaits_exits,
            fades,
            #[cfg(exact_visible_visits)]
            visible_visits,
            #[cfg(any(exact_wakelock, feature = "development"))]
            wake_bound,
            #[cfg(any(exact_window_requests, feature = "development"))]
            window_flags,
            #[cfg(any(exact_orientationlock, feature = "development"))]
            orientation_bound,
        })
    }

    pub(crate) fn with_prepared_shell(
        prepared: &PreparedShell<DATA, SELECT>,
        id: u64,
        host: HostInputs,
        reuse: Option<&ForkReuse>,
    ) -> Result<Self, String> {
        let column = exact_core_plan::vocab::column_index(host.column);
        let sample = sample(host.viewport)
            .map_err(LayoutRefusalKey::key)?
            .ok_or("use a representable viewport and body font")?;
        let admitted = prepared.admitted.clone();
        let (shared, _) = admitted.selection();
        let used = admitted.used();
        let mut epoch = reply_authority::ReplyEpoch::default();
        let generation = epoch.construction(id).stamp.scene_generation()?;
        let scene = Scene::new(id, generation)?;
        #[cfg(not(exact_native))]
        let scene = match EDITS || ROUTES {
            true => scene.fold_behind(),
            false => scene,
        };
        let points = (DATA && used.contains_key("resource.exactViewport"))
            .then_some([host.viewport.width, host.viewport.height]);
        let window = WindowState::new(sample.0, sample.1, points);
        let reply_epoch = prepared.uses_data.then_some(epoch.clone());
        let sites = publication::Sites::from_template(&prepared.sites);
        let view = PublicationState::with_flags(
            scene,
            generation,
            sites,
            prepared.moves,
            #[cfg(all(exact_motion_results, not(exact_native)))]
            prepared.awaits_exits,
            prepared.fades,
            #[cfg(exact_visible_visits)]
            prepared.visible_visits,
        );
        let log = TurnLog {
            #[cfg(any(exact_native, exact_engine_development))]
            passwords: prepared
                .passwords
                .as_deref()
                .map(|p| Box::new(p.clone_fresh())),
            ..TurnLog::default()
        };
        let host_cfg = HostConfig::new(viewport::measure_points::<SELECT>(host.platform), column);
        Ok(Self {
            plan: shared,
            admitted,
            session: None,
            #[cfg(exact_list_text)]
            held_rows: None,
            region_reuse: reuse.map(|r| r.inner().clone()),
            #[cfg(any(not(exact_core_product), exact_shared_settings))]
            shared_settings: None,
            #[cfg(feature = "typed-drag")]
            drag_owner: None,
            closed: None,
            retired: false,
            url: String::new(),
            queue: VecDeque::new(),
            #[cfg(exact_back_fence_active)]
            back_fences: (0, Vec::new()),
            receiver: submit::Receiver::new(epoch),
            reply_epoch,
            window,
            host: host_cfg,
            log,
            timing: ClockState::default(),
            #[cfg(feature = "ssr")]
            document: None,
            view,
            kept: None,
            #[cfg(exact_kept_mutations)]
            kept_mutations: Default::default(),
            #[cfg(any(exact_wakelock, feature = "development"))]
            wake: wake::Holders::from_bound(prepared.wake_bound),
            #[cfg(any(exact_window_requests, feature = "development"))]
            window_requests: window_requests::Window::from_flags(prepared.window_flags),
            #[cfg(any(exact_orientationlock, feature = "development"))]
            orientation: orientation::Holders::from_bound(prepared.orientation_bound),
            calls: CallMetrics::default(),
            inspect: InspectionState::default(),
            #[cfg(test)]
            tests: TestState::default(),
        })
    }
}
