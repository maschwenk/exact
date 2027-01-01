//! Scoped module-cache types for [`crate::IbexEngine`].
//!
//! No process-wide mutable state lives here (P12): [`VerifiedModuleCache`] is owned explicitly
//! by a suite or carrier and dropped when that run ends, and [`FreshBaseTemplate`] is captured
//! lazily only when a module repeatedly falls back to fresh evaluation.

use crate::clock;
use crate::host::{self, install_prelude_globals, CallHostState, TurnCounters, PRELUDE_CAP_COUNT};
use crate::turn_host;
use crate::IbexEngine;
use exact_data_crypto::{digest, Sha};
use exact_js_api::{CompiledModule, RuntimeFault, StatelessGrants};
use ibex_value::Value as JsValue;
use ibex_vm::cap_table::{CapCallback, CapSlot};
use ibex_vm::realm_template::RealmTemplate;
use ibex_vm::Vm;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

/// Run-scoped cache of verified immutable `.ibc` modules keyed by SHA-256 so repeated
/// fresh-evaluation turns across workers skip re-running per-function bytecode verification.
#[derive(Default)]
pub struct VerifiedModuleCache {
    entries: Mutex<Vec<(Vec<u8>, Option<ibex_vm::VerifiedModule>)>>,
}

impl VerifiedModuleCache {
    /// Look up or verify `ibc_bytes`, bounding retention to 16 distinct modules within this run.
    pub fn get_or_verify(&self, ibc_bytes: &[u8]) -> Option<ibex_vm::VerifiedModule> {
        let hash = digest(Sha::Sha256, ibc_bytes);
        {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, entry)) = guard.iter().find(|(k, _)| *k == hash) {
                return entry.clone();
            }
        }
        let verified = ibex_vm::VerifiedModule::from_bytes(ibc_bytes.to_vec()).ok();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, entry)) = guard.iter().find(|(k, _)| *k == hash) {
            return entry.clone();
        }
        if guard.len() >= 16 {
            guard.remove(0);
        }
        guard.push((hash, verified.clone()));
        verified
    }
}

pub(crate) struct FreshBaseTemplate {
    pub(crate) template: RealmTemplate,
    pub(crate) prelude_slots: Vec<CapSlot>,
    pub(crate) turn_slot: Option<CapSlot>,
    pub(crate) template_ext_len: usize,
}

pub(crate) enum CachedModule {
    /// Policy-bearing module seen once via plain fresh evaluation so cold first-call latency
    /// stays identical to a fresh VM load; on the second call, `prepare_turn_vm` attempts
    /// `RealmTemplate` capture.
    DeferredPolicy,
    Template {
        template: RealmTemplate,
        prelude_slots: Vec<CapSlot>,
        turn_slot: Option<CapSlot>,
        policy_caps: Vec<(CapSlot, crate::capsec::PolicyCapSpec)>,
        template_ext_len: usize,
    },
    FreshEval {
        verified: Option<ibex_vm::VerifiedModule>,
        base: Option<FreshBaseTemplate>,
        /// Number of actual `evaluate_fresh` calls completed for this module so far.
        /// Call 0 stays on the plain fresh path so one-shot cold loads pay zero template/verify
        /// overhead; repeated fresh-eval modules prepare `verified` + `base` lazily on call 1.
        evals: u32,
    },
}

// An engine can move between carriers through `engine_mut`. Its template
// belongs to the exact immutable artifact, including the grants trailer.
#[derive(Clone, Copy)]
pub(crate) enum ModuleRef<'a> {
    Borrowed(&'a CompiledModule),
    Carrier(&'a Rc<CompiledModule>),
}

pub(crate) enum CachedBytes {
    Owned(Vec<u8>),
    Carrier(Rc<CompiledModule>),
}

impl<'a> ModuleRef<'a> {
    pub(crate) fn module(self) -> &'a CompiledModule {
        match self {
            Self::Borrowed(module) => module,
            Self::Carrier(module) => module,
        }
    }

    pub(crate) fn matches(self, cached: &CachedBytes) -> bool {
        match (self, cached) {
            (Self::Carrier(module), CachedBytes::Carrier(owner)) => Rc::ptr_eq(module, owner),
            (Self::Borrowed(module), CachedBytes::Owned(bytes)) => module.bytes == *bytes,
            _ => false,
        }
    }

    pub(crate) fn cache_key(self) -> CachedBytes {
        match self {
            Self::Borrowed(module) => CachedBytes::Owned(module.bytes.clone()),
            Self::Carrier(module) => CachedBytes::Carrier(Rc::clone(module)),
        }
    }
}

pub(crate) struct CachedEntry {
    pub(crate) bytes: CachedBytes,
    pub(crate) ibc_range: std::ops::Range<usize>,
    pub(crate) grants: StatelessGrants,
    pub(crate) module: CachedModule,
}

impl IbexEngine {
    /// Lazily capture the clean pre-module realm once a module is known to evaluate fresh
    /// repeatedly, so normal cacheable modules and one-shot calls pay zero capture overhead.
    pub(crate) fn capture_fresh_base_template(
        &self,
        #[cfg_attr(not(any(system_locale, system_display_names)), allow(unused_variables))]
        ibc_bytes: &[u8],
        grants: StatelessGrants,
    ) -> Option<FreshBaseTemplate> {
        let mut base_vm = Vm::new(self.vm_config()).ok()?;
        base_vm.set_runtime_profile(self.runtime_profile);
        base_vm.print_sink = Some(Box::new(|_| {}));
        let probe_counters = Arc::new(TurnCounters::default());
        #[allow(unused_mut)]
        let mut prelude_slots = install_prelude_globals(
            &mut base_vm,
            std::array::from_fn(|_| host::probe_cap(probe_counters.clone())),
            grants,
        )
        .ok()?;
        if self.web_events {
            crate::web_events::install_web_events(&mut base_vm).ok()?;
        }
        #[cfg(feature = "intl")]
        if self.intl_provider.is_some() {
            let intl_slots = crate::intl::install_intl_globals(
                &mut base_vm,
                crate::intl::IntlMode::Probe(probe_counters.clone()),
            )
            .ok()?;
            prelude_slots.extend(intl_slots);
        }
        #[cfg(any(system_locale, system_display_names))]
        crate::web_events::locale::install(&mut base_vm, ibc_bytes).ok()?;
        let turn_slot = if self.turn_host.is_some() {
            Some(turn_host::install(&mut base_vm, host::probe_cap(probe_counters)).ok()?)
        } else {
            None
        };
        if self.policy.is_some() {
            base_vm.lockdown_intrinsics_with_options(true);
        } else if self.config.freeze_intrinsics {
            base_vm.lockdown_intrinsics();
        }
        let base_slots: Vec<CapSlot> = prelude_slots.iter().copied().chain(turn_slot).collect();
        let template = base_vm
            .capture_realm_template_with_prelude_caps(JsValue::UNDEFINED, &base_slots)
            .ok()?;
        let template_ext_len = base_vm.heap.externals_ref().len();
        Some(FreshBaseTemplate {
            template,
            prelude_slots,
            turn_slot,
            template_ext_len,
        })
    }

    pub(crate) fn evaluate_fresh(
        &mut self,
        ibc_bytes: &[u8],
        grants: StatelessGrants,
        host_state: Rc<RefCell<CallHostState>>,
        callbacks: [CapCallback; PRELUDE_CAP_COUNT],
    ) -> Result<JsValue, RuntimeFault> {
        let turn_rng = host_state.borrow().host_rng(grants.crypto_random);
        // Only prepare verified bytecode + reusable base template once a FreshEval module is
        // repeatedly evaluated fresh, keeping early-call latency in shipped apps untouched.
        // Callers with an explicit shared `VerifiedModuleCache` (hostless verification) prepare
        // on call 2 (`evals >= 1`); standalone engines wait until call 5 (`evals >= 4`) so
        // one-shot and short-lived bursts never pay full-module verification upfront.
        let prepare_after = if self.verified_cache.is_some() { 1 } else { 4 };
        let need_prepare = matches!(
            self.cached.as_ref().map(|e| &e.module),
            Some(CachedModule::FreshEval {
                verified: None,
                base: None,
                evals,
            }) if *evals >= prepare_after
        );
        if need_prepare {
            let verified_vm = match &self.verified_cache {
                Some(cache) => cache.get_or_verify(ibc_bytes),
                None => ibex_vm::VerifiedModule::from_bytes(ibc_bytes.to_vec()).ok(),
            };
            let base_tmpl = self.capture_fresh_base_template(ibc_bytes, grants);
            if let Some(CachedModule::FreshEval { verified, base, .. }) =
                self.cached.as_mut().map(|e| &mut e.module)
            {
                *verified = verified_vm;
                *base = base_tmpl;
            }
        }
        if let Some(CachedModule::FreshEval { evals, .. }) =
            self.cached.as_mut().map(|e| &mut e.module)
        {
            *evals = evals.saturating_add(1);
        }
        let has_base = matches!(
            self.cached.as_ref().map(|e| &e.module),
            Some(CachedModule::FreshEval { base: Some(_), .. })
        );
        if has_base {
            if self.pooled_vm.is_none() {
                let mut shell =
                    Vm::new(self.vm_config()).map_err(|e| self.map_vm_error(e, None))?;
                if self.web_events {
                    crate::web_events::register_dispatcher(&mut shell);
                }
                if let Some(resolver) = &self.policy {
                    shell.set_cap_resolver(Box::new(resolver.clone()));
                }
                shell.print_sink = Some(Box::new(|_| {}));
                self.pooled_vm = Some(shell);
                self.pooled_env_key = None;
            }
            let turn_fuel = self.turn_fuel_budget();
            let deadline = self.deadline();
            let reset_and_run = {
                let Some(CachedModule::FreshEval {
                    verified,
                    base: Some(base),
                    ..
                }) = self.cached.as_ref().map(|e| &e.module)
                else {
                    unreachable!()
                };
                let mut caps = Vec::with_capacity(
                    base.prelude_slots.len() + usize::from(base.turn_slot.is_some()),
                );
                caps.extend(
                    base.prelude_slots[..PRELUDE_CAP_COUNT]
                        .iter()
                        .copied()
                        .zip(callbacks),
                );
                #[cfg(feature = "intl")]
                if let Some(ref provider) = self.intl_provider {
                    if base.prelude_slots.len() > PRELUDE_CAP_COUNT {
                        crate::intl::push_intl_callbacks(
                            provider,
                            &base.prelude_slots[PRELUDE_CAP_COUNT..],
                            &mut caps,
                        );
                    }
                }
                if let (Some(slot), Some(binding)) = (base.turn_slot, &self.turn_host) {
                    caps.push((slot, binding.cap()));
                }
                let vm = self.pooled_vm.as_mut().unwrap();
                let ext_len = base.template_ext_len;
                match vm.reset_from_template_with_caps(&base.template, caps) {
                    Ok(_) => {
                        vm.set_runtime_profile(self.runtime_profile);
                        vm.host_env_mut().rng = Some(turn_rng);
                        clock::bind(vm, grants.clock, &self.clock, self.counters.clone());
                        if let Some(resolver) = &self.policy {
                            vm.set_cap_resolver(Box::new(resolver.clone()));
                        }
                        if vm.print_sink.is_none() {
                            vm.print_sink = Some(Box::new(|_| {}));
                        }
                        vm.set_fuel_budget(turn_fuel);
                        vm.set_deadline(deadline);
                        let run_res = if let Some(ref vm_mod) = verified {
                            vm.run_verified_module(vm_mod)
                        } else {
                            vm.run_module(ibc_bytes.to_vec())
                        };
                        match run_res {
                            Ok(v) => match vm.drain_microtasks() {
                                Ok(()) => Ok((v, ext_len)),
                                Err(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            };
            let (exports, base_ext_len) = match reset_and_run {
                Ok(ok) => ok,
                Err(e) => {
                    let fault = self.map_vm_error(e, self.pooled_vm.as_ref());
                    self.release_idle_vm();
                    return Err(self.finalize_fault(fault));
                }
            };
            self.pooled_env_key = None;
            self.fresh_fallbacks += 1;
            self.last_used_template = false;
            self.turn_external_start = Some(base_ext_len);
            return Ok(exports);
        }
        let verified_vm = match self.cached.as_ref().map(|e| &e.module) {
            Some(CachedModule::FreshEval { verified, .. }) => verified.clone(),
            _ => None,
        };
        let mut vm = Vm::new(self.vm_config()).map_err(|e| self.map_vm_error(e, None))?;
        vm.set_runtime_profile(self.runtime_profile);
        vm.host_env_mut().rng = Some(turn_rng);
        clock::bind(&mut vm, grants.clock, &self.clock, self.counters.clone());
        let _slots = install_prelude_globals(&mut vm, callbacks, grants)
            .map_err(|e| self.map_vm_error(e, Some(&vm)))?;
        if self.web_events {
            crate::web_events::install_web_events(&mut vm)
                .map_err(|e| self.map_vm_error(e, Some(&vm)))?;
        }
        #[cfg(feature = "intl")]
        if let Some(ref provider) = self.intl_provider {
            crate::intl::install_intl_globals(&mut vm, crate::intl::IntlMode::Live(provider))
                .map_err(|e| self.map_vm_error(e, Some(&vm)))?;
        }
        #[cfg(any(system_locale, system_display_names))]
        crate::web_events::locale::install(&mut vm, ibc_bytes)
            .map_err(|e| self.map_vm_error(e, Some(&vm)))?;
        if let Some(binding) = &self.turn_host {
            turn_host::install(&mut vm, binding.cap())
                .map_err(|e| self.map_vm_error(e, Some(&vm)))?;
        }
        if let Some(resolver) = &self.policy {
            vm.set_cap_resolver(Box::new(resolver.clone()));
            vm.lockdown_intrinsics_with_options(true);
        } else if let Some(install) = &self.install_policy {
            install(&mut vm);
        } else if self.config.freeze_intrinsics {
            vm.lockdown_intrinsics();
        }
        vm.set_deadline(self.deadline());
        let run_res = if let Some(ref vm_mod) = verified_vm {
            vm.run_verified_module(vm_mod)
        } else {
            vm.run_module(ibc_bytes.to_vec())
        };
        let exports = match run_res {
            Ok(v) => v,
            Err(e) => {
                let fault = self.map_vm_error(e, Some(&vm));
                return Err(self.finalize_fault(fault));
            }
        };
        if let Err(e) = vm.drain_microtasks() {
            let fault = self.map_vm_error(e, Some(&vm));
            return Err(self.finalize_fault(fault));
        }
        self.pooled_vm = Some(vm);
        self.pooled_env_key = None;
        self.fresh_fallbacks += 1;
        self.last_used_template = false;
        self.turn_external_start = None;
        Ok(exports)
    }
}
