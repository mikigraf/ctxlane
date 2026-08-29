//! Private service lifecycle state and signal handoff.
//!
//! The Linux runtime drives this pure state machine while retaining its
//! concrete listener and store. Keeping the ownership obligations explicit
//! makes normal and internal-failure drains use the same durable fixed-harness
//! finalization boundary.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};

/// Platforms on which the bounded service supervisor is eligible to run.
///
/// The check is intentionally explicit even though this module currently has
/// no platform-specific resource code.  A future runtime adapter must not
/// accidentally turn this state machine into a service on an unqualified
/// target.
#[must_use]
pub(crate) const fn supported_platform() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

/// Lifecycle state owned by [`ServiceSupervisor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SupervisorState {
    Starting,
    Ready,
    Draining,
    Stopped,
}

/// The bounded causes that can request a drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DrainTrigger {
    StopMarker,
    TerminationSignal,
    InternalFailure,
    OnceComplete,
}

/// Result of asking a supervisor to begin draining.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DrainOutcome {
    Started,
    AlreadyDraining,
    AlreadyStopped,
}

/// Result of a successful finalization attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FinalizationOutcome {
    Stopped,
    AlreadyStopped,
}

/// Errors produced by the state machine before a finalizer is called.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SupervisorError {
    UnsupportedPlatform,
    InvalidTransition,
    SignalRegistration,
}

/// A finalizer failure preserves resource-retention evidence but still moves
/// to [`SupervisorState::Stopped`], making the attempt exactly once.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum FinalizationError<E> {
    NotDraining,
    Failed(E),
}

/// Resource-retention facts maintained by the pure state machine.
///
/// These booleans are ownership obligations, not handles.  In particular,
/// `listener_retained` and `store_retained` remain true after a failed
/// finalizer.  The future runtime adapter must only release those resources
/// after its durable fixed-harness finalization callback succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResourceRetention {
    listener_retained: bool,
    store_retained: bool,
    held_fixed_harnesses: usize,
}

impl ResourceRetention {
    const fn starting() -> Self {
        Self {
            listener_retained: true,
            store_retained: true,
            held_fixed_harnesses: 0,
        }
    }

    #[must_use]
    pub(crate) const fn listener_retained(self) -> bool {
        self.listener_retained
    }

    #[must_use]
    pub(crate) const fn store_retained(self) -> bool {
        self.store_retained
    }

    #[must_use]
    pub(crate) const fn held_fixed_harnesses(self) -> usize {
        self.held_fixed_harnesses
    }
}

/// Pure lifecycle state for the bounded service supervisor.
pub(crate) struct ServiceSupervisor {
    state: SupervisorState,
    drain_trigger: Option<DrainTrigger>,
    resources: ResourceRetention,
}

impl ServiceSupervisor {
    /// Start a supervisor in the pre-listener `Starting` state.
    pub(crate) fn new() -> Result<Self, SupervisorError> {
        if !supported_platform() {
            return Err(SupervisorError::UnsupportedPlatform);
        }
        Ok(Self {
            state: SupervisorState::Starting,
            drain_trigger: None,
            resources: ResourceRetention::starting(),
        })
    }

    /// Return the current lifecycle state.
    #[must_use]
    pub(crate) const fn state(&self) -> SupervisorState {
        self.state
    }

    /// Return the first trigger that moved this supervisor into draining.
    #[must_use]
    pub(crate) const fn drain_trigger(&self) -> Option<DrainTrigger> {
        self.drain_trigger
    }

    /// Return resource ownership obligations.
    #[must_use]
    pub(crate) const fn resources(&self) -> ResourceRetention {
        self.resources
    }

    /// Mark the listener/store composition as ready to serve requests.
    pub(crate) fn mark_ready(&mut self) -> Result<(), SupervisorError> {
        if self.state != SupervisorState::Starting {
            return Err(SupervisorError::InvalidTransition);
        }
        self.state = SupervisorState::Ready;
        Ok(())
    }

    /// Retain one opaque fixed-harness session until durable finalization.
    pub(crate) fn retain_fixed_harness(&mut self) -> Result<(), SupervisorError> {
        if self.state == SupervisorState::Stopped {
            return Err(SupervisorError::InvalidTransition);
        }
        self.resources.held_fixed_harnesses = self
            .resources
            .held_fixed_harnesses
            .checked_add(1)
            .ok_or(SupervisorError::InvalidTransition)?;
        Ok(())
    }

    /// Request an idempotent drain from either startup or ready operation.
    ///
    /// Repeated requests never replace the first cause and never release the
    /// listener/store.  That makes a stop marker and a termination signal
    /// race-safe at the state boundary.
    pub(crate) fn request_drain(&mut self, trigger: DrainTrigger) -> DrainOutcome {
        match self.state {
            SupervisorState::Starting | SupervisorState::Ready => {
                self.state = SupervisorState::Draining;
                self.drain_trigger = Some(trigger);
                DrainOutcome::Started
            }
            SupervisorState::Draining => DrainOutcome::AlreadyDraining,
            SupervisorState::Stopped => DrainOutcome::AlreadyStopped,
        }
    }

    /// Run the durable fixed-harness finalizer.
    ///
    /// The callback owns the concrete store operation and must return only
    /// after all currently held sessions have reached their durable terminal
    /// state. On failure no resource-retention bit changes, but the supervisor
    /// stops and never invokes the callback a second time. A stopped
    /// supervisor is idempotent.
    pub(crate) fn finalize<F, E>(
        &mut self,
        finalize_held_harnesses: F,
    ) -> Result<FinalizationOutcome, FinalizationError<E>>
    where
        F: FnOnce() -> Result<(), E>,
    {
        match self.state {
            SupervisorState::Starting | SupervisorState::Ready => {
                Err(FinalizationError::NotDraining)
            }
            SupervisorState::Draining => {
                self.state = SupervisorState::Stopped;
                match finalize_held_harnesses() {
                    Ok(()) => {
                        self.resources.listener_retained = false;
                        self.resources.store_retained = false;
                        self.resources.held_fixed_harnesses = 0;
                        Ok(FinalizationOutcome::Stopped)
                    }
                    Err(error) => Err(FinalizationError::Failed(error)),
                }
            }
            SupervisorState::Stopped => Ok(FinalizationOutcome::AlreadyStopped),
        }
    }
}

/// Signal-safe one-bit handoff from an OS signal handler to the service loop.
///
/// `request` performs only an atomic store.  It does not allocate, lock, touch
/// the filesystem, or call into the store; all cleanup remains in the normal
/// service-loop context.
#[derive(Clone, Debug)]
pub(crate) struct SignalDrainHook {
    requested: Arc<AtomicBool>,
}

impl SignalDrainHook {
    /// Create a hook only on the explicitly qualified targets.
    pub(crate) fn new() -> Result<Self, SupervisorError> {
        if !supported_platform() {
            return Err(SupervisorError::UnsupportedPlatform);
        }
        Ok(Self {
            requested: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Set the drain bit.  This is safe to call from a signal callback.
    pub(crate) fn request(&self) {
        self.requested.store(true, Ordering::Release);
    }

    /// Check the bit without consuming it.
    #[must_use]
    pub(crate) fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    /// Consume one pending request in the service loop.
    pub(crate) fn take_request(&self) -> bool {
        self.requested.swap(false, Ordering::AcqRel)
    }

    /// Register SIGINT, SIGTERM, and SIGHUP to set this hook's atomic bit.
    ///
    /// The returned guard unregisters the handlers on drop.  Registration is
    /// kept separate from `new` so setup remains explicit and testable.
    #[cfg(unix)]
    pub(crate) fn register(&self) -> Result<SignalHookRegistration, SupervisorError> {
        if !supported_platform() {
            return Err(SupervisorError::UnsupportedPlatform);
        }
        let mut ids = Vec::new();
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            if let Ok(id) = signal_hook::flag::register(signal, Arc::clone(&self.requested)) {
                ids.push(id);
            } else {
                for id in ids {
                    signal_hook::low_level::unregister(id);
                }
                return Err(SupervisorError::SignalRegistration);
            }
        }
        Ok(SignalHookRegistration { ids })
    }

    /// Unsupported targets expose the same fail-closed API without pulling
    /// in the Unix-only signal backend.
    #[cfg(not(unix))]
    pub(crate) fn register(&self) -> Result<SignalHookRegistration, SupervisorError> {
        let _ = self;
        Err(SupervisorError::UnsupportedPlatform)
    }
}

/// RAII registration guard for [`SignalDrainHook::register`].
#[cfg(unix)]
pub(crate) struct SignalHookRegistration {
    ids: Vec<signal_hook::SigId>,
}

/// Empty registration token on targets without Unix signal support.
#[cfg(not(unix))]
pub(crate) struct SignalHookRegistration;

#[cfg(unix)]
impl Drop for SignalHookRegistration {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supervisor() -> ServiceSupervisor {
        ServiceSupervisor::new().unwrap_or_else(|error| panic!("supervisor: {error:?}"))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn lifecycle_moves_starting_ready_draining_stopped() {
        let mut supervisor = supervisor();
        assert_eq!(supervisor.state(), SupervisorState::Starting);
        assert!(supervisor.mark_ready().is_ok());
        assert_eq!(supervisor.state(), SupervisorState::Ready);
        assert_eq!(
            supervisor.request_drain(DrainTrigger::StopMarker),
            DrainOutcome::Started
        );
        assert_eq!(supervisor.state(), SupervisorState::Draining);
        assert_eq!(supervisor.drain_trigger(), Some(DrainTrigger::StopMarker));
        assert_eq!(
            supervisor.finalize(|| Ok::<_, ()>(())),
            Ok(FinalizationOutcome::Stopped)
        );
        assert_eq!(supervisor.state(), SupervisorState::Stopped);
        assert!(!supervisor.resources().listener_retained());
        assert!(!supervisor.resources().store_retained());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn repeated_drain_is_idempotent_and_keeps_first_trigger() {
        let mut supervisor = supervisor();
        assert!(supervisor.mark_ready().is_ok());
        assert_eq!(
            supervisor.request_drain(DrainTrigger::StopMarker),
            DrainOutcome::Started
        );
        assert_eq!(
            supervisor.request_drain(DrainTrigger::TerminationSignal),
            DrainOutcome::AlreadyDraining
        );
        assert_eq!(supervisor.drain_trigger(), Some(DrainTrigger::StopMarker));
        assert!(supervisor.resources().listener_retained());
        assert!(supervisor.resources().store_retained());
        assert_eq!(
            supervisor.finalize(|| Ok::<_, ()>(())),
            Ok(FinalizationOutcome::Stopped)
        );
        assert_eq!(
            supervisor.request_drain(DrainTrigger::StopMarker),
            DrainOutcome::AlreadyStopped
        );
        assert_eq!(
            supervisor.finalize(|| Ok::<_, ()>(())),
            Ok(FinalizationOutcome::AlreadyStopped)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn failed_finalization_is_attempted_exactly_once() {
        let mut supervisor = supervisor();
        assert!(supervisor.mark_ready().is_ok());
        assert!(supervisor.retain_fixed_harness().is_ok());
        assert_eq!(
            supervisor.request_drain(DrainTrigger::TerminationSignal),
            DrainOutcome::Started
        );

        let result = supervisor.finalize(|| Err::<(), _>("store unavailable"));
        assert_eq!(result, Err(FinalizationError::Failed("store unavailable")));
        assert_eq!(supervisor.state(), SupervisorState::Stopped);
        assert!(supervisor.resources().listener_retained());
        assert!(supervisor.resources().store_retained());
        assert_eq!(supervisor.resources().held_fixed_harnesses(), 1);

        let mut repeated = false;
        assert_eq!(
            supervisor.finalize(|| {
                repeated = true;
                Ok::<_, &str>(())
            }),
            Ok(FinalizationOutcome::AlreadyStopped)
        );
        assert!(!repeated, "a failed finalizer must not be invoked twice");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn internal_failure_enters_the_same_durable_drain_path() {
        let mut supervisor = supervisor();
        assert!(supervisor.mark_ready().is_ok());
        assert!(supervisor.retain_fixed_harness().is_ok());
        assert_eq!(
            supervisor.request_drain(DrainTrigger::InternalFailure),
            DrainOutcome::Started
        );
        assert_eq!(
            supervisor.drain_trigger(),
            Some(DrainTrigger::InternalFailure)
        );
        assert_eq!(
            supervisor.finalize(|| Ok::<_, ()>(())),
            Ok(FinalizationOutcome::Stopped)
        );
        assert_eq!(supervisor.resources().held_fixed_harnesses(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn signal_hook_is_atomic_and_consumable() {
        let hook = SignalDrainHook::new().unwrap_or_else(|error| panic!("signal hook: {error:?}"));
        assert!(!hook.is_requested());
        hook.request();
        assert!(hook.is_requested());
        assert!(hook.take_request());
        assert!(!hook.is_requested());
        assert!(!hook.take_request());
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn unsupported_targets_fail_closed() {
        assert!(matches!(
            ServiceSupervisor::new(),
            Err(SupervisorError::UnsupportedPlatform)
        ));
        assert!(matches!(
            SignalDrainHook::new(),
            Err(SupervisorError::UnsupportedPlatform)
        ));
    }
}
