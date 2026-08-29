//! Bounded process boundary for the fixed, credential-free fake provider.
//!
//! The launch surface is intentionally narrower than a production provider
//! harness: the child gets no provider state, tool-channel descriptor, or
//! control-channel descriptor.  The Linux checks below make that invariant
//! executable by inspecting the child before its journal evidence is used.
//! They are not a substitute for a deployment sandbox or network/filesystem
//! namespace; a native provider must remain refused until that stronger
//! controller-owned tool boundary is qualified.

use std::{fmt, process::Child};

#[cfg(target_os = "linux")]
use std::{
    fs::{self, Metadata},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use super::{
    contracts::Sha256Digest,
    fixed_harness::{AdmissionToken, FixedHarnessConfig, HarnessBinding},
    process_supervisor::ProcessSupervisorError,
};

#[cfg(target_os = "linux")]
use super::process_supervisor::{self, ProcessInspection};

#[cfg(any(target_os = "linux", test))]
use super::fixed_harness::AdmissionTokenState;

#[cfg(target_os = "linux")]
use super::fixed_harness::FixedHarnessIdentity;

#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;

const FIXED_PROVIDER_EXECUTABLE: &str = "/bin/sleep";
// Keep the fake outside the controller/repository workspace.
const FIXED_PROVIDER_WORKING_DIRECTORY: &str = "/";
const FIXED_PROVIDER_ARGUMENT: &str = "86400";

/// Stable process state exposed to the crate-private execution boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessProcessStatus {
    Running,
    Terminated,
}

/// Non-secret evidence suitable for a later store process-journal adapter.
///
/// The store's `ProcessBirthEvidence` remains private. This separate value
/// deliberately contains no executable path, command line, environment, or
/// process handle; it can only be converted by a future store-owned adapter.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ProcessJournalEvidence {
    pid: u64,
    start_ticks: u64,
    executable_digest: Sha256Digest,
    executable_device: u64,
    executable_inode: u64,
    cgroup_digest: Sha256Digest,
    binding: HarnessBinding,
}

impl fmt::Debug for ProcessJournalEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessJournalEvidence")
            .field("pid", &"<redacted>")
            .field("start_ticks", &"<redacted>")
            .field("executable_digest", &"<redacted>")
            .field("executable_device", &"<redacted>")
            .field("executable_inode", &"<redacted>")
            .field("cgroup_digest", &"<redacted>")
            .field("binding", &"<redacted>")
            .finish()
    }
}

impl ProcessJournalEvidence {
    #[must_use]
    pub(crate) const fn pid(self) -> u64 {
        self.pid
    }

    #[must_use]
    pub(crate) const fn start_ticks(self) -> u64 {
        self.start_ticks
    }

    #[must_use]
    pub(crate) const fn executable_digest(self) -> Sha256Digest {
        self.executable_digest
    }

    #[must_use]
    pub(crate) const fn executable_device(self) -> u64 {
        self.executable_device
    }

    #[must_use]
    pub(crate) const fn executable_inode(self) -> u64 {
        self.executable_inode
    }

    #[must_use]
    pub(crate) const fn cgroup_digest(self) -> Sha256Digest {
        self.cgroup_digest
    }

    #[must_use]
    pub(crate) const fn binding(self) -> HarnessBinding {
        self.binding
    }
}

/// Non-secret process termination evidence for a later store exit adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcessExitEvidence {
    pid: u64,
    exit_code: Option<i32>,
    requested: bool,
}

impl ProcessExitEvidence {
    #[must_use]
    pub(crate) const fn pid(self) -> u64 {
        self.pid
    }

    #[must_use]
    pub(crate) const fn exit_code(self) -> Option<i32> {
        self.exit_code
    }

    #[must_use]
    pub(crate) const fn was_requested(self) -> bool {
        self.requested
    }
}

/// Stable, non-echoing process-boundary failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessProcessError {
    UnsupportedPlatform,
    InvalidBinding,
    StaleGeneration,
    PolicyMismatch,
    RequestBindingMismatch,
    Replay,
    SpawnUnavailable,
    ObservationUnavailable,
    RequestDeadlineExceeded,
    TerminationUnavailable,
}

/// A running fixed fake-provider process and its sealed journal evidence.
pub(crate) struct FixedHarnessProcess {
    child: Child,
    config: FixedHarnessConfig,
    evidence: ProcessJournalEvidence,
    status: FixedHarnessProcessStatus,
    exit: Option<ProcessExitEvidence>,
    #[cfg(target_os = "linux")]
    terminator: Option<process_supervisor::ProcessTerminator>,
}

impl fmt::Debug for FixedHarnessProcess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedHarnessProcess")
            .field("child", &"<redacted>")
            .field("config", &self.config)
            .field("evidence", &"<redacted>")
            .field("status", &self.status)
            .field("exit", &self.exit.map(|_| "<redacted>"))
            .finish()
    }
}

impl FixedHarnessProcess {
    /// Current locally observed state. This does not perform an OS query.
    #[must_use]
    pub(crate) const fn status(&self) -> FixedHarnessProcessStatus {
        self.status
    }

    #[must_use]
    pub(crate) const fn evidence(&self) -> ProcessJournalEvidence {
        self.evidence
    }

    #[must_use]
    pub(crate) const fn config(&self) -> FixedHarnessConfig {
        self.config
    }

    /// Observe an externally terminated child without sending a signal.
    ///
    /// A child that exits unexpectedly is still journaled and reconciled by
    /// the store; callers must not treat the observation as a successful
    /// shutdown request.  The returned evidence therefore records
    /// `requested = false` and is retained for an idempotent follow-up.
    pub(crate) fn poll_exit(
        &mut self,
    ) -> Result<Option<ProcessExitEvidence>, FixedHarnessProcessError> {
        if let Some(exit) = self.exit {
            return Ok(Some(exit));
        }
        let Some(status) = self
            .child
            .try_wait()
            .map_err(|_| FixedHarnessProcessError::TerminationUnavailable)?
        else {
            return Ok(None);
        };
        let evidence = ProcessExitEvidence {
            pid: self.evidence.pid,
            exit_code: status.code(),
            requested: false,
        };
        self.status = FixedHarnessProcessStatus::Terminated;
        self.exit = Some(evidence);
        Ok(Some(evidence))
    }

    /// Stop the process only when the caller presents the exact active
    /// generation, fencing generation, policy digest, and request digest.
    pub(crate) fn stop(
        &mut self,
        current: HarnessBinding,
    ) -> Result<ProcessExitEvidence, FixedHarnessProcessError> {
        verify_binding(self.evidence.binding, current)?;
        self.cancel()
    }

    /// Deterministically terminate the owned process. Repeated cancellation is
    /// idempotent and returns the original exit evidence.
    pub(crate) fn cancel(&mut self) -> Result<ProcessExitEvidence, FixedHarnessProcessError> {
        if let Some(exit) = self.exit {
            return Ok(exit);
        }

        let (status, requested) = if let Some(status) = self
            .child
            .try_wait()
            .map_err(|_| FixedHarnessProcessError::TerminationUnavailable)?
        {
            (status, false)
        } else {
            #[cfg(not(target_os = "linux"))]
            return Err(FixedHarnessProcessError::UnsupportedPlatform);

            #[cfg(target_os = "linux")]
            {
                let terminator = self
                    .terminator
                    .as_mut()
                    .ok_or(FixedHarnessProcessError::TerminationUnavailable)?;
                terminator.terminate().map_err(map_supervisor_error)?;
                (
                    self.child
                        .wait()
                        .map_err(|_| FixedHarnessProcessError::TerminationUnavailable)?,
                    true,
                )
            }
        };

        let evidence = ProcessExitEvidence {
            pid: self.evidence.pid,
            exit_code: status.code(),
            requested,
        };
        self.status = FixedHarnessProcessStatus::Terminated;
        self.exit = Some(evidence);
        Ok(evidence)
    }
}

impl Drop for FixedHarnessProcess {
    fn drop(&mut self) {
        if self.exit.is_none() {
            #[cfg(target_os = "linux")]
            if let Some(terminator) = self.terminator.as_mut() {
                if terminator.terminate().is_ok() {
                    let _ = self.child.wait();
                }
            }
        }
    }
}

/// Consume one store admission token and launch the sole fixed fake provider.
///
/// `AlreadyJournaled` is a replay refusal and never reaches `Command::spawn`.
/// The token is consumed by value in every branch, so a caller cannot retry it.
#[cfg_attr(not(target_os = "linux"), allow(clippy::needless_return))]
pub(crate) fn launch<T: AdmissionToken>(
    token: T,
    config: FixedHarnessConfig,
    requested: HarnessBinding,
    current: HarnessBinding,
) -> Result<FixedHarnessProcess, FixedHarnessProcessError> {
    #[cfg(not(target_os = "linux"))]
    {
        drop(token);
        let _ = (config, requested, current);
        return Err(FixedHarnessProcessError::UnsupportedPlatform);
    }

    #[cfg(target_os = "linux")]
    {
        if config.identity() != FixedHarnessIdentity::FakeProviderV1 {
            drop(token);
            return Err(FixedHarnessProcessError::InvalidBinding);
        }
        verify_binding(requested, current)?;
        if token.state() == AdmissionTokenState::AlreadyJournaled {
            drop(token);
            return Err(FixedHarnessProcessError::Replay);
        }
        drop(token);

        let executable = Path::new(FIXED_PROVIDER_EXECUTABLE);
        let canonical_executable = executable
            .canonicalize()
            .map_err(|_| FixedHarnessProcessError::SpawnUnavailable)?;
        let executable_bytes = fs::read(&canonical_executable)
            .map_err(|_| FixedHarnessProcessError::SpawnUnavailable)?;
        let executable_digest = Sha256Digest::hash(executable_bytes);
        let executable_metadata = fs::metadata(&canonical_executable)
            .map_err(|_| FixedHarnessProcessError::SpawnUnavailable)?;

        // Spawn the canonicalized operator-owned binary to close the final
        // component replacement window before child code runs.
        // Acquire a pidfd before any fallible post-spawn observation. A
        // qualification failure therefore never needs a raw-PID kill.
        process_supervisor::ensure_pidfd_available().map_err(map_supervisor_error)?;
        #[cfg(test)]
        crate::automation::store::test_pause_before_process_spawn();
        crate::automation::store::check_request_deadline_before_effect()
            .map_err(|_| FixedHarnessProcessError::RequestDeadlineExceeded)?;
        let mut child = Command::new(&canonical_executable)
            .arg(FIXED_PROVIDER_ARGUMENT)
            .env_clear()
            .current_dir(FIXED_PROVIDER_WORKING_DIRECTORY)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| FixedHarnessProcessError::SpawnUnavailable)?;

        let pid = u64::from(child.id());
        let child_pidfd = match process_supervisor::open_unbound_pidfd(pid) {
            Ok(pidfd) => pidfd,
            Err(error) => {
                // The pidfd is the normal and only authority-bearing control
                // handle.  If the kernel refuses to create it immediately
                // after spawn, however, dropping `Child` would orphan a live
                // process.  This is an emergency pre-attestation cleanup
                // path: the handle is still the just-returned `Child`, no
                // birth evidence has been accepted, and the operation fails
                // closed after best-effort kill+reap.  Once a pidfd exists,
                // every subsequent signal uses that pidfd and never falls
                // back to a raw PID.
                return Err(cleanup_unbound_child(
                    &mut child,
                    map_supervisor_error(error),
                ));
            }
        };
        let evidence = match collect_evidence(
            pid,
            &canonical_executable,
            &executable_metadata,
            executable_digest,
            current,
        ) {
            Ok(evidence) => evidence,
            Err(error) => {
                let cleanup = child_pidfd.terminate_unverified();
                return Err(if cleanup.is_ok() {
                    reap_proven_exited_child(&mut child, error)
                } else {
                    cleanup_unbound_child(
                        &mut child,
                        FixedHarnessProcessError::TerminationUnavailable,
                    )
                });
            }
        };

        let terminator = match (|| {
            let boot_identity = fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?;
            let birth = process_supervisor::ProcessBirthEvidence::new(
                evidence.pid,
                format!("boot:{}", boot_identity.trim()),
                evidence.start_ticks,
                evidence.executable_digest,
                evidence.executable_device,
                evidence.executable_inode,
                evidence.cgroup_digest,
            )
            .map_err(map_supervisor_error)?;
            match child_pidfd.bind(birth).map_err(map_supervisor_error)? {
                ProcessInspection::Live(inspector) => Ok(
                    process_supervisor::ProcessTerminator::from_inspector(inspector),
                ),
                ProcessInspection::Absent(_) => {
                    Err(FixedHarnessProcessError::ObservationUnavailable)
                }
            }
        })() {
            Ok(terminator) => terminator,
            Err(error) => {
                return Err(
                    if error == FixedHarnessProcessError::TerminationUnavailable {
                        cleanup_unbound_child(&mut child, error)
                    } else {
                        reap_proven_exited_child(&mut child, error)
                    },
                );
            }
        };

        Ok(FixedHarnessProcess {
            child,
            config,
            evidence,
            status: FixedHarnessProcessStatus::Running,
            exit: None,
            terminator: Some(terminator),
        })
    }
}

#[cfg(target_os = "linux")]
fn reap_proven_exited_child(
    child: &mut std::process::Child,
    original: FixedHarnessProcessError,
) -> FixedHarnessProcessError {
    bounded_reap(child).map_or(FixedHarnessProcessError::ObservationUnavailable, |()| {
        original
    })
}

#[cfg(target_os = "linux")]
fn cleanup_unbound_child(
    child: &mut std::process::Child,
    original: FixedHarnessProcessError,
) -> FixedHarnessProcessError {
    match child.try_wait() {
        Ok(Some(_)) => original,
        Ok(None) => {
            if child.kill().is_err() {
                return FixedHarnessProcessError::TerminationUnavailable;
            }
            bounded_reap(child).map_or(FixedHarnessProcessError::TerminationUnavailable, |()| {
                original
            })
        }
        Err(_) => FixedHarnessProcessError::ObservationUnavailable,
    }
}

#[cfg(target_os = "linux")]
fn bounded_reap(child: &mut std::process::Child) -> Option<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Some(()),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::yield_now();
            }
            Ok(None) | Err(_) => return None,
        }
    }
}

fn map_supervisor_error(error: ProcessSupervisorError) -> FixedHarnessProcessError {
    match error {
        ProcessSupervisorError::UnsupportedPlatform => {
            FixedHarnessProcessError::UnsupportedPlatform
        }
        ProcessSupervisorError::InvalidBirthEvidence
        | ProcessSupervisorError::BirthEvidenceMismatch
        | ProcessSupervisorError::DescendantsPresent
        | ProcessSupervisorError::ObservationUnavailable => {
            FixedHarnessProcessError::ObservationUnavailable
        }
        ProcessSupervisorError::TerminationUnavailable => {
            FixedHarnessProcessError::TerminationUnavailable
        }
    }
}

fn verify_binding(
    expected: HarnessBinding,
    current: HarnessBinding,
) -> Result<(), FixedHarnessProcessError> {
    if expected.service_generation().get() == 0 || current.service_generation().get() == 0 {
        return Err(FixedHarnessProcessError::InvalidBinding);
    }
    if expected.service_generation() != current.service_generation()
        || expected.fencing_generation() != current.fencing_generation()
    {
        return Err(FixedHarnessProcessError::StaleGeneration);
    }
    if expected.policy_digest() != current.policy_digest() {
        return Err(FixedHarnessProcessError::PolicyMismatch);
    }
    if expected.execution_request_digest() != current.execution_request_digest() {
        return Err(FixedHarnessProcessError::RequestBindingMismatch);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn collect_evidence(
    pid: u64,
    expected_executable: &Path,
    expected_metadata: &Metadata,
    expected_digest: Sha256Digest,
    binding: HarnessBinding,
) -> Result<ProcessJournalEvidence, FixedHarnessProcessError> {
    let pid_text = pid.to_string();
    let proc_root = PathBuf::from("/proc").join(&pid_text);
    let proc_executable = fs::canonicalize(proc_root.join("exe"))
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?;
    if proc_executable != expected_executable {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }

    // Re-check the launch surface before recording process-journal evidence.
    if !fs::read(proc_root.join("environ"))
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?
        .is_empty()
    {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }
    let mut expected_cmdline = expected_executable.as_os_str().as_bytes().to_vec();
    expected_cmdline.push(0);
    expected_cmdline.extend_from_slice(FIXED_PROVIDER_ARGUMENT.as_bytes());
    expected_cmdline.push(0);
    if fs::read(proc_root.join("cmdline"))
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?
        != expected_cmdline
    {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }
    if fs::canonicalize(proc_root.join("cwd"))
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?
        != Path::new(FIXED_PROVIDER_WORKING_DIRECTORY)
    {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }

    // A future non-CLOEXEC regression fails closed here.
    let has_extra_descriptor = fs::read_dir(proc_root.join("fd"))
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
        })
        .any(|fd| fd > 2);
    if has_extra_descriptor {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }

    let observed_metadata = fs::metadata(&proc_executable)
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?;
    if observed_metadata.dev() != expected_metadata.dev()
        || observed_metadata.ino() != expected_metadata.ino()
    {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }

    let start_ticks = read_start_ticks(&proc_root)?;
    let cgroup_digest = Sha256Digest::hash(
        fs::read(proc_root.join("cgroup"))
            .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?,
    );

    Ok(ProcessJournalEvidence {
        pid,
        start_ticks,
        executable_digest: expected_digest,
        executable_device: observed_metadata.dev(),
        executable_inode: observed_metadata.ino(),
        cgroup_digest,
        binding,
    })
}

#[cfg(target_os = "linux")]
fn read_start_ticks(proc_root: &Path) -> Result<u64, FixedHarnessProcessError> {
    let stat = fs::read_to_string(proc_root.join("stat"))
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?;
    let closing_comm = stat
        .rfind(')')
        .ok_or(FixedHarnessProcessError::ObservationUnavailable)?;
    let start_ticks = stat[closing_comm + 1..]
        .split_whitespace()
        .nth(19)
        .ok_or(FixedHarnessProcessError::ObservationUnavailable)?
        .parse::<u64>()
        .map_err(|_| FixedHarnessProcessError::ObservationUnavailable)?;
    if start_ticks == 0 {
        return Err(FixedHarnessProcessError::ObservationUnavailable);
    }
    Ok(start_ticks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::contracts::FencingGeneration;
    use crate::automation::lease::ServiceClockGeneration;
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStrExt;

    struct Token(AdmissionTokenState);

    impl AdmissionToken for Token {
        fn state(&self) -> AdmissionTokenState {
            self.0
        }
    }

    fn binding(generation: u64, policy: u8, request: u8) -> HarnessBinding {
        HarnessBinding::new(
            ServiceClockGeneration::from_value(generation),
            FencingGeneration::from_value(1).unwrap_or_else(|_| panic!("valid generation")),
            Sha256Digest::hash([policy]),
            Sha256Digest::hash([request]),
        )
    }

    #[cfg(target_os = "linux")]
    fn launch_prepared(current: HarnessBinding) -> FixedHarnessProcess {
        launch(
            Token(AdmissionTokenState::Prepared),
            FixedHarnessConfig::fake_provider_v1(),
            current,
            current,
        )
        .unwrap_or_else(|error| panic!("launch failed: {error:?}"))
    }

    #[cfg(target_os = "linux")]
    fn proc_bytes(pid: u64, name: &str) -> Vec<u8> {
        fs::read(format!("/proc/{pid}/{name}"))
            .unwrap_or_else(|error| panic!("read child {name}: {error}"))
    }

    #[cfg(target_os = "linux")]
    fn fixed_cmdline() -> Vec<u8> {
        let executable = fs::canonicalize(FIXED_PROVIDER_EXECUTABLE)
            .unwrap_or_else(|error| panic!("canonicalize fixed executable: {error}"));
        let mut command_line = executable.as_os_str().as_bytes().to_vec();
        command_line.push(0);
        command_line.extend_from_slice(FIXED_PROVIDER_ARGUMENT.as_bytes());
        command_line.push(0);
        command_line
    }

    #[cfg(target_os = "linux")]
    fn assert_fixed_surface(process: &FixedHarnessProcess) {
        assert_eq!(process.status(), FixedHarnessProcessStatus::Running);
        let evidence = process.evidence();
        assert!(evidence.pid() > 0);
        assert!(evidence.start_ticks() > 0);
        assert!(evidence.executable_device() > 0);
        assert!(evidence.executable_inode() > 0);
        assert!(evidence.cgroup_digest().to_string().starts_with("sha256:"));
        assert!(proc_bytes(evidence.pid(), "environ").is_empty());
        assert_eq!(proc_bytes(evidence.pid(), "cmdline"), fixed_cmdline());
        assert_eq!(
            fs::canonicalize(format!("/proc/{}/cwd", evidence.pid()))
                .unwrap_or_else(|error| panic!("read child working directory: {error}")),
            Path::new(FIXED_PROVIDER_WORKING_DIRECTORY)
        );
        let descriptors = fs::read_dir(format!("/proc/{}/fd", evidence.pid()))
            .unwrap_or_else(|error| panic!("read child descriptors: {error}"))
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .collect::<Vec<_>>();
        assert!(
            descriptors.iter().all(|fd| *fd <= 2),
            "fixed fake inherited a protected descriptor: {descriptors:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn qualification_path_is_single_start_redacted_and_cancel_idempotent() {
        let current = binding(3, 1, 2);

        assert_eq!(
            launch(
                Token(AdmissionTokenState::AlreadyJournaled),
                FixedHarnessConfig::fake_provider_v1(),
                current,
                current,
            ),
            Err(FixedHarnessProcessError::Replay)
        );

        let mut process = launch_prepared(current);
        let evidence = process.evidence();
        assert_fixed_surface(&process);

        let debug = format!("{process:?} {:?}", evidence);
        for forbidden in ["/bin/sleep", "86400", "argv", "credential", "secret"] {
            assert!(
                !debug.contains(forbidden),
                "fixed-harness evidence leaked {forbidden}: {debug}"
            );
        }

        assert_eq!(
            process.stop(binding(4, 1, 2)),
            Err(FixedHarnessProcessError::StaleGeneration)
        );
        assert_eq!(process.status(), FixedHarnessProcessStatus::Running);

        let exit = process
            .stop(current)
            .unwrap_or_else(|error| panic!("stop failed: {error:?}"));
        assert!(exit.was_requested());
        assert_eq!(process.status(), FixedHarnessProcessStatus::Terminated);
        assert_eq!(process.cancel(), Ok(exit));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_launch_has_fixed_process_evidence_and_empty_environment() {
        let current = binding(3, 1, 2);
        let mut process = launch_prepared(current);
        assert_fixed_surface(&process);

        let exit = process
            .stop(current)
            .unwrap_or_else(|error| panic!("stop failed: {error:?}"));
        assert!(exit.was_requested());
        assert_eq!(process.status(), FixedHarnessProcessStatus::Terminated);
        assert_eq!(process.cancel(), Ok(exit));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn credential_free_tool_probe_hides_canary_from_every_launch_surface() {
        use std::os::{
            fd::AsFd,
            unix::{ffi::OsStrExt, net::UnixListener},
        };

        let temporary = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("credential probe tempdir: {error}"));
        let credential_path = temporary.path().join("provider-credential");
        fs::write(&credential_path, b"synthetic-provider-credential-canary")
            .unwrap_or_else(|error| panic!("write credential canary: {error}"));
        let socket_path = temporary.path().join("provider.sock");
        let provider_socket = UnixListener::bind(&socket_path)
            .unwrap_or_else(|error| panic!("bind provider socket fixture: {error}"));
        let control_socket_path = temporary.path().join("ctxlane-control.sock");
        let control_socket = UnixListener::bind(&control_socket_path)
            .unwrap_or_else(|error| panic!("bind control socket fixture: {error}"));
        let execution_socket_path = temporary.path().join("ctxlane-execution.sock");
        let execution_socket = UnixListener::bind(&execution_socket_path)
            .unwrap_or_else(|error| panic!("bind execution socket fixture: {error}"));
        rustix::io::fcntl_setfd(provider_socket.as_fd(), rustix::io::FdFlags::CLOEXEC)
            .unwrap_or_else(|error| panic!("set provider socket close-on-exec: {error}"));
        for socket in [&control_socket, &execution_socket] {
            rustix::io::fcntl_setfd(socket.as_fd(), rustix::io::FdFlags::CLOEXEC)
                .unwrap_or_else(|error| panic!("set protected socket close-on-exec: {error}"));
        }
        provider_socket
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("make provider socket nonblocking: {error}"));
        control_socket
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("make control socket nonblocking: {error}"));
        execution_socket
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("make execution socket nonblocking: {error}"));

        let current = binding(3, 1, 2);
        let mut process = launch_prepared(current);
        let evidence = process.evidence();

        let environment = proc_bytes(evidence.pid(), "environ");
        assert!(environment.is_empty());
        assert!(
            !environment
                .windows(b"synthetic-provider-credential-canary".len())
                .any(|window| window == b"synthetic-provider-credential-canary")
        );

        let command_line = proc_bytes(evidence.pid(), "cmdline");
        assert!(
            !command_line
                .windows(credential_path.as_os_str().len())
                .any(|window| window == credential_path.as_os_str().as_bytes())
        );
        assert!(
            !command_line
                .windows(socket_path.as_os_str().len())
                .any(|window| window == socket_path.as_os_str().as_bytes())
        );
        for protected_path in [&control_socket_path, &execution_socket_path] {
            assert!(
                !command_line
                    .windows(protected_path.as_os_str().len())
                    .any(|window| window == protected_path.as_os_str().as_bytes()),
                "fixed provider received protected channel path in argv"
            );
        }
        assert_fixed_surface(&process);
        for socket in [&provider_socket, &control_socket, &execution_socket] {
            assert!(matches!(
                socket.accept(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
        }

        process
            .cancel()
            .unwrap_or_else(|error| panic!("cancel failed: {error:?}"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn credential_free_tool_probe_rejects_inherited_provider_socket() {
        use std::{
            os::{fd::AsFd, unix::net::UnixListener},
            path::PathBuf,
        };

        let temporary = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("credential probe tempdir: {error}"));
        let credential_path: PathBuf = temporary.path().join("provider-credential");
        fs::write(&credential_path, b"synthetic-provider-credential-canary")
            .unwrap_or_else(|error| panic!("write credential canary: {error}"));
        let socket_path = temporary.path().join("provider.sock");
        let provider_socket = UnixListener::bind(&socket_path)
            .unwrap_or_else(|error| panic!("bind provider socket fixture: {error}"));
        let control_socket_path = temporary.path().join("ctxlane-control.sock");
        let control_socket = UnixListener::bind(&control_socket_path)
            .unwrap_or_else(|error| panic!("bind control socket fixture: {error}"));
        let execution_socket_path = temporary.path().join("ctxlane-execution.sock");
        let execution_socket = UnixListener::bind(&execution_socket_path)
            .unwrap_or_else(|error| panic!("bind execution socket fixture: {error}"));

        rustix::io::fcntl_setfd(provider_socket.as_fd(), rustix::io::FdFlags::empty())
            .unwrap_or_else(|error| panic!("clear provider socket close-on-exec: {error}"));
        rustix::io::fcntl_setfd(control_socket.as_fd(), rustix::io::FdFlags::empty())
            .unwrap_or_else(|error| panic!("clear control socket close-on-exec: {error}"));
        rustix::io::fcntl_setfd(execution_socket.as_fd(), rustix::io::FdFlags::empty())
            .unwrap_or_else(|error| panic!("clear execution socket close-on-exec: {error}"));

        let current = binding(3, 1, 2);
        assert_eq!(
            launch(
                Token(AdmissionTokenState::Prepared),
                FixedHarnessConfig::fake_provider_v1(),
                current,
                current,
            ),
            Err(FixedHarnessProcessError::ObservationUnavailable)
        );

        assert!(credential_path.exists());
        assert!(socket_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replay_never_spawns_and_binding_mismatches_fail_closed() {
        let current = binding(3, 1, 2);
        assert_eq!(
            launch(
                Token(AdmissionTokenState::AlreadyJournaled),
                FixedHarnessConfig::fake_provider_v1(),
                current,
                current,
            ),
            Err(FixedHarnessProcessError::Replay)
        );

        for (requested, expected) in [
            (binding(2, 1, 2), FixedHarnessProcessError::StaleGeneration),
            (binding(3, 9, 2), FixedHarnessProcessError::PolicyMismatch),
            (
                binding(3, 1, 9),
                FixedHarnessProcessError::RequestBindingMismatch,
            ),
        ] {
            assert_eq!(
                launch(
                    Token(AdmissionTokenState::Prepared),
                    FixedHarnessConfig::fake_provider_v1(),
                    requested,
                    current,
                ),
                Err(expected)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stop_rejects_stale_binding_without_killing_owned_process() {
        let current = binding(3, 1, 2);
        let mut process = launch(
            Token(AdmissionTokenState::Prepared),
            FixedHarnessConfig::fake_provider_v1(),
            current,
            current,
        )
        .unwrap_or_else(|error| panic!("launch failed: {error:?}"));
        assert_eq!(
            process.stop(binding(4, 1, 2)),
            Err(FixedHarnessProcessError::StaleGeneration)
        );
        assert_eq!(process.status(), FixedHarnessProcessStatus::Running);
        process
            .cancel()
            .unwrap_or_else(|error| panic!("cancel failed: {error:?}"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unbound_child_cleanup_is_bounded_and_reaps_the_child() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap_or_else(|error| panic!("spawn cleanup fixture: {error}"));
        let started = std::time::Instant::now();
        assert_eq!(
            cleanup_unbound_child(&mut child, FixedHarnessProcessError::ObservationUnavailable,),
            FixedHarnessProcessError::ObservationUnavailable
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
        assert!(
            child
                .try_wait()
                .unwrap_or_else(|error| panic!("observe cleanup fixture: {error}"))
                .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn poll_exit_records_an_unrequested_child_exit_without_signalling() {
        let current = binding(3, 1, 2);
        let mut process = launch(
            Token(AdmissionTokenState::Prepared),
            FixedHarnessConfig::fake_provider_v1(),
            current,
            current,
        )
        .unwrap_or_else(|error| panic!("launch failed: {error:?}"));
        process
            .child
            .kill()
            .unwrap_or_else(|error| panic!("kill failed: {error}"));
        let exit = process
            .poll_exit()
            .unwrap_or_else(|error| panic!("poll failed: {error:?}"))
            .unwrap_or_else(|| panic!("child did not exit"));
        assert!(!exit.was_requested());
        assert_eq!(process.status(), FixedHarnessProcessStatus::Terminated);
        assert_eq!(process.poll_exit(), Ok(Some(exit)));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_platform_never_spawns() {
        let current = binding(3, 1, 2);
        assert!(matches!(
            launch(
                Token(AdmissionTokenState::Prepared),
                FixedHarnessConfig::fake_provider_v1(),
                current,
                current,
            ),
            Err(FixedHarnessProcessError::UnsupportedPlatform)
        ));
    }
}
