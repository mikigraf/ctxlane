//! Sealed process supervision evidence for the automation execution boundary.
//!
//! This module intentionally owns the only process-control capability exposed
//! to the future recovery reconciler.  On Linux a process is first bound to a
//! pidfd and then checked against its immutable birth evidence.  Termination
//! uses `pidfd_send_signal`; there is no raw-PID signalling fallback.  Other
//! targets return [`ProcessSupervisorError::UnsupportedPlatform`] before any
//! process operation is attempted.

use std::{fmt, num::NonZeroU64};

use super::contracts::Sha256Digest;

const MAX_EXECUTABLE_BYTES: u64 = 512 * 1024 * 1024;
const TERMINATION_WAIT_SECONDS: i64 = 5;

/// Stable, non-secret failure classes for the process supervision seam.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessSupervisorError {
    UnsupportedPlatform,
    InvalidBirthEvidence,
    BirthEvidenceMismatch,
    DescendantsPresent,
    ObservationUnavailable,
    TerminationUnavailable,
}

/// Immutable process birth evidence retained by the store.
///
/// The fields are deliberately private.  A caller can only obtain an
/// inspector by presenting this complete bundle; a process ID by itself is
/// never accepted as a supervision or signalling authority.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ProcessBirthEvidence {
    pid: NonZeroU64,
    boot_identity: String,
    start_ticks: NonZeroU64,
    executable_digest: Sha256Digest,
    executable_device: u64,
    executable_inode: u64,
    cgroup_digest: Sha256Digest,
}

impl fmt::Debug for ProcessBirthEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessBirthEvidence")
            .field("pid", &"<redacted>")
            .field("boot_identity", &"<redacted>")
            .field("start_ticks", &"<redacted>")
            .field("executable_digest", &"<redacted>")
            .field("executable_device", &"<redacted>")
            .field("executable_inode", &"<redacted>")
            .field("cgroup_digest", &"<redacted>")
            .finish()
    }
}

impl ProcessBirthEvidence {
    /// Constructs a complete evidence bundle for a trusted store adapter.
    ///
    /// This constructor is crate-private because production callers must get
    /// the values from the store's validated process journal, not from a
    /// repository, command line, or caller-supplied PID.
    pub(crate) fn new(
        pid: u64,
        boot_identity: String,
        start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
    ) -> Result<Self, ProcessSupervisorError> {
        let pid = NonZeroU64::new(pid).ok_or(ProcessSupervisorError::InvalidBirthEvidence)?;
        let start_ticks =
            NonZeroU64::new(start_ticks).ok_or(ProcessSupervisorError::InvalidBirthEvidence)?;
        if !is_boot_identity(&boot_identity) {
            return Err(ProcessSupervisorError::InvalidBirthEvidence);
        }
        Ok(Self {
            pid,
            boot_identity,
            start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
        })
    }

    #[must_use]
    pub(crate) const fn pid(&self) -> u64 {
        self.pid.get()
    }

    #[must_use]
    pub(crate) fn boot_identity(&self) -> &str {
        &self.boot_identity
    }

    #[must_use]
    pub(crate) const fn start_ticks(&self) -> u64 {
        self.start_ticks.get()
    }

    #[must_use]
    pub(crate) const fn executable_digest(&self) -> Sha256Digest {
        self.executable_digest
    }

    #[must_use]
    pub(crate) const fn executable_device(&self) -> u64 {
        self.executable_device
    }

    #[must_use]
    pub(crate) const fn executable_inode(&self) -> u64 {
        self.executable_inode
    }

    #[must_use]
    pub(crate) const fn cgroup_digest(&self) -> Sha256Digest {
        self.cgroup_digest
    }

    #[cfg(test)]
    fn fixture_for_pid(pid: u64) -> Self {
        Self::new(
            pid,
            "boot:01234567-89ab-4def-8123-456789abcdef".to_owned(),
            1,
            Sha256Digest::hash(b"executable"),
            1,
            1,
            Sha256Digest::hash(b"cgroup"),
        )
        .unwrap_or_else(|error| panic!("fixture birth evidence: {error:?}"))
    }
}

/// A trusted observation made while the pidfd remained bound to the process.
#[derive(Eq, PartialEq)]
pub(crate) struct TrustedProcessObservation {
    birth: ProcessBirthEvidence,
    outcome: ProcessObservationKind,
}

impl fmt::Debug for TrustedProcessObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustedProcessObservation")
            .field("birth", &"<redacted>")
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl TrustedProcessObservation {
    #[must_use]
    pub(crate) const fn outcome(&self) -> ProcessObservationKind {
        self.outcome
    }

    pub(crate) fn into_parts(self) -> (ProcessBirthEvidence, ProcessObservationKind) {
        (self.birth, self.outcome)
    }
}

/// Classification of a trusted process observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessObservationKind {
    Live,
    Absent,
    Terminated,
}

/// Result of opening and checking a process birth record.
pub(crate) enum ProcessInspection {
    Live(ProcessInspector),
    Absent(TrustedProcessObservation),
}

impl fmt::Debug for ProcessInspection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Live(_) => formatter.write_str("ProcessInspection::Live(<sealed>)"),
            Self::Absent(_) => formatter.write_str("ProcessInspection::Absent(<sealed>)"),
        }
    }
}

/// A pidfd-bound process inspector.  The only constructor is [`inspect`].
pub(crate) struct ProcessInspector {
    birth: ProcessBirthEvidence,
    #[cfg(target_os = "linux")]
    pidfd: std::os::fd::OwnedFd,
}

impl fmt::Debug for ProcessInspector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProcessInspector(<sealed pidfd>)")
    }
}

/// A pidfd-bound terminator.  It cannot be built from a PID or from an
/// uninspected descriptor; it is produced only by a live [`ProcessInspector`].
pub(crate) struct ProcessTerminator {
    birth: ProcessBirthEvidence,
    #[cfg(target_os = "linux")]
    pidfd: std::os::fd::OwnedFd,
}

/// A pidfd opened immediately after a newly spawned child becomes visible.
///
/// This short-lived handle exists so a post-spawn qualification failure can
/// still terminate the exact kernel process object without falling back to a
/// raw PID.  It must be bound to complete birth evidence before it is retained
/// as a normal recovery terminator.
#[cfg(target_os = "linux")]
pub(crate) struct UnboundProcessPidfd {
    pidfd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
pub(crate) struct UnboundBindFailure {
    pub(crate) error: ProcessSupervisorError,
    pub(crate) custody: UnboundProcessPidfd,
}

impl fmt::Debug for ProcessTerminator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProcessTerminator(<sealed pidfd>)")
    }
}

/// Open a pidfd and validate the complete process birth bundle.
pub(crate) fn inspect(
    birth: ProcessBirthEvidence,
) -> Result<ProcessInspection, ProcessSupervisorError> {
    #[cfg(not(target_os = "linux"))]
    {
        drop(birth);
        Err(ProcessSupervisorError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        use rustix::{
            io::Errno,
            process::{Pid, PidfdFlags, pidfd_open},
        };

        let pid = i32::try_from(birth.pid.get())
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(ProcessSupervisorError::InvalidBirthEvidence)?;
        let pidfd = match pidfd_open(pid, PidfdFlags::NONBLOCK) {
            Ok(pidfd) => pidfd,
            Err(error) if error == Errno::SRCH => {
                return Ok(ProcessInspection::Absent(TrustedProcessObservation {
                    birth,
                    outcome: ProcessObservationKind::Absent,
                }));
            }
            Err(error) if error == Errno::NOSYS || error == Errno::INVAL => {
                return Err(ProcessSupervisorError::UnsupportedPlatform);
            }
            Err(_) => return Err(ProcessSupervisorError::ObservationUnavailable),
        };

        bind_pidfd(birth, pidfd)
    }
}

/// Open a pidfd for a just-spawned child before any fallible observation.
#[cfg(target_os = "linux")]
pub(crate) fn open_unbound_pidfd(pid: u64) -> Result<UnboundProcessPidfd, ProcessSupervisorError> {
    use rustix::{
        io::Errno,
        process::{Pid, PidfdFlags, pidfd_open},
    };

    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(ProcessSupervisorError::InvalidBirthEvidence)?;
    let pidfd = pidfd_open(pid, PidfdFlags::NONBLOCK).map_err(|error| {
        if error == Errno::NOSYS || error == Errno::INVAL {
            ProcessSupervisorError::UnsupportedPlatform
        } else {
            ProcessSupervisorError::ObservationUnavailable
        }
    })?;
    Ok(UnboundProcessPidfd { pidfd })
}

/// Verify pidfd support before a child is spawned. The fixed harness has no
/// safe cleanup primitive if the kernel cannot provide a pidfd for its child.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_pidfd_available() -> Result<(), ProcessSupervisorError> {
    let _ = open_unbound_pidfd(u64::from(std::process::id()))?;
    Ok(())
}

#[cfg(target_os = "linux")]
impl UnboundProcessPidfd {
    pub(crate) fn bind_retaining_on_failure(
        self,
        birth: ProcessBirthEvidence,
    ) -> Result<ProcessInspection, UnboundBindFailure> {
        let cleanup_pidfd = match self.pidfd.try_clone() {
            Ok(pidfd) => pidfd,
            Err(_) => {
                return Err(UnboundBindFailure {
                    error: ProcessSupervisorError::ObservationUnavailable,
                    custody: self,
                });
            }
        };
        match bind_pidfd(birth, self.pidfd) {
            Ok(inspection) => Ok(inspection),
            Err(error) => Err(UnboundBindFailure {
                error,
                custody: UnboundProcessPidfd {
                    pidfd: cleanup_pidfd,
                },
            }),
        }
    }

    /// Bind the handle to complete birth evidence before retaining it.
    pub(crate) fn bind(
        self,
        birth: ProcessBirthEvidence,
    ) -> Result<ProcessInspection, ProcessSupervisorError> {
        match self.bind_retaining_on_failure(birth) {
            Ok(inspection) => Ok(inspection),
            Err(failure) => {
                let cleanup = failure.custody.terminate_unverified();
                if cleanup.is_ok() {
                    Err(failure.error)
                } else {
                    Err(ProcessSupervisorError::TerminationUnavailable)
                }
            }
        }
    }

    /// Terminate the exact pidfd-bound process after a qualification failure.
    /// No birth evidence is available in this path, but the kernel pidfd still
    /// prevents PID reuse from redirecting the signal.
    pub(crate) fn terminate_unverified(&self) -> Result<(), ProcessSupervisorError> {
        use rustix::{
            io::Errno,
            process::{Signal, pidfd_send_signal},
        };

        if !pidfd_is_live(&self.pidfd)? {
            return Ok(());
        }
        match pidfd_send_signal(&self.pidfd, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => {}
            Err(error) if error == Errno::NOSYS || error == Errno::INVAL => {
                return Err(ProcessSupervisorError::UnsupportedPlatform);
            }
            Err(_) => return Err(ProcessSupervisorError::TerminationUnavailable),
        }
        if wait_for_exit(&self.pidfd)? {
            Ok(())
        } else {
            Err(ProcessSupervisorError::TerminationUnavailable)
        }
    }
}

#[cfg(target_os = "linux")]
fn bind_pidfd(
    birth: ProcessBirthEvidence,
    pidfd: std::os::fd::OwnedFd,
) -> Result<ProcessInspection, ProcessSupervisorError> {
    use std::os::fd::AsRawFd;

    validate_pidfd(&pidfd, pid_i32(&birth)?)?;
    if !pidfd_is_live(&pidfd)? {
        return Ok(ProcessInspection::Absent(TrustedProcessObservation {
            birth,
            outcome: ProcessObservationKind::Absent,
        }));
    }
    verify_birth(&birth, pidfd.as_raw_fd())?;
    validate_pidfd(&pidfd, pid_i32(&birth)?)?;
    if !pidfd_is_live(&pidfd)? {
        return Ok(ProcessInspection::Absent(TrustedProcessObservation {
            birth,
            outcome: ProcessObservationKind::Absent,
        }));
    }
    Ok(ProcessInspection::Live(ProcessInspector { birth, pidfd }))
}

impl ProcessInspector {
    /// Open and validate a process from the complete birth evidence bundle.
    /// This associated form keeps the sealed entry point discoverable to the
    /// recovery adapter while retaining the explicit `ProcessInspection`
    /// live/absent distinction.
    pub(crate) fn inspect(
        birth: ProcessBirthEvidence,
    ) -> Result<ProcessInspection, ProcessSupervisorError> {
        inspect(birth)
    }

    /// Convert a live inspector into a pidfd-bound terminator.
    pub(crate) fn terminator(self) -> ProcessTerminator {
        ProcessTerminator {
            birth: self.birth,
            #[cfg(target_os = "linux")]
            pidfd: self.pidfd,
        }
    }

    /// Consume the inspector into one final trusted live observation.
    pub(crate) fn observe(self) -> Result<TrustedProcessObservation, ProcessSupervisorError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
            Err(ProcessSupervisorError::UnsupportedPlatform)
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            validate_pidfd(&self.pidfd, pid_i32(&self.birth)?)?;
            verify_birth(&self.birth, self.pidfd.as_raw_fd())?;
            if !pidfd_is_live(&self.pidfd)? {
                return Ok(TrustedProcessObservation {
                    birth: self.birth.clone(),
                    outcome: ProcessObservationKind::Absent,
                });
            }
            Ok(TrustedProcessObservation {
                birth: self.birth,
                outcome: ProcessObservationKind::Live,
            })
        }
    }
}

impl ProcessTerminator {
    /// Build a terminator only from an already inspected live process.
    pub(crate) fn from_inspector(inspector: ProcessInspector) -> Self {
        inspector.terminator()
    }

    /// Send SIGKILL through the bound pidfd and wait for that same process to
    /// become observable as exited.  There is intentionally no PID fallback.
    pub(crate) fn terminate(
        &mut self,
    ) -> Result<TrustedProcessObservation, ProcessSupervisorError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
            Err(ProcessSupervisorError::UnsupportedPlatform)
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::{
                io::Errno,
                process::{Signal, pidfd_send_signal},
            };
            use std::os::fd::AsRawFd;

            validate_pidfd(&self.pidfd, pid_i32(&self.birth)?)?;
            verify_birth(&self.birth, self.pidfd.as_raw_fd())?;
            if !pidfd_is_live(&self.pidfd)? {
                return Ok(TrustedProcessObservation {
                    birth: self.birth.clone(),
                    outcome: ProcessObservationKind::Absent,
                });
            }
            match pidfd_send_signal(&self.pidfd, Signal::KILL) {
                Ok(()) => {}
                Err(error) if error == Errno::SRCH => {
                    return Ok(TrustedProcessObservation {
                        birth: self.birth.clone(),
                        outcome: ProcessObservationKind::Absent,
                    });
                }
                Err(error) if error == Errno::NOSYS || error == Errno::INVAL => {
                    return Err(ProcessSupervisorError::UnsupportedPlatform);
                }
                Err(_) => return Err(ProcessSupervisorError::TerminationUnavailable),
            }
            if !wait_for_exit(&self.pidfd)? {
                return Err(ProcessSupervisorError::TerminationUnavailable);
            }
            Ok(TrustedProcessObservation {
                birth: self.birth.clone(),
                outcome: ProcessObservationKind::Terminated,
            })
        }
    }
}

#[cfg(target_os = "linux")]
fn pid_i32(birth: &ProcessBirthEvidence) -> Result<i32, ProcessSupervisorError> {
    i32::try_from(birth.pid.get()).map_err(|_| ProcessSupervisorError::InvalidBirthEvidence)
}

#[cfg(target_os = "linux")]
fn validate_pidfd<Fd: std::os::fd::AsFd>(
    pidfd: &Fd,
    expected_pid: i32,
) -> Result<(), ProcessSupervisorError> {
    use std::{fs, os::fd::AsRawFd, path::PathBuf};

    if !pidfd_is_live(pidfd)? {
        return Ok(());
    }
    let fdinfo = PathBuf::from("/proc/self/fdinfo").join(pidfd.as_fd().as_raw_fd().to_string());
    let text =
        fs::read_to_string(fdinfo).map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    let observed = text
        .lines()
        .filter_map(|line| line.strip_prefix("Pid:").map(str::trim))
        .collect::<Vec<_>>();
    if observed.len() != 1 || observed[0].parse::<i32>().ok() != Some(expected_pid) {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn pidfd_is_live<Fd: std::os::fd::AsFd>(pidfd: &Fd) -> Result<bool, ProcessSupervisorError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let mut descriptors = [PollFd::new(pidfd, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ready = poll(&mut descriptors, Some(&timeout))
        .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    Ok(ready == 0 && descriptors[0].revents().is_empty())
}

#[cfg(target_os = "linux")]
fn wait_for_exit<Fd: std::os::fd::AsFd>(pidfd: &Fd) -> Result<bool, ProcessSupervisorError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let mut descriptors = [PollFd::new(pidfd, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: TERMINATION_WAIT_SECONDS,
        tv_nsec: 0,
    };
    let ready = poll(&mut descriptors, Some(&timeout))
        .map_err(|_| ProcessSupervisorError::TerminationUnavailable)?;
    Ok(ready > 0 && !descriptors[0].revents().is_empty())
}

#[cfg(target_os = "linux")]
fn verify_birth(birth: &ProcessBirthEvidence, pidfd: i32) -> Result<(), ProcessSupervisorError> {
    use std::{fs, io::Read, os::unix::fs::MetadataExt, path::PathBuf};

    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    if format!("boot:{}", boot.trim()) != birth.boot_identity {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }

    let pid = birth.pid.get().to_string();
    let proc_root = PathBuf::from("/proc").join(pid);
    let start_ticks = read_start_ticks(&proc_root)?;
    if start_ticks != birth.start_ticks.get() {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }
    let executable = proc_root.join("exe");
    let metadata =
        fs::metadata(&executable).map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    if metadata.dev() != birth.executable_device || metadata.ino() != birth.executable_inode {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }
    let length = metadata.len();
    if length > MAX_EXECUTABLE_BYTES {
        return Err(ProcessSupervisorError::ObservationUnavailable);
    }
    let mut file =
        fs::File::open(&executable).map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    if Sha256Digest::hash(bytes) != birth.executable_digest {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }
    if read_start_ticks(&proc_root)? != birth.start_ticks.get() {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }
    let cgroup = fs::read(proc_root.join("cgroup"))
        .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    if Sha256Digest::hash(cgroup) != birth.cgroup_digest {
        return Err(ProcessSupervisorError::BirthEvidenceMismatch);
    }
    verify_no_descendants(&proc_root, birth.cgroup_digest)?;
    let _ = pidfd;
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_no_descendants(
    proc_root: &std::path::Path,
    expected_cgroup: Sha256Digest,
) -> Result<(), ProcessSupervisorError> {
    let children = std::fs::read_to_string(
        proc_root
            .join("task")
            .join(
                proc_root
                    .file_name()
                    .ok_or(ProcessSupervisorError::ObservationUnavailable)?,
            )
            .join("children"),
    )
    .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    for child in children.split_whitespace() {
        let child_root = std::path::PathBuf::from("/proc").join(child);
        let child_cgroup = std::fs::read(child_root.join("cgroup"))
            .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
        if Sha256Digest::hash(child_cgroup) != expected_cgroup {
            return Err(ProcessSupervisorError::BirthEvidenceMismatch);
        }
        return Err(ProcessSupervisorError::DescendantsPresent);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_start_ticks(proc_root: &std::path::Path) -> Result<u64, ProcessSupervisorError> {
    let stat = std::fs::read_to_string(proc_root.join("stat"))
        .map_err(|_| ProcessSupervisorError::ObservationUnavailable)?;
    let closing_comm = stat
        .rfind(')')
        .ok_or(ProcessSupervisorError::ObservationUnavailable)?;
    stat[closing_comm + 1..]
        .split_whitespace()
        .nth(19)
        .ok_or(ProcessSupervisorError::ObservationUnavailable)?
        .parse::<u64>()
        .ok()
        .filter(|ticks| *ticks > 0)
        .ok_or(ProcessSupervisorError::ObservationUnavailable)
}

fn is_boot_identity(value: &str) -> bool {
    let Some(uuid) = value.strip_prefix("boot:") else {
        return false;
    };
    if uuid.len() != 36 {
        return false;
    }
    uuid.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
        }
    }) && uuid.bytes().any(|byte| byte != b'0' && byte != b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_requires_complete_nonzero_birth_values() {
        let digest = Sha256Digest::hash(b"x");
        assert!(
            ProcessBirthEvidence::new(0, "boot:bad".to_owned(), 1, digest, 1, 1, digest).is_err()
        );
        assert!(
            ProcessBirthEvidence::new(1, "boot:bad".to_owned(), 1, digest, 1, 1, digest).is_err()
        );
        assert!(
            ProcessBirthEvidence::new(
                1,
                "boot:01234567-89ab-4def-8123-456789abcdef".to_owned(),
                0,
                digest,
                1,
                1,
                digest
            )
            .is_err()
        );
    }

    #[test]
    fn process_evidence_debug_is_sealed_from_pid_and_birth_identity() {
        let evidence = ProcessBirthEvidence::fixture_for_pid(42);
        let debug = format!("{evidence:?}");

        assert!(debug.contains("ProcessBirthEvidence"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("42"));
        assert!(!debug.contains("boot:01234567-89ab-4def-8123-456789abcdef"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unsupported_birth_or_pidfd_never_falls_back_to_raw_signalling() {
        let evidence = ProcessBirthEvidence::fixture_for_pid(u64::MAX);
        assert!(matches!(
            inspect(evidence),
            Err(ProcessSupervisorError::InvalidBirthEvidence
                | ProcessSupervisorError::ObservationUnavailable)
                | Ok(ProcessInspection::Absent(_))
        ));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_targets_fail_closed_before_process_access() {
        assert!(matches!(
            inspect(ProcessBirthEvidence::fixture_for_pid(1)),
            Err(ProcessSupervisorError::UnsupportedPlatform)
        ));
    }
}
