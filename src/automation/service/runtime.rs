#[cfg(target_os = "linux")]
use std::{
    fs,
    os::fd::OwnedFd,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::Instant,
};

#[cfg(target_os = "linux")]
use super::supervisor::{
    DrainTrigger, FinalizationError, ServiceSupervisor, SignalDrainHook, SupervisorError,
    SupervisorState,
};
use super::{ServiceError, ServiceLifecycleStatus};
use crate::{config::AppPaths, model::InstallationUid};

#[cfg(target_os = "linux")]
use super::AutomationService;
#[cfg(target_os = "linux")]
use crate::automation::{
    authority::PreparedAuthority,
    contracts::UtcTimestamp,
    lease::{ClockSample, MonotonicMoment, ServiceClockGeneration},
    store::ServiceStartEvidence,
};

#[cfg(target_os = "linux")]
pub(crate) struct LinuxServiceListener {
    pub(crate) socket_fd: OwnedFd,
    socket_path: PathBuf,
    socket_identity: (u64, u64),
}

#[cfg(target_os = "linux")]
impl LinuxServiceListener {
    pub(crate) fn bind(path: &Path) -> Result<Self, ServiceError> {
        if !path.is_absolute() {
            return Err(ServiceError::InvalidRequest);
        }
        if path.exists() || path.symlink_metadata().is_ok() {
            return Err(ServiceError::InvalidRequest);
        }
        let socket_fd = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|_| ServiceError::InvalidRequest)?;
        let socket_addr =
            rustix::net::SocketAddrUnix::new(path).map_err(|_| ServiceError::InvalidRequest)?;
        rustix::net::bind(&socket_fd, &socket_addr).map_err(|_| ServiceError::InvalidRequest)?;
        rustix::net::listen(&socket_fd, 16).map_err(|_| ServiceError::InvalidRequest)?;
        // The descriptor refers to the socket endpoint, while the control
        // boundary is the pathname clients discover. Set permissions on the
        // bound pathname and validate that exact inode immediately below.
        // The parent directory is owner-controlled by AppPaths, and any
        // replacement is rejected by the inode/type check.
        rustix::fs::chmod(
            path,
            rustix::fs::Mode::OWNER_READ | rustix::fs::Mode::OWNER_WRITE,
        )
        .map_err(|_| ServiceError::InvalidRequest)?;
        let socket_metadata =
            fs::symlink_metadata(path).map_err(|_| ServiceError::InvalidRequest)?;
        let effective_uid = rustix::process::geteuid().as_raw();
        if !socket_metadata.file_type().is_socket()
            || socket_metadata.uid() != effective_uid
            || (socket_metadata.mode() & 0o7777) != 0o600
        {
            return Err(ServiceError::InvalidRequest);
        }
        Ok(Self {
            socket_fd,
            socket_path: path.to_path_buf(),
            socket_identity: (socket_metadata.dev(), socket_metadata.ino()),
        })
    }

    pub(crate) fn try_accept_authenticated(
        &self,
        authority: &PreparedAuthority,
    ) -> Result<
        Option<crate::automation::attestation::LinuxAuthenticatedChannel<OwnedFd>>,
        ServiceError,
    > {
        match rustix::net::accept_with(
            &self.socket_fd,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        ) {
            Ok(accepted_fd) => {
                let channel = crate::automation::attestation::LinuxAuthenticatedChannel::new(
                    accepted_fd,
                    authority,
                )
                .map_err(|_| ServiceError::CallerUnauthenticated)?;
                Ok(Some(channel))
            }
            Err(rustix::io::Errno::AGAIN) => Ok(None),
            Err(_) => Err(ServiceError::InvalidRequest),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxServiceListener {
    fn drop(&mut self) {
        let is_our_socket = fs::symlink_metadata(&self.socket_path)
            .map(|metadata| {
                metadata.file_type().is_socket()
                    && (metadata.dev(), metadata.ino()) == self.socket_identity
            })
            .unwrap_or(false);
        if is_our_socket {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(target_os = "linux")]
fn listener_qualified(authority: &PreparedAuthority, evidence: &ServiceStartEvidence) -> bool {
    // The service may expose its authenticated listener when every configured
    // controller has the Linux peer policy required by the message-scoped
    // receiver. This is only control-plane admission; provider and execution
    // qualification remain separate gates.
    !authority.controllers().is_empty()
        && authority
            .controllers()
            .iter()
            .all(|controller| controller.linux_peer_policy().is_some())
        && {
            let _ = evidence;
            true
        }
}

#[cfg(target_os = "linux")]
struct LinuxServiceRuntime {
    epoch: Instant,
    service: AutomationService,
    listener: LinuxServiceListener,
    generation: ServiceClockGeneration,
}

#[cfg(target_os = "linux")]
impl LinuxServiceRuntime {
    fn open(paths: &AppPaths, installation_uid: &InstallationUid) -> Result<Self, ServiceError> {
        // Authority and boot evidence are read before opening the lease store
        // or publishing a socket. The listener remains the final
        // message-scoped authentication gate.
        let epoch = Instant::now();
        let authority = PreparedAuthority::load(paths, installation_uid)
            .map_err(|_| ServiceError::InvalidRequest)?;
        let boot_id = read_boot_id().map_err(|_| ServiceError::InvalidRequest)?;
        let evidence = ServiceStartEvidence::new(&boot_id)?;
        if !listener_qualified(&authority, &evidence) {
            return Err(ServiceError::UnsupportedPlatform);
        }
        let wall = sample_wall().map_err(|_| ServiceError::InvalidRequest)?;
        let service = AutomationService::open_with_clock(
            paths,
            installation_uid,
            authority,
            &wall,
            evidence,
            MonotonicMoment::from_duration_since_epoch(epoch.elapsed()),
        )?;
        let generation = service.service_clock_generation();
        if generation.get() == 0 {
            return Err(ServiceError::InvalidRequest);
        }

        if let Some(marker) = validate_stop_marker(&paths.automation_stop_request())? {
            remove_stop_marker(&paths.automation_stop_request(), marker)?;
        }

        let listener = LinuxServiceListener::bind(&paths.automation_controller_socket())?;
        make_nonblocking(&listener)?;

        Ok(Self {
            epoch,
            service,
            listener,
            generation,
        })
    }

    fn sample_clock(&self) -> Result<ClockSample, ServiceError> {
        let wall = sample_wall()?;
        Ok(ClockSample::new(
            wall,
            MonotonicMoment::from_duration_since_epoch(self.epoch.elapsed()),
            self.generation,
        ))
    }
}

#[cfg(target_os = "linux")]
fn read_boot_id() -> Result<String, ServiceError> {
    use std::io::Read;

    let file = fs::File::open("/proc/sys/kernel/random/boot_id")
        .map_err(|_| ServiceError::InvalidRequest)?;
    let mut buf = Vec::new();
    (&file)
        .take(38)
        .read_to_end(&mut buf)
        .map_err(|_| ServiceError::InvalidRequest)?;

    let n = buf.len();
    if n != 36 && n != 37 {
        return Err(ServiceError::InvalidRequest);
    }
    if n == 37 && buf[36] != b'\n' {
        return Err(ServiceError::InvalidRequest);
    }
    let s = std::str::from_utf8(&buf[..36]).map_err(|_| ServiceError::InvalidRequest)?;
    let evidence = ServiceStartEvidence::new(s).map_err(|_| ServiceError::InvalidRequest)?;
    drop(evidence);
    Ok(s.to_string())
}

#[cfg(target_os = "linux")]
fn sample_wall() -> Result<UtcTimestamp, ServiceError> {
    let now = time::OffsetDateTime::now_utc();
    let formatted = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    UtcTimestamp::parse(&formatted).map_err(|_| ServiceError::InvalidRequest)
}

#[cfg(target_os = "linux")]
fn make_nonblocking(listener: &LinuxServiceListener) -> Result<(), ServiceError> {
    let flags =
        rustix::fs::fcntl_getfl(&listener.socket_fd).map_err(|_| ServiceError::InvalidRequest)?;
    rustix::fs::fcntl_setfl(&listener.socket_fd, flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|_| ServiceError::InvalidRequest)?;
    let readback =
        rustix::fs::fcntl_getfl(&listener.socket_fd).map_err(|_| ServiceError::InvalidRequest)?;
    if readback.contains(rustix::fs::OFlags::NONBLOCK) {
        Ok(())
    } else {
        Err(ServiceError::InvalidRequest)
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct StopMarker {
    dev: u64,
    ino: u64,
    len: u64,
    uid: u32,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[cfg(target_os = "linux")]
fn snapshot_metadata(metadata: &fs::Metadata) -> Result<StopMarker, ServiceError> {
    if !metadata.is_file() {
        return Err(ServiceError::InvalidRequest);
    }

    let effective_uid = rustix::process::geteuid().as_raw();
    if metadata.uid() != effective_uid {
        return Err(ServiceError::InvalidRequest);
    }

    if (metadata.mode() & 0o7777) != 0o600 {
        return Err(ServiceError::InvalidRequest);
    }

    if metadata.len() != 5 {
        return Err(ServiceError::InvalidRequest);
    }

    Ok(StopMarker {
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        uid: metadata.uid(),
        mode: metadata.mode() & 0o7777,
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_stop_marker(path: &Path) -> Result<Option<StopMarker>, ServiceError> {
    use std::io::Read;

    let initial_metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ServiceError::InvalidRequest),
    };
    let initial_snapshot = snapshot_metadata(&initial_metadata)?;

    let owned_fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| ServiceError::InvalidRequest)?;
    let mut file = fs::File::from(owned_fd);

    let opened_metadata = file.metadata().map_err(|_| ServiceError::InvalidRequest)?;
    let opened_snapshot = snapshot_metadata(&opened_metadata)?;
    if opened_snapshot != initial_snapshot {
        return Err(ServiceError::InvalidRequest);
    }

    let mut buf = Vec::new();
    (&mut file)
        .take(6)
        .read_to_end(&mut buf)
        .map_err(|_| ServiceError::InvalidRequest)?;
    if buf.len() != 5 || buf != b"stop\n" {
        return Err(ServiceError::InvalidRequest);
    }

    let final_metadata = file.metadata().map_err(|_| ServiceError::InvalidRequest)?;
    let final_snapshot = snapshot_metadata(&final_metadata)?;
    let final_path_metadata =
        fs::symlink_metadata(path).map_err(|_| ServiceError::InvalidRequest)?;
    let final_path_snapshot = snapshot_metadata(&final_path_metadata)?;
    if final_snapshot != initial_snapshot || final_path_snapshot != initial_snapshot {
        return Err(ServiceError::InvalidRequest);
    }

    Ok(Some(initial_snapshot))
}

#[cfg(target_os = "linux")]
fn remove_stop_marker(path: &Path, expected: StopMarker) -> Result<(), ServiceError> {
    let observed = validate_stop_marker(path)?;
    if observed != Some(expected) {
        return Err(ServiceError::InvalidRequest);
    }

    let final_metadata = fs::symlink_metadata(path).map_err(|_| ServiceError::InvalidRequest)?;
    let final_snapshot = snapshot_metadata(&final_metadata)?;
    if final_snapshot != expected {
        return Err(ServiceError::InvalidRequest);
    }

    fs::remove_file(path).map_err(|_| ServiceError::InvalidRequest)
}

#[cfg(target_os = "linux")]
fn supervisor_error(error: SupervisorError) -> ServiceError {
    match error {
        SupervisorError::UnsupportedPlatform => ServiceError::UnsupportedPlatform,
        SupervisorError::InvalidTransition | SupervisorError::SignalRegistration => {
            ServiceError::InvalidRequest
        }
    }
}

#[cfg(target_os = "linux")]
fn finalize_draining_runtime(
    runtime: &mut LinuxServiceRuntime,
    supervisor: &mut ServiceSupervisor,
) -> Result<(), ServiceError> {
    supervisor
        .finalize(|| {
            let clock = runtime.sample_clock()?;
            runtime.service.finish_held_fixed_harnesses(&clock)
        })
        .map(|_| ())
        .map_err(|error| match error {
            FinalizationError::NotDraining => ServiceError::InvalidRequest,
            FinalizationError::Failed(error) => error,
        })
}

pub(crate) fn start_service(
    paths: &AppPaths,
    installation_uid: &InstallationUid,
    once: bool,
) -> Result<(), ServiceError> {
    #[cfg(target_os = "linux")]
    {
        let mut supervisor = ServiceSupervisor::new().map_err(supervisor_error)?;
        let signal_hook = SignalDrainHook::new().map_err(supervisor_error)?;
        // Keep registration scoped to this synchronous service invocation. The
        // callback only flips an atomic bit; all listener/store cleanup remains
        // in this loop, where the existing fail-closed ordering is preserved.
        let _signal_registration = signal_hook.register().map_err(supervisor_error)?;
        let mut runtime = LinuxServiceRuntime::open(paths, installation_uid)?;
        supervisor.mark_ready().map_err(supervisor_error)?;
        loop {
            let clock = runtime.sample_clock()?;
            runtime.service.reap_exited_fixed_harnesses(&clock)?;

            // Validate the marker before consulting the signal bit, matching
            // the pre-supervisor stop-marker behavior when both requests race.
            let stop_marker = validate_stop_marker(&paths.automation_stop_request())?;
            let drain_trigger = if stop_marker.is_some() {
                Some(DrainTrigger::StopMarker)
            } else if signal_hook.take_request() {
                Some(DrainTrigger::TerminationSignal)
            } else {
                None
            };
            if let Some(trigger) = drain_trigger {
                let _ = supervisor.request_drain(trigger);
            }

            if supervisor.state() == SupervisorState::Draining {
                finalize_draining_runtime(&mut runtime, &mut supervisor)?;
                if supervisor.drain_trigger() == Some(DrainTrigger::StopMarker) {
                    let marker = stop_marker.ok_or(ServiceError::InvalidRequest)?;
                    remove_stop_marker(&paths.automation_stop_request(), marker)?;
                }
                return Ok(());
            }

            let clock = runtime.sample_clock()?;
            match runtime
                .service
                .try_accept_and_respond(&runtime.listener, &clock)
            {
                Ok(true) => {
                    if once {
                        // `once` is a normal bounded completion rather than an
                        // external drain trigger. Preserve its existing
                        // finalization and return semantics exactly.
                        let final_clock = runtime.sample_clock()?;
                        runtime.service.finish_held_fixed_harnesses(&final_clock)?;
                        return Ok(());
                    }
                }
                Ok(false) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(error) => return Err(error),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, installation_uid, once);
        Err(ServiceError::UnsupportedPlatform)
    }
}

#[allow(clippy::unnecessary_wraps)]
pub(crate) fn service_status(paths: &AppPaths) -> Result<ServiceLifecycleStatus, ServiceError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        Ok(ServiceLifecycleStatus::Unsupported)
    }

    #[cfg(target_os = "linux")]
    {
        let socket_path = paths.automation_controller_socket();
        let effective_uid = rustix::process::geteuid().as_raw();
        match fs::symlink_metadata(&socket_path) {
            Ok(metadata) => {
                if metadata.file_type().is_socket()
                    && metadata.uid() == effective_uid
                    && (metadata.mode() & 0o7777) == 0o600
                {
                    // A socket can survive SIGKILL. Re-check the current owner
                    // configuration and boot evidence before reporting a
                    // running listener; an orphaned or stale socket is unsafe.
                    let metadata_store = crate::config::MetadataStore::new(paths.clone());
                    let qualified = metadata_store
                        .load_config()
                        .ok()
                        .and_then(|config| {
                            PreparedAuthority::load(paths, &config.installation_uid).ok()
                        })
                        .and_then(|authority| {
                            read_boot_id().ok().and_then(|boot_id| {
                                ServiceStartEvidence::new(&boot_id)
                                    .ok()
                                    .map(|evidence| listener_qualified(&authority, &evidence))
                            })
                        })
                        .unwrap_or(false);
                    // A fresh CLOEXEC connection distinguishes a live listener
                    // from a pathname left behind after an abrupt exit.
                    if qualified && service_socket_accepting(&socket_path) {
                        Ok(ServiceLifecycleStatus::Running)
                    } else {
                        Ok(ServiceLifecycleStatus::Unsafe)
                    }
                } else {
                    Ok(ServiceLifecycleStatus::Unsafe)
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(ServiceLifecycleStatus::Stopped)
            }
            Err(_) => Ok(ServiceLifecycleStatus::Unsafe),
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn service_socket_accepting(path: &Path) -> bool {
    let socket = match rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    ) {
        Ok(socket) => socket,
        Err(_) => return false,
    };
    let address = match rustix::net::SocketAddrUnix::new(path) {
        Ok(address) => address,
        Err(_) => return false,
    };
    rustix::net::connect(&socket, &address).is_ok()
}

#[allow(clippy::unnecessary_wraps)]
pub(crate) fn request_service_stop(
    paths: &AppPaths,
) -> Result<ServiceLifecycleStatus, ServiceError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        Ok(ServiceLifecycleStatus::Unsupported)
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::Write;

        let status = service_status(paths)?;
        if status != ServiceLifecycleStatus::Running {
            return Ok(status);
        }

        let stop_marker = paths.automation_stop_request();
        match validate_stop_marker(&stop_marker) {
            Ok(Some(_)) => return Ok(ServiceLifecycleStatus::Running),
            Ok(None) => {}
            Err(_) => return Ok(ServiceLifecycleStatus::Unsafe),
        }

        let effective_uid = rustix::process::geteuid().as_raw();
        match rustix::fs::open(
            &stop_marker,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::OWNER_READ | rustix::fs::Mode::OWNER_WRITE,
        ) {
            Ok(fd) => {
                let file = fs::File::from(fd);
                let metadata = match file.metadata() {
                    Ok(metadata) => metadata,
                    Err(_) => return Err(ServiceError::InvalidRequest),
                };
                let dev = metadata.dev();
                let ino = metadata.ino();

                let result: Result<ServiceLifecycleStatus, ServiceError> = (|| {
                    if rustix::fs::fchmod(
                        &file,
                        rustix::fs::Mode::OWNER_READ | rustix::fs::Mode::OWNER_WRITE,
                    )
                    .is_err()
                    {
                        return Err(ServiceError::InvalidRequest);
                    }

                    let metadata = match file.metadata() {
                        Ok(metadata) => metadata,
                        Err(_) => return Err(ServiceError::InvalidRequest),
                    };
                    if !metadata.is_file()
                        || metadata.uid() != effective_uid
                        || (metadata.mode() & 0o7777) != 0o600
                    {
                        return Err(ServiceError::InvalidRequest);
                    }

                    if file.write_all(b"stop\n").is_err() || file.sync_all().is_err() {
                        return Err(ServiceError::InvalidRequest);
                    }

                    match validate_stop_marker(&stop_marker) {
                        Ok(Some(marker)) if marker.dev == dev && marker.ino == ino => {
                            Ok(ServiceLifecycleStatus::Running)
                        }
                        _ => Err(ServiceError::InvalidRequest),
                    }
                })();

                if result.is_err() {
                    if let Ok(cleanup_metadata) = fs::symlink_metadata(&stop_marker) {
                        if cleanup_metadata.is_file()
                            && cleanup_metadata.dev() == dev
                            && cleanup_metadata.ino() == ino
                        {
                            let _ = fs::remove_file(&stop_marker);
                        }
                    }
                }
                result
            }
            Err(rustix::io::Errno::EXIST) => match validate_stop_marker(&stop_marker) {
                Ok(Some(_)) => Ok(ServiceLifecycleStatus::Running),
                _ => Ok(ServiceLifecycleStatus::Unsafe),
            },
            Err(_) => Err(ServiceError::InvalidRequest),
        }
    }
}
