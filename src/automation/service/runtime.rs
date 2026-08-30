#[cfg(target_os = "linux")]
use std::{
    fs,
    os::fd::OwnedFd,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use super::channel::{
    ConnectionAction, ConnectionCapacity, ConnectionLoopBudget, ConnectionPermit, DispatchDecision,
    OneRecordState, ReadOutcome, RequestDeadline, WriteOutcome, decide_dispatch, send_if_current,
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
    pub(crate) fn bind(path: &Path, backlog: u16) -> Result<Self, ServiceError> {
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
        rustix::net::listen(&socket_fd, i32::from(backlog))
            .map_err(|_| ServiceError::InvalidRequest)?;
        // The descriptor refers to the socket endpoint, while the control
        // boundary is the pathname clients discover. Set permissions on the
        // bound pathname and validate that exact inode immediately below.
        // The parent directory is owner-controlled by AppPaths, and any
        // replacement is rejected by the inode/type check.
        rustix::fs::chmod(path, rustix::fs::Mode::from_raw_mode(0o600))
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

    pub(crate) fn try_accept(&self) -> Result<Option<OwnedFd>, ServiceError> {
        match rustix::net::accept_with(
            &self.socket_fd,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        ) {
            Ok(accepted_fd) => Ok(Some(accepted_fd)),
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
    /// Last complete wall/monotonic sample. Drain uses this conservative
    /// generation-bound value if a fresh wall sample is unavailable.
    last_valid_clock: ClockSample,
    pending: Vec<PendingConnection>,
    capacity: ConnectionCapacity,
    loop_budget: ConnectionLoopBudget,
}

#[cfg(target_os = "linux")]
struct PendingConnection {
    channel: crate::automation::attestation::LinuxAuthenticatedChannel<OwnedFd>,
    state: OneRecordState,
    response: Option<Vec<u8>>,
    request_deadline: Option<RequestDeadline>,
    _permit: ConnectionPermit,
}

#[cfg(target_os = "linux")]
impl LinuxServiceRuntime {
    fn open(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        once: bool,
    ) -> Result<Self, ServiceError> {
        // Authority and boot evidence are read before opening the lease store
        // or publishing a socket. The listener remains the final
        // message-scoped authentication gate.
        let epoch = Instant::now();
        let authority = PreparedAuthority::load(paths, installation_uid)
            .map_err(|_| ServiceError::InvalidRequest)?;
        let limits = authority.service_limits();
        let boot_id = read_boot_id().map_err(|_| ServiceError::InvalidRequest)?;
        let evidence = ServiceStartEvidence::new(&boot_id)?;
        if !listener_qualified(&authority, &evidence) {
            return Err(ServiceError::UnsupportedPlatform);
        }
        let wall = sample_wall().map_err(|_| ServiceError::InvalidRequest)?;
        let initial_monotonic = MonotonicMoment::from_duration_since_epoch(epoch.elapsed());
        let mut service = AutomationService::open_with_clock(
            paths,
            installation_uid,
            authority,
            &wall,
            evidence,
            initial_monotonic,
        )?;
        let generation = service.service_clock_generation();
        if generation.get() == 0 {
            return Err(ServiceError::InvalidRequest);
        }

        if let Some(marker) = validate_stop_marker(&paths.automation_stop_request())? {
            remove_stop_marker(&paths.automation_stop_request(), marker)?;
        }

        let listener = LinuxServiceListener::bind(
            &paths.automation_controller_socket(),
            limits.max_connections,
        )?;
        make_nonblocking(&listener)?;
        let process_start = read_process_start_time(std::process::id())?;
        let record = format!(
            "ctxlane-service-lock/v1\npid={}\nstart={}\nboot={}\nsocket_dev={}\nsocket_ino={}\n",
            std::process::id(),
            process_start,
            boot_id,
            listener.socket_identity.0,
            listener.socket_identity.1,
        );
        service.publish_service_lock_record(record.as_bytes())?;

        Ok(Self {
            epoch,
            service,
            listener,
            generation,
            last_valid_clock: ClockSample::new(wall, initial_monotonic, generation),
            pending: Vec::with_capacity(usize::from(limits.max_connections)),
            capacity: ConnectionCapacity::new(
                limits.max_connections,
                limits.max_connections_per_controller,
            ),
            loop_budget: ConnectionLoopBudget::new(once),
        })
    }

    fn sample_clock(&mut self) -> Result<ClockSample, ServiceError> {
        let wall = sample_wall()?;
        let clock = ClockSample::new(
            wall,
            MonotonicMoment::from_duration_since_epoch(self.epoch.elapsed()),
            self.generation,
        );
        self.last_valid_clock = clock.clone();
        Ok(clock)
    }

    fn accept_ready(&mut self, limit: usize) -> Result<usize, ServiceError> {
        let mut completed = 0;
        for _ in 0..limit {
            let Some(socket) = self.listener.try_accept()? else {
                break;
            };
            self.loop_budget.record_accepted();
            let now = Instant::now();
            let Some(mut permit) = self.capacity.try_accept() else {
                drop(socket);
                completed += 1;
                self.loop_budget.record_terminal();
                continue;
            };
            let channel = match crate::automation::attestation::LinuxAuthenticatedChannel::new(
                socket,
                &self.service.authority,
            ) {
                Ok(channel) => channel,
                Err(_) => {
                    self.service.record_authentication_failure(now);
                    completed += 1;
                    self.loop_budget.record_terminal();
                    continue;
                }
            };
            if permit.authenticate(channel.subject().clone()).is_err() {
                completed += 1;
                self.loop_budget.record_terminal();
                continue;
            }
            let timeout = Duration::from_millis(u64::from(
                self.service
                    .authority
                    .service_limits()
                    .read_timeout_milliseconds,
            ));
            self.pending.push(PendingConnection {
                channel,
                state: OneRecordState::accepted(now, timeout),
                response: None,
                request_deadline: None,
                _permit: permit,
            });
        }
        Ok(completed)
    }

    const fn once_complete(&self) -> bool {
        self.loop_budget.should_exit()
    }

    fn drive_connections(&mut self) -> Result<usize, ServiceError> {
        use rustix::event::{PollFd, PollFlags};

        let now = Instant::now();
        let nearest = self
            .pending
            .iter()
            .map(|pending| pending.state.deadline())
            .min();
        let wait = nearest.map_or(Duration::from_millis(50), |deadline| {
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50))
        });
        let timeout = rustix::event::Timespec {
            tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(wait.subsec_nanos()),
        };
        let mut polls = Vec::with_capacity(self.pending.len() + 1);
        polls.push(PollFd::new(&self.listener.socket_fd, PollFlags::IN));
        for pending in &self.pending {
            let interest = if pending.response.is_some() {
                PollFlags::OUT
            } else {
                PollFlags::IN
            };
            polls.push(PollFd::from_borrowed_fd(pending.channel.as_fd(), interest));
        }
        match rustix::event::poll(&mut polls, Some(&timeout)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => return Ok(0),
            Err(_) => return Err(ServiceError::InvalidRequest),
        }
        let listener_ready = polls[0]
            .revents()
            .intersects(PollFlags::IN | PollFlags::ERR | PollFlags::HUP);
        let ready: Vec<_> = polls[1..].iter().map(PollFd::revents).collect();
        drop(polls);

        // Existing authenticated work is always serviced before new accepts.
        // The listener is drained only after every ready/expired pending entry
        // has had its bounded turn below.
        let mut completed = 0;
        let mut index = ready.len();
        while index > 0 {
            index -= 1;
            let events = ready[index];
            let pending = &mut self.pending[index];
            let close = if pending.response.is_none() {
                let before_read = Instant::now();
                if !pending.state.begin_read(before_read) {
                    true
                } else if events.intersects(PollFlags::IN | PollFlags::ERR | PollFlags::HUP) {
                    let outcome = match pending.channel.receive_message(&self.service.authority) {
                        Ok(message) => {
                            let after_receive = Instant::now();
                            if pending.state.on_read(after_receive, ReadOutcome::Record)
                                != ConnectionAction::Dispatch
                            {
                                drop(message);
                                ReadOutcome::Malformed
                            } else {
                                let request_deadline =
                                    RequestDeadline::at(pending.state.deadline());
                                let deadline_guard = self
                                    .service
                                    .install_request_deadline(request_deadline.instant())?;
                                let before_dispatch = Instant::now();
                                let dispatch_clock = request_deadline
                                    .run_if_current(before_dispatch, sample_wall)
                                    .ok_or(ServiceError::Store(
                                        crate::automation::store::StoreError::RequestDeadlineExceeded,
                                    ))
                                    .and_then(|sample| sample)
                                    .map(|wall| {
                                    ClockSample::new(
                                        wall,
                                        MonotonicMoment::from_duration_since_epoch(
                                            self.epoch.elapsed(),
                                        ),
                                        self.generation,
                                    )
                                });
                                let response = match dispatch_clock {
                                    Ok(clock) => {
                                        self.last_valid_clock = clock.clone();
                                        request_deadline
                                            .run_if_current(Instant::now(), || {
                                                self.service.response_for_authenticated_message(
                                                    &message,
                                                    &clock,
                                                    crate::automation::profile_readiness::ProbeDeadline::at(
                                                        request_deadline.instant(),
                                                    ),
                                                )
                                            })
                                            .unwrap_or(Err(ServiceError::Store(
                                                crate::automation::store::StoreError::RequestDeadlineExceeded,
                                            )))
                                    }
                                    Err(error) => Err(error),
                                };
                                let deadline_vetoed =
                                    self.service.clear_request_deadline(&deadline_guard);
                                drop(message);
                                let deadline_vetoed = deadline_vetoed?;
                                let after_dispatch = Instant::now();
                                match decide_dispatch(
                                    deadline_vetoed,
                                    request_deadline,
                                    after_dispatch,
                                    response,
                                ) {
                                    DispatchDecision::Close => ReadOutcome::Malformed,
                                    DispatchDecision::Fatal(error) => return Err(error),
                                    DispatchDecision::Respond(response) => {
                                        if response.is_empty() {
                                            ReadOutcome::Malformed
                                        } else {
                                            pending.response = Some(response);
                                            pending.request_deadline = Some(request_deadline);
                                            pending.state.queue_response(
                                                after_dispatch,
                                                Duration::from_millis(u64::from(
                                                    self.service
                                                        .authority
                                                        .service_limits()
                                                        .write_timeout_milliseconds,
                                                )),
                                            );
                                            ReadOutcome::Record
                                        }
                                    }
                                }
                            }
                        }
                        Err(crate::automation::attestation::ChannelIoError::WouldBlock) => {
                            ReadOutcome::WouldBlock
                        }
                        Err(crate::automation::attestation::ChannelIoError::Closed) => {
                            ReadOutcome::Eof
                        }
                        Err(crate::automation::attestation::ChannelIoError::Rejected) => {
                            ReadOutcome::Malformed
                        }
                    };
                    match outcome {
                        ReadOutcome::Record => false,
                        _ => match pending.state.on_read(Instant::now(), outcome) {
                            ConnectionAction::Close => true,
                            ConnectionAction::WaitReadable => false,
                            ConnectionAction::Dispatch | ConnectionAction::WaitWritable => true,
                        },
                    }
                } else {
                    false
                }
            } else {
                let before_write = Instant::now();
                if !pending.state.begin_write(before_write) {
                    true
                } else if events.intersects(PollFlags::OUT | PollFlags::ERR | PollFlags::HUP) {
                    let response = pending.response.as_deref().unwrap_or_default();
                    let send = pending.request_deadline.and_then(|deadline| {
                        send_if_current(deadline, Instant::now(), || {
                            pending
                                .channel
                                .send_message(&self.service.authority, response)
                        })
                    });
                    let outcome = match send {
                        None => WriteOutcome::Failed,
                        Some(result) => match result {
                            Ok(()) => WriteOutcome::Sent,
                            Err(crate::automation::attestation::ChannelIoError::WouldBlock) => {
                                WriteOutcome::WouldBlock
                            }
                            Err(_) => WriteOutcome::Failed,
                        },
                    };
                    matches!(
                        pending.state.on_write(Instant::now(), outcome),
                        ConnectionAction::Close
                    )
                } else {
                    false
                }
            };
            if close {
                self.pending.swap_remove(index);
                completed += 1;
                self.loop_budget.record_terminal();
            }
        }
        if listener_ready {
            completed += self.accept_ready(self.loop_budget.accept_limit())?;
        }
        Ok(completed)
    }
}

#[cfg(target_os = "linux")]
fn read_process_start_time(pid: u32) -> Result<u64, ServiceError> {
    let value = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| ServiceError::InvalidRequest)?;
    let end = value.rfind(')').ok_or(ServiceError::InvalidRequest)?;
    value
        .get(end + 1..)
        .ok_or(ServiceError::InvalidRequest)?
        .split_whitespace()
        .nth(19)
        .ok_or(ServiceError::InvalidRequest)?
        .parse()
        .map_err(|_| ServiceError::InvalidRequest)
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
struct CustodyRetryPolicy {
    attempts: u32,
}

#[cfg(target_os = "linux")]
impl CustodyRetryPolicy {
    const FAST_RETRIES: u32 = 4;
    const MAX_DELAY: Duration = Duration::from_secs(1);

    const fn new() -> Self {
        Self { attempts: 0 }
    }

    fn next_delay(&mut self) -> Duration {
        let attempt = self.attempts;
        self.attempts = self.attempts.saturating_add(1);
        if attempt < Self::FAST_RETRIES {
            Duration::from_millis(10_u64 << attempt)
        } else {
            let exponent = (attempt - Self::FAST_RETRIES).min(6);
            Duration::from_millis(100_u64 << exponent).min(Self::MAX_DELAY)
        }
    }
}

#[cfg(target_os = "linux")]
fn finalize_draining_runtime(
    runtime: &mut LinuxServiceRuntime,
    supervisor: &mut ServiceSupervisor,
) -> Result<(), super::FinalizationFailures> {
    let mut accumulated = super::FinalizationFailures::default();
    let mut probe_pool_attempted = false;
    let mut first_failure_batch = true;
    let mut latest_retry_batch: Option<super::FinalizationFailures> = None;
    let mut custody_retry = CustodyRetryPolicy::new();
    loop {
        let (clock, clock_error) = match runtime.sample_clock() {
            Ok(clock) => (clock, None),
            Err(error) => (runtime.last_valid_clock.clone(), Some(error)),
        };
        let outcome = supervisor.finalize(|| {
            let mut failures = super::FinalizationFailures::default();
            if let Some(error) = clock_error {
                failures.push(error);
            }
            let mut harness_failures = runtime.service.finish_held_fixed_harnesses(&clock);
            failures.append(&mut harness_failures);
            if !probe_pool_attempted {
                probe_pool_attempted = true;
                if !crate::automation::profile_readiness::shutdown_bounded_probe_pool(
                    Duration::from_millis(50),
                ) {
                    failures.push(ServiceError::StoreFailed);
                }
            }
            if failures.is_empty() {
                Ok(())
            } else {
                Err(failures)
            }
        });
        match outcome {
            Ok(_) => {
                if let Some(mut latest) = latest_retry_batch.take() {
                    accumulated.append(&mut latest);
                }
                return if accumulated.is_empty() {
                    Ok(())
                } else {
                    Err(accumulated)
                };
            }
            Err(FinalizationError::NotDraining) => {
                accumulated.push(ServiceError::InvalidRequest);
                return Err(accumulated);
            }
            Err(FinalizationError::Failed(failures)) => {
                if runtime.service.has_unresolved_fixed_harness_custody() {
                    if first_failure_batch {
                        let mut failures = failures;
                        accumulated.append(&mut failures);
                        first_failure_batch = false;
                    } else {
                        latest_retry_batch = Some(failures);
                    }
                    let delay = custody_retry.next_delay();
                    // No in-scope guardian can safely accept an unjournaled
                    // live child. After a finite fast-retry phase, remain
                    // explicitly Draining and retry at a capped quiescent
                    // cadence until reap or exact durable STARTING handoff.
                    std::thread::sleep(delay);
                    continue;
                }
                let mut failures = failures;
                accumulated.append(&mut failures);
                // All failed holders were explicitly removed as
                // recovery-sealed while the store remained live. Complete
                // supervisor retention accounting with a successful empty
                // finalizer before returning the accumulated diagnosis.
                let _ = supervisor.finalize(|| Ok::<(), super::FinalizationFailures>(()));
                return Err(accumulated);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn terminate_after_runtime_failure(
    runtime: &mut LinuxServiceRuntime,
    supervisor: &mut ServiceSupervisor,
    primary: ServiceError,
) -> ServiceError {
    let _ = supervisor.request_drain(DrainTrigger::InternalFailure);
    match finalize_draining_runtime(runtime, supervisor) {
        Ok(()) => primary,
        Err(finalization) => ServiceError::with_finalization_failures(primary, finalization),
    }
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
        let mut runtime = LinuxServiceRuntime::open(paths, installation_uid, once)?;
        if let Err(error) = supervisor.mark_ready().map_err(supervisor_error) {
            return Err(terminate_after_runtime_failure(
                &mut runtime,
                &mut supervisor,
                error,
            ));
        }
        loop {
            let clock = match runtime.sample_clock() {
                Ok(clock) => clock,
                Err(error) => {
                    return Err(terminate_after_runtime_failure(
                        &mut runtime,
                        &mut supervisor,
                        error,
                    ));
                }
            };
            if let Err(error) = runtime.service.reap_exited_fixed_harnesses(&clock) {
                return Err(terminate_after_runtime_failure(
                    &mut runtime,
                    &mut supervisor,
                    error,
                ));
            }

            // Validate the marker before consulting the signal bit, matching
            // the pre-supervisor stop-marker behavior when both requests race.
            let stop_marker = match validate_stop_marker(&paths.automation_stop_request()) {
                Ok(marker) => marker,
                Err(error) => {
                    return Err(terminate_after_runtime_failure(
                        &mut runtime,
                        &mut supervisor,
                        error,
                    ));
                }
            };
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
                if let Err(failures) = finalize_draining_runtime(&mut runtime, &mut supervisor) {
                    return Err(ServiceError::finalization_failed(failures));
                }
                if supervisor.drain_trigger() == Some(DrainTrigger::StopMarker) {
                    let Some(marker) = stop_marker else {
                        return Err(terminate_after_runtime_failure(
                            &mut runtime,
                            &mut supervisor,
                            ServiceError::InvalidRequest,
                        ));
                    };
                    if let Err(error) = remove_stop_marker(&paths.automation_stop_request(), marker)
                    {
                        return Err(terminate_after_runtime_failure(
                            &mut runtime,
                            &mut supervisor,
                            error,
                        ));
                    }
                }
                return Ok(());
            }

            match runtime.drive_connections() {
                Ok(_) if runtime.once_complete() => {
                    // Once mode owns exactly one accepted OS connection and
                    // exits through the same exactly-once drain/finalizer as
                    // stop markers, signals, and internal failures.
                    let _ = supervisor.request_drain(DrainTrigger::OnceComplete);
                    if let Err(failures) = finalize_draining_runtime(&mut runtime, &mut supervisor)
                    {
                        return Err(ServiceError::finalization_failed(failures));
                    }
                    return Ok(());
                }
                Ok(_) => {}
                Err(primary) => {
                    return Err(terminate_after_runtime_failure(
                        &mut runtime,
                        &mut supervisor,
                        primary,
                    ));
                }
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
        let lock_path = paths.automation_service_lock();
        let effective_uid = rustix::process::geteuid().as_raw();
        let socket_metadata = fs::symlink_metadata(&socket_path);
        let lock_metadata = fs::symlink_metadata(&lock_path);
        let lock_metadata = match lock_metadata {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(match socket_metadata {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        ServiceLifecycleStatus::Stopped
                    }
                    _ => ServiceLifecycleStatus::Unsafe,
                });
            }
            Err(_) => return Ok(ServiceLifecycleStatus::Unsafe),
        };
        if crate::config::validate_secure_directory(&paths.automation_state_dir()).is_err() {
            return Ok(ServiceLifecycleStatus::Unsafe);
        }
        if crate::config::validate_sensitive_file(&lock_path).is_err()
            || !lock_metadata.is_file()
            || lock_metadata.uid() != effective_uid
            || (lock_metadata.mode() & 0o7777) != 0o600
            || lock_metadata.nlink() != 1
        {
            return Ok(ServiceLifecycleStatus::Unsafe);
        }
        let fd = match rustix::fs::open(
            &lock_path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => return Ok(ServiceLifecycleStatus::Unsafe),
        };
        let mut file = fs::File::from(fd);
        let opened = match file.metadata() {
            Ok(metadata) => metadata,
            Err(_) => return Ok(ServiceLifecycleStatus::Unsafe),
        };
        if (opened.dev(), opened.ino()) != (lock_metadata.dev(), lock_metadata.ino()) {
            return Ok(ServiceLifecycleStatus::Unsafe);
        }
        let Ok(record) = read_service_lock_record(&mut file) else {
            return Ok(ServiceLifecycleStatus::Unsafe);
        };
        let Some(owner) = parse_service_lock_record(&record) else {
            return Ok(ServiceLifecycleStatus::Unsafe);
        };
        match file.try_lock() {
            Err(fs::TryLockError::WouldBlock) => {}
            Ok(()) => {
                let _ = file.unlock();
                return Ok(match socket_metadata {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        ServiceLifecycleStatus::Stopped
                    }
                    _ => ServiceLifecycleStatus::Unsafe,
                });
            }
            Err(_) => return Ok(ServiceLifecycleStatus::Unsafe),
        }
        let Ok(socket_metadata) = socket_metadata else {
            return Ok(ServiceLifecycleStatus::Unsafe);
        };
        if !socket_metadata.file_type().is_socket()
            || socket_metadata.uid() != effective_uid
            || (socket_metadata.mode() & 0o7777) != 0o600
            || socket_metadata.nlink() != 1
        {
            return Ok(ServiceLifecycleStatus::Unsafe);
        }
        if owner.socket_identity != (socket_metadata.dev(), socket_metadata.ino())
            || read_boot_id().ok().as_deref() != Some(owner.boot_id.as_str())
            || read_process_start_time(owner.pid).ok() != Some(owner.process_start)
            || lock_holder_pid(&lock_metadata) != Some(owner.pid)
        {
            return Ok(ServiceLifecycleStatus::Unsafe);
        }
        let stable = double_collect_complete_status(|| {
            collect_complete_status_snapshot(
                &mut file,
                &lock_path,
                &socket_path,
                effective_uid,
                (opened.dev(), opened.ino()),
            )
        });
        if !stable.is_some_and(|snapshot| snapshot.record == record && snapshot.owner == owner) {
            return Ok(ServiceLifecycleStatus::Unsafe);
        }
        Ok(ServiceLifecycleStatus::Running)
    }
}

#[cfg(target_os = "linux")]
fn read_service_lock_record(file: &mut fs::File) -> Result<String, ()> {
    use std::io::{Read, Seek};

    file.rewind().map_err(|_| ())?;
    let mut record = String::new();
    file.take(513).read_to_string(&mut record).map_err(|_| ())?;
    (record.len() <= 512).then_some(record).ok_or(())
}

#[cfg(target_os = "linux")]
fn final_owner_identity_matches(
    initial_record: &str,
    owner: &ServiceLockOwner,
    final_record: &str,
    final_boot_id: Option<&str>,
    final_process_start: Option<u64>,
) -> bool {
    final_record == initial_record
        && parse_service_lock_record(final_record).as_ref() == Some(owner)
        && final_boot_id == Some(owner.boot_id.as_str())
        && final_process_start == Some(owner.process_start)
}

#[cfg(target_os = "linux")]
fn lock_holder_pid(metadata: &fs::Metadata) -> Option<u32> {
    let locks = fs::read_to_string("/proc/locks").ok()?;
    let major = rustix::fs::major(metadata.dev());
    let minor = rustix::fs::minor(metadata.dev());
    let mut holder = None;
    for line in locks.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[1] != "FLOCK" || fields[3] != "WRITE" {
            continue;
        }
        let mut identity = fields[5].split(':');
        let Some(observed_major) = identity
            .next()
            .and_then(|value| u32::from_str_radix(value, 16).ok())
        else {
            continue;
        };
        let Some(observed_minor) = identity
            .next()
            .and_then(|value| u32::from_str_radix(value, 16).ok())
        else {
            continue;
        };
        let Some(observed_inode) = identity.next().and_then(|value| value.parse::<u64>().ok())
        else {
            continue;
        };
        if identity.next().is_none()
            && observed_major == major
            && observed_minor == minor
            && observed_inode == metadata.ino()
        {
            let pid = fields[4].parse::<u32>().ok()?;
            if holder.replace(pid).is_some() {
                return None;
            }
        }
    }
    holder
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ServiceLockOwner {
    pid: u32,
    process_start: u64,
    boot_id: String,
    socket_identity: (u64, u64),
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct CompleteStatusSnapshot {
    lock_identity: (u64, u64),
    lock_owner: u32,
    record: String,
    owner: ServiceLockOwner,
    boot_id: String,
    process_start: u64,
    socket_identity: (u64, u64),
}

#[cfg(target_os = "linux")]
fn collect_complete_status_snapshot(
    file: &mut fs::File,
    lock_path: &Path,
    socket_path: &Path,
    effective_uid: u32,
    opened_identity: (u64, u64),
) -> Option<CompleteStatusSnapshot> {
    let lock = fs::symlink_metadata(lock_path).ok()?;
    let socket = fs::symlink_metadata(socket_path).ok()?;
    if !lock.is_file()
        || lock.uid() != effective_uid
        || (lock.mode() & 0o7777) != 0o600
        || lock.nlink() != 1
        || (lock.dev(), lock.ino()) != opened_identity
        || !socket.file_type().is_socket()
        || socket.uid() != effective_uid
        || (socket.mode() & 0o7777) != 0o600
        || socket.nlink() != 1
    {
        return None;
    }
    match file.try_lock() {
        Err(fs::TryLockError::WouldBlock) => {}
        Ok(()) => {
            let _ = file.unlock();
            return None;
        }
        Err(_) => return None,
    }
    let record = read_service_lock_record(file).ok()?;
    let owner = parse_service_lock_record(&record)?;
    let lock_owner = lock_holder_pid(&lock)?;
    let boot_id = read_boot_id().ok()?;
    let process_start = read_process_start_time(owner.pid).ok()?;
    let socket_identity = (socket.dev(), socket.ino());
    if lock_owner != owner.pid
        || boot_id != owner.boot_id
        || process_start != owner.process_start
        || socket_identity != owner.socket_identity
    {
        return None;
    }
    Some(CompleteStatusSnapshot {
        lock_identity: opened_identity,
        lock_owner,
        record,
        owner,
        boot_id,
        process_start,
        socket_identity,
    })
}

#[cfg(target_os = "linux")]
fn double_collect_complete_status(
    mut collect: impl FnMut() -> Option<CompleteStatusSnapshot>,
) -> Option<CompleteStatusSnapshot> {
    let first = collect()?;
    let second = collect()?;
    (first == second).then_some(second)
}

#[cfg(all(test, target_os = "linux"))]
fn double_collect_complete_status_with_gate(
    mut collect: impl FnMut() -> Option<CompleteStatusSnapshot>,
    between_collects: impl FnOnce(),
) -> Option<CompleteStatusSnapshot> {
    let first = collect()?;
    between_collects();
    let second = collect()?;
    (first == second).then_some(second)
}

#[cfg(all(test, target_os = "linux"))]
impl CompleteStatusSnapshot {
    fn test_fixture(pid: u32, process_start: u64, socket_identity: (u64, u64)) -> Self {
        let owner = ServiceLockOwner {
            pid,
            process_start,
            boot_id: "boot-id".to_owned(),
            socket_identity,
        };
        Self {
            lock_identity: (5, 6),
            lock_owner: pid,
            record: format!("pid={pid};start={process_start}"),
            owner,
            boot_id: "boot-id".to_owned(),
            process_start,
            socket_identity,
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_service_lock_record(record: &str) -> Option<ServiceLockOwner> {
    let mut lines = record.lines();
    if lines.next()? != "ctxlane-service-lock/v1" {
        return None;
    }
    let pid = lines.next()?.strip_prefix("pid=")?.parse().ok()?;
    let process_start = lines.next()?.strip_prefix("start=")?.parse().ok()?;
    let boot_id = lines.next()?.strip_prefix("boot=")?.to_owned();
    let socket_device = lines.next()?.strip_prefix("socket_dev=")?.parse().ok()?;
    let socket_inode = lines.next()?.strip_prefix("socket_ino=")?.parse().ok()?;
    if lines.next().is_some() || boot_id.is_empty() {
        return None;
    }
    Some(ServiceLockOwner {
        pid,
        process_start,
        boot_id,
        socket_identity: (socket_device, socket_inode),
    })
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
            rustix::fs::Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => {
                let mut file = fs::File::from(fd);
                let metadata = match file.metadata() {
                    Ok(metadata) => metadata,
                    Err(_) => return Err(ServiceError::InvalidRequest),
                };
                let dev = metadata.dev();
                let ino = metadata.ino();

                let result: Result<ServiceLifecycleStatus, ServiceError> = (|| {
                    if rustix::fs::fchmod(&file, rustix::fs::Mode::from_raw_mode(0o600)).is_err() {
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        fs,
        io::{Seek, Write},
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    use super::*;

    #[test]
    fn strict_service_lock_record_parser_rejects_ambiguity() {
        let valid =
            "ctxlane-service-lock/v1\npid=42\nstart=99\nboot=boot-id\nsocket_dev=7\nsocket_ino=8\n";
        let owner = parse_service_lock_record(valid).expect("parse exact record");
        assert_eq!(owner.pid, 42);
        assert_eq!(owner.process_start, 99);
        assert_eq!(owner.boot_id, "boot-id");
        assert_eq!(owner.socket_identity, (7, 8));
        assert!(parse_service_lock_record(&format!("{valid}extra=value\n")).is_none());
        assert!(parse_service_lock_record(&valid.replace("pid=42", "pid=not-a-pid")).is_none());
        assert!(parse_service_lock_record(&valid.replace("boot=boot-id\n", "")).is_none());
    }

    #[test]
    fn final_owner_validation_rejects_record_boot_and_process_birth_races() {
        let record =
            "ctxlane-service-lock/v1\npid=42\nstart=99\nboot=boot-id\nsocket_dev=7\nsocket_ino=8\n";
        let owner = parse_service_lock_record(record).expect("parse owner");
        assert!(final_owner_identity_matches(
            record,
            &owner,
            record,
            Some("boot-id"),
            Some(99),
        ));
        assert!(!final_owner_identity_matches(
            record,
            &owner,
            &record.replace("start=99", "start=100"),
            Some("boot-id"),
            Some(99),
        ));
        assert!(!final_owner_identity_matches(
            record,
            &owner,
            record,
            Some("new-boot"),
            Some(99),
        ));
        assert!(!final_owner_identity_matches(
            record,
            &owner,
            record,
            Some("boot-id"),
            Some(100),
        ));
    }

    #[test]
    fn complete_status_snapshot_requires_two_identical_collects() {
        let stable = CompleteStatusSnapshot::test_fixture(42, 99, (7, 8));
        assert_eq!(
            double_collect_complete_status(|| Some(stable.clone())),
            Some(stable.clone())
        );

        for changed in [
            CompleteStatusSnapshot::test_fixture(42, 100, (7, 8)),
            CompleteStatusSnapshot::test_fixture(43, 99, (7, 8)),
            CompleteStatusSnapshot::test_fixture(42, 99, (7, 9)),
        ] {
            let mut calls = 0;
            assert_eq!(
                double_collect_complete_status(|| {
                    calls += 1;
                    Some(if calls == 1 {
                        stable.clone()
                    } else {
                        changed.clone()
                    })
                }),
                None
            );
        }
    }

    #[test]
    fn custody_retry_policy_exhausts_fast_budget_then_enters_capped_quiescence() {
        let mut policy = CustodyRetryPolicy::new();
        for expected in [10, 20, 40, 80].map(Duration::from_millis) {
            assert_eq!(policy.next_delay(), expected);
        }
        for _ in 0..16 {
            let delay = policy.next_delay();
            assert!(delay >= Duration::from_millis(100));
            assert!(delay <= CustodyRetryPolicy::MAX_DELAY);
        }
        policy.attempts = u32::MAX;
        assert_eq!(policy.next_delay(), CustodyRetryPolicy::MAX_DELAY);
        assert_eq!(policy.attempts, u32::MAX);
    }

    #[test]
    fn running_status_correlates_lock_owner_without_connecting() {
        let temporary = tempfile::TempDir::new().expect("temporary directory");
        let paths = AppPaths::for_root(temporary.path());
        fs::create_dir_all(paths.automation_state_dir()).expect("create automation state");
        fs::set_permissions(
            paths.automation_state_dir(),
            fs::Permissions::from_mode(0o700),
        )
        .expect("secure automation state");

        let listener = LinuxServiceListener::bind(&paths.automation_controller_socket(), 2)
            .expect("bind listener");
        make_nonblocking(&listener).expect("nonblocking listener");
        let socket =
            fs::symlink_metadata(paths.automation_controller_socket()).expect("socket metadata");
        let mut lock = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(paths.automation_service_lock())
            .expect("open lock");
        fs::set_permissions(
            paths.automation_service_lock(),
            fs::Permissions::from_mode(0o600),
        )
        .expect("secure lock");
        lock.try_lock().expect("hold service lock");
        let record = format!(
            "ctxlane-service-lock/v1\npid={}\nstart={}\nboot={}\nsocket_dev={}\nsocket_ino={}\n",
            std::process::id(),
            read_process_start_time(std::process::id()).expect("process birth"),
            read_boot_id().expect("boot id"),
            socket.dev(),
            socket.ino(),
        );
        lock.set_len(0).expect("truncate lock record");
        lock.rewind().expect("rewind lock record");
        lock.write_all(record.as_bytes())
            .expect("write lock record");
        lock.sync_all().expect("sync lock record");

        for _ in 0..3 {
            assert_eq!(service_status(&paths), Ok(ServiceLifecycleStatus::Running));
        }
        assert!(
            listener.try_accept().expect("probe accept queue").is_none(),
            "status inspection must not create service connections"
        );

        let mut inspector = fs::OpenOptions::new()
            .read(true)
            .open(paths.automation_service_lock())
            .expect("open independent status inspector");
        let opened = inspector.metadata().expect("inspector metadata");
        let opened_identity = (opened.dev(), opened.ino());
        let effective_uid = rustix::process::geteuid().as_raw();
        let changed_birth = record.replace(
            &format!(
                "start={}",
                read_process_start_time(std::process::id()).expect("process birth")
            ),
            "start=0",
        );
        assert!(
            double_collect_complete_status_with_gate(
                || {
                    collect_complete_status_snapshot(
                        &mut inspector,
                        &paths.automation_service_lock(),
                        &paths.automation_controller_socket(),
                        effective_uid,
                        opened_identity,
                    )
                },
                || {
                    lock.set_len(0).expect("truncate raced record");
                    lock.rewind().expect("rewind raced record");
                    lock.write_all(changed_birth.as_bytes())
                        .expect("rewrite same lock inode");
                    lock.sync_all().expect("sync raced record");
                },
            )
            .is_none(),
            "same-inode record/process-birth mutation must invalidate the pair"
        );
        lock.set_len(0).expect("truncate restored record");
        lock.rewind().expect("rewind restored record");
        lock.write_all(record.as_bytes()).expect("restore record");
        lock.sync_all().expect("sync restored record");

        assert!(
            double_collect_complete_status_with_gate(
                || {
                    collect_complete_status_snapshot(
                        &mut inspector,
                        &paths.automation_service_lock(),
                        &paths.automation_controller_socket(),
                        effective_uid,
                        opened_identity,
                    )
                },
                || lock.unlock().expect("release holder between collects"),
            )
            .is_none(),
            "holder release between complete collects must invalidate Running"
        );
        lock.try_lock().expect("restore lock holder");

        for stale in [
            record.replace(&format!("pid={}", std::process::id()), "pid=4294967295"),
            record.replace(
                &format!(
                    "start={}",
                    read_process_start_time(std::process::id()).expect("process birth")
                ),
                "start=0",
            ),
            record.replace(
                &format!("boot={}", read_boot_id().expect("boot id")),
                "boot=stale-boot",
            ),
            record.replace(
                &format!("socket_ino={}", socket.ino()),
                &format!("socket_ino={}", socket.ino().saturating_add(1)),
            ),
        ] {
            lock.set_len(0).expect("truncate stale record");
            lock.rewind().expect("rewind stale record");
            lock.write_all(stale.as_bytes())
                .expect("write stale record");
            lock.sync_all().expect("sync stale record");
            assert_eq!(service_status(&paths), Ok(ServiceLifecycleStatus::Unsafe));
        }
        lock.set_len(0).expect("truncate restored record");
        lock.rewind().expect("rewind restored record");
        lock.write_all(record.as_bytes())
            .expect("restore lock record");
        lock.sync_all().expect("sync restored record");

        lock.unlock().expect("unlock service lock");
        assert_eq!(
            service_status(&paths),
            Ok(ServiceLifecycleStatus::Unsafe),
            "an unlocked lock cannot authorize an existing socket"
        );
        lock.try_lock().expect("relock service lock");

        let mut replacement_listener = None;
        assert!(
            double_collect_complete_status_with_gate(
                || {
                    collect_complete_status_snapshot(
                        &mut inspector,
                        &paths.automation_service_lock(),
                        &paths.automation_controller_socket(),
                        effective_uid,
                        opened_identity,
                    )
                },
                || {
                    fs::remove_file(paths.automation_controller_socket())
                        .expect("unlink original socket pathname");
                    replacement_listener = Some(
                        LinuxServiceListener::bind(&paths.automation_controller_socket(), 2)
                            .expect("bind replacement socket"),
                    );
                },
            )
            .is_none(),
            "socket replacement between complete collects must invalidate Running"
        );
        drop(replacement_listener);

        fs::remove_file(paths.automation_service_lock()).expect("unlink test lock path");
        fs::File::create(paths.automation_service_lock()).expect("replace lock path");
        fs::set_permissions(
            paths.automation_service_lock(),
            fs::Permissions::from_mode(0o600),
        )
        .expect("secure replacement lock");
        assert_eq!(
            service_status(&paths),
            Ok(ServiceLifecycleStatus::Unsafe),
            "a replacement lock inode cannot authorize the live socket"
        );
        lock.unlock().expect("unlock original service lock");
        drop(listener);
        assert_eq!(
            service_status(&paths),
            Ok(ServiceLifecycleStatus::Unsafe),
            "an empty replacement lock is not a canonical persistent record"
        );
        fs::write(paths.automation_service_lock(), record.as_bytes()).expect("canonical record");
        assert_eq!(
            service_status(&paths),
            Ok(ServiceLifecycleStatus::Stopped),
            "a canonical persistent unlocked lock with no socket is stopped"
        );
    }
}
