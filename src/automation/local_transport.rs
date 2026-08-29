//! Shared bounded Linux SEQPACKET client transport.

use std::{
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
    time::{Duration, Instant},
};

pub(crate) const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);

fn wait(fd: &impl AsFd, events: rustix::event::PollFlags, deadline: Instant) -> Result<(), ()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(());
        }
        let timeout = rustix::event::Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut descriptors = [rustix::event::PollFd::new(fd, events)];
        match rustix::event::poll(&mut descriptors, Some(&timeout)) {
            Ok(0) => return Err(()),
            Ok(_) => {
                let observed = descriptors[0].revents();
                if observed.intersects(
                    events | rustix::event::PollFlags::ERR | rustix::event::PollFlags::HUP,
                ) {
                    return Ok(());
                }
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(()),
        }
    }
}

pub(crate) fn connect(path: &Path, timeout: Duration) -> Result<OwnedFd, ()> {
    let socket = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| ())?;
    let address = rustix::net::SocketAddrUnix::new(path).map_err(|_| ())?;
    match rustix::net::connect(&socket, &address) {
        Ok(()) => Ok(socket),
        Err(rustix::io::Errno::INPROGRESS | rustix::io::Errno::AGAIN) => {
            wait(
                &socket,
                rustix::event::PollFlags::OUT,
                Instant::now().checked_add(timeout).ok_or(())?,
            )?;
            rustix::net::sockopt::socket_error(&socket)
                .map_err(|_| ())?
                .map_err(|_| ())?;
            Ok(socket)
        }
        Err(_) => Err(()),
    }
}

pub(crate) fn send(socket: &OwnedFd, payload: &[u8], timeout: Duration) -> Result<(), ()> {
    if payload.is_empty() {
        return Err(());
    }
    let deadline = Instant::now().checked_add(timeout).ok_or(())?;
    loop {
        wait(socket, rustix::event::PollFlags::OUT, deadline)?;
        match nix::sys::socket::send(
            socket.as_raw_fd(),
            payload,
            nix::sys::socket::MsgFlags::MSG_NOSIGNAL | nix::sys::socket::MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(sent) if sent == payload.len() => return Ok(()),
            Ok(_) => return Err(()),
            Err(nix::errno::Errno::EAGAIN) => {}
            Err(_) => return Err(()),
        }
    }
}

pub(crate) fn receive(socket: &OwnedFd, maximum: usize, timeout: Duration) -> Result<Vec<u8>, ()> {
    let capacity = maximum.checked_add(1).ok_or(())?;
    let deadline = Instant::now().checked_add(timeout).ok_or(())?;
    let mut response = vec![0_u8; capacity];
    loop {
        wait(socket, rustix::event::PollFlags::IN, deadline)?;
        match nix::sys::socket::recv(
            socket.as_raw_fd(),
            &mut response,
            nix::sys::socket::MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(received) if received > 0 && received <= maximum => {
                response.truncate(received);
                return Ok(response);
            }
            Ok(_) => return Err(()),
            Err(nix::errno::Errno::EAGAIN) => {}
            Err(_) => return Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_receive_returns_within_the_requested_bound() {
        let (receiver, _sender) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .unwrap_or_else(|error| panic!("socketpair: {error}"));
        let started = Instant::now();
        assert!(receive(&receiver, 64, Duration::from_millis(5)).is_err());
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
