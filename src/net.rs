//! Outbound TCP that leaves through the interface we name, not the one the
//! routing table picks.
//!
//! Every UDP resolver query has been pinned to the ISP link since the first VPN
//! report (`dns_client`, IP_UNICAST_IF, I4). TCP was not, and that half is what
//! a VPN broke (N25): the query left through the ISP link and was substituted,
//! the *connection* to the substituted address followed the routing table into
//! the tunnel, and a provider that serves Russian and Belarusian addresses only
//! refused it from the tunnel's foreign exit. The DoH provider had the same gap
//! (P13): its queries rode the tunnel and came back unsubstituted.
//!
//! IP_UNICAST_IF has to be set *before* `connect`, which `TcpStream` cannot do —
//! it creates and connects in one call — so the socket is built with `socket2`
//! and handed back as an ordinary `TcpStream`.
//!
//! Pinning is only switched on while a tunnel holds the default route. With no
//! tunnel the ISP link *is* the default route, and naming it buys nothing while
//! a wrong guess about which adapter that is (two NICs, a dock) would cost the
//! connection.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// The interface third-party-facing sockets are pinned to. 0 = the routing
/// table decides, which is the state with no tunnel up.
static PIN_IF: AtomicU32 = AtomicU32::new(0);

/// Set by the relay's warm loop from the tunnel verdict: the ISP interface while
/// a tunnel holds the default route, 0 otherwise.
pub fn set_pin_interface(if_index: u32) {
    PIN_IF.store(if_index, Ordering::Relaxed);
}

/// The interface to pin to right now, or 0 for "let the routing table decide".
pub fn pin_interface() -> u32 {
    PIN_IF.load(Ordering::Relaxed)
}

/// Unix time something outside this machine last answered this process: a
/// resolver, a DoH node, a route's probe. 0 = nothing yet.
static REACHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Called wherever an answer from the internet arrives. The relay publishes it
/// (`gate::Report::reached_at`): a relay that has run for minutes with nothing
/// reached is cut off, and when the window - another program on the same
/// network - is not, something on this machine singles the relay out (P53).
pub fn note_reached() {
    REACHED.store(crate::gate::now_unix(), Ordering::Relaxed);
}

pub fn last_reached() -> u64 {
    REACHED.load(Ordering::Relaxed)
}

/// Whether a tunnel holds the default route, as the relay last saw it.
pub fn tunnel_up() -> bool {
    pin_interface() != 0
}

/// Connects to `addr` inside `timeout`, leaving through `if_index` when it is
/// not 0.
///
/// A pinned connect that the interface cannot carry fails like any other
/// connect — a kill-switch VPN drops it, a dead link refuses it — so the caller's
/// ordinary fall-through to the next address or route is what handles it.
pub fn connect(addr: SocketAddr, timeout: Duration, if_index: u32) -> io::Result<TcpStream> {
    if if_index == 0 {
        return TcpStream::connect_timeout(&addr, timeout);
    }
    connect_pinned(addr, timeout, if_index)
}

#[cfg(target_os = "windows")]
fn connect_pinned(addr: SocketAddr, timeout: Duration, if_index: u32) -> io::Result<TcpStream> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::os::windows::io::AsRawSocket;

    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    // The one Winsock quirk in this pair: IPv4 takes the index in network byte
    // order, IPv6 in host byte order. Getting it wrong is not an error — the
    // option is silently ignored and the socket follows the routing table.
    let (level, value) = match addr {
        SocketAddr::V4(_) => (sys::IPPROTO_IP, if_index.to_be()),
        SocketAddr::V6(_) => (sys::IPPROTO_IPV6, if_index),
    };
    let rc = unsafe {
        sys::setsockopt(
            sock.as_raw_socket() as usize,
            level,
            sys::UNICAST_IF,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    sock.connect_timeout(&SockAddr::from(addr), timeout)?;
    Ok(sock.into())
}

/// Linux: `SO_BINDTOIFINDEX` (kernel 5.7+ lets an unprivileged process bind a
/// socket not yet bound to a device). macOS: `IP_BOUND_IF`, no privilege needed.
///
/// A socket the kernel refuses to bind *for lack of privilege* is connected
/// unpinned rather than not at all: through a tunnel a RU-only provider refuses the connection and the
/// caller falls through to the next address or route, which is exactly what a
/// failed pinned connect would have led to - minus the routes that would have
/// worked unpinned.
#[cfg(not(target_os = "windows"))]
fn connect_pinned(addr: SocketAddr, timeout: Duration, if_index: u32) -> io::Result<TcpStream> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if let Err(e) = bind_to_interface(&sock, addr.is_ipv6(), if_index) {
        // Only a refusal of the privilege falls back. Any other error (ENODEV:
        // the interface went away) is a connect this interface cannot carry.
        if !refused_privilege(&e) {
            return Err(e);
        }
        note_unpinned(&e);
    }
    sock.connect_timeout(&SockAddr::from(addr), timeout)?;
    Ok(sock.into())
}

/// Binds `sock` to `if_index` (IPv4 or IPv6 option). Shared with `dns_client`.
#[cfg(not(target_os = "windows"))]
pub fn bind_to_interface(sock: &socket2::Socket, v6: bool, if_index: u32) -> io::Result<()> {
    let idx = std::num::NonZeroU32::new(if_index);
    if v6 {
        sock.bind_device_by_index_v6(idx)
    } else {
        sock.bind_device_by_index_v4(idx)
    }
}

/// EPERM/EACCES: a kernel older than 5.7, or a socket already bound to a device.
#[cfg(not(target_os = "windows"))]
pub fn refused_privilege(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::PermissionDenied)
}

/// Said once per process: a kernel that refuses the binding refuses it every
/// time, and the log has a budget.
#[cfg(not(target_os = "windows"))]
pub fn note_unpinned(e: &io::Error) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, Ordering::Relaxed) {
        #[cfg(not(test))]
        crate::dns_forwarder::log_proxy(&format!(
            "соединения не привязать к интерфейсу провайдера ({}) — идут по таблице маршрутов",
            e
        ));
        #[cfg(test)]
        let _ = e;
    }
}

/// The interface the routing table would send a packet to `dest` through.
///
/// One syscall, no PowerShell: cheap enough for every warm pass, which is what
/// lets the relay notice a VPN coming up within seconds instead of on the
/// four-minute clock the full adapter scan runs on. `None` where it cannot be
/// asked (no route at all).
#[cfg(target_os = "windows")]
pub fn best_interface(dest: Ipv4Addr) -> Option<u32> {
    let mut idx: u32 = 0;
    // IPAddr is the address in network byte order, read as a DWORD.
    let rc = unsafe { sys::GetBestInterface(u32::from_ne_bytes(dest.octets()), &mut idx) };
    (rc == 0 && idx != 0).then_some(idx)
}

#[cfg(not(target_os = "windows"))]
pub fn best_interface(dest: Ipv4Addr) -> Option<u32> {
    crate::netif::best_interface(dest)
}

#[cfg(windows)]
pub(crate) use windows_hostname::resolve_system_hostname_until;

#[cfg(windows)]
mod windows_hostname {
    use socket2::{SockAddr, SockAddrStorage};
    use std::cell::UnsafeCell;
    use std::io;
    use std::net::SocketAddr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Networking::WinSock::{
        FreeAddrInfoExW, GetAddrInfoExCancel, GetAddrInfoExOverlappedResult, GetAddrInfoExW,
        WSACleanup, WSAStartup, ADDRINFOEXW, AF_INET, AF_INET6, NS_ALL, SOCKADDR_IN, SOCKADDR_IN6,
        SOCK_STREAM, WSADATA, WSAVERNOTSUPPORTED, WSA_IO_INCOMPLETE, WSA_IO_PENDING,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    // The caller's cancellation predicate cannot wake the Winsock event.
    const CANCEL_POLL: Duration = Duration::from_millis(25);

    /// Resolve through the Windows namespace providers on the current worker.
    /// The deadline limits usable results. Cancellation still needs a terminal
    /// notification before the worker can release a pending request's resources.
    pub(crate) fn resolve_system_hostname_until(
        host: &str,
        port: u16,
        deadline: Instant,
        mut cancelled: impl FnMut() -> bool,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut remaining = || remaining(deadline, &mut cancelled);
        remaining()?;
        if host.is_empty() || host.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid hostname",
            ));
        }
        let addresses = {
            let lookup = NativeLookup::new(host)?;
            resolve(&lookup, port, &mut remaining)?
        };
        remaining()?;
        Ok(addresses)
    }

    fn remaining(deadline: Instant, cancelled: &mut impl FnMut() -> bool) -> io::Result<Duration> {
        if cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "hostname lookup cancelled",
            ));
        }
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "hostname lookup deadline elapsed")
            })
    }

    trait Lookup {
        fn start(&self) -> i32;
        fn wait(&self, millis: u32) -> io::Result<bool>;
        fn status(&self) -> i32;
        fn cancel(&self) -> i32;
        fn addresses(&self, port: u16) -> io::Result<Vec<SocketAddr>>;
    }

    fn resolve(
        lookup: &impl Lookup,
        port: u16,
        remaining: &mut impl FnMut() -> io::Result<Duration>,
    ) -> io::Result<Vec<SocketAddr>> {
        remaining()?;
        let code = match lookup.start() {
            WSA_IO_PENDING => {
                let mut pending = Pending {
                    lookup,
                    active: true,
                };
                loop {
                    let outcome = remaining().and_then(|left| {
                        let millis = left.min(CANCEL_POLL).as_nanos().div_ceil(1_000_000) as u32;
                        pending.poll(millis)
                    });
                    match outcome {
                        Ok(Some(code)) => break code,
                        Ok(None) => continue,
                        Err(cause) => {
                            let (cancel, terminal, wait_error) = pending.cancel_and_settle();
                            return Err(stopped(cause, Some(cancel), terminal, wait_error));
                        }
                    }
                }
            }
            code => code,
        };

        remaining().map_err(|cause| stopped(cause, None, code, None))?;
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        lookup.addresses(port)
    }

    struct Pending<'a, L: Lookup> {
        lookup: &'a L,
        active: bool,
    }

    impl<L: Lookup> Pending<'_, L> {
        fn poll(&mut self, millis: u32) -> io::Result<Option<i32>> {
            if !self.lookup.wait(millis)? {
                return Ok(None);
            }
            let code = self.lookup.status();
            if matches!(code, WSA_IO_INCOMPLETE | WSA_IO_PENDING) {
                // A signal alone cannot release the owner while Winsock still
                // reports the request pending.
                return Err(io::Error::from_raw_os_error(code));
            }
            self.active = false;
            Ok(Some(code))
        }

        fn cancel_and_settle(&mut self) -> (i32, i32, Option<io::Error>) {
            let cancel = self.lookup.cancel();
            let mut wait_error = None;
            loop {
                match self.poll(INFINITE) {
                    Ok(Some(code)) => return (cancel, code, wait_error),
                    Ok(None) => (),
                    Err(error) => {
                        wait_error.get_or_insert(error);
                    }
                }
                // The event is privately owned. If Windows still reports an
                // incomplete operation or a failed wait, keep the native buffers
                // alive and retry settlement without spinning on a signaled event.
                std::thread::sleep(CANCEL_POLL);
            }
        }
    }

    impl<L: Lookup> Drop for Pending<'_, L> {
        fn drop(&mut self) {
            if self.active {
                // Also settle when the caller's cancellation predicate unwinds.
                self.cancel_and_settle();
            }
        }
    }

    fn stopped(
        cause: io::Error,
        cancel: Option<i32>,
        terminal: i32,
        wait_error: Option<io::Error>,
    ) -> io::Error {
        let mut detail = format!("{cause}. Winsock result {terminal}");
        if let Some(cancel) = cancel {
            detail.push_str(&format!(", cancel result {cancel}"));
        }
        if let Some(wait_error) = wait_error {
            detail.push_str(&format!(", settlement wait error {wait_error}"));
        }
        io::Error::new(cause.kind(), detail)
    }

    struct Winsock;

    impl Winsock {
        fn acquire() -> io::Result<Self> {
            let mut data: WSADATA = unsafe { std::mem::zeroed() };
            const VERSION_2_2: u16 = 0x0202;
            let code = unsafe { WSAStartup(VERSION_2_2, &mut data) };
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code));
            }
            let winsock = Self;
            if data.wVersion != VERSION_2_2 {
                return Err(io::Error::from_raw_os_error(WSAVERNOTSUPPORTED));
            }
            Ok(winsock)
        }
    }

    impl Drop for Winsock {
        fn drop(&mut self) {
            // This releases only this lookup's successful WSAStartup reference.
            unsafe { WSACleanup() };
        }
    }

    struct NativeLookup {
        name: Vec<u16>,
        hints: ADDRINFOEXW,
        overlapped: UnsafeCell<OVERLAPPED>,
        result: UnsafeCell<*mut ADDRINFOEXW>,
        cancel_handle: UnsafeCell<HANDLE>,
        event: OwnedHandle,
        _winsock: Winsock,
    }

    impl NativeLookup {
        fn new(host: &str) -> io::Result<Self> {
            let winsock = Winsock::acquire()?;
            let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = unsafe { OwnedHandle::from_raw_handle(event) };
            Ok(Self {
                name: host.encode_utf16().chain(std::iter::once(0)).collect(),
                hints: ADDRINFOEXW {
                    ai_socktype: SOCK_STREAM,
                    ..Default::default()
                },
                overlapped: UnsafeCell::new(OVERLAPPED {
                    hEvent: event.as_raw_handle(),
                    ..Default::default()
                }),
                result: UnsafeCell::new(ptr::null_mut()),
                cancel_handle: UnsafeCell::new(ptr::null_mut()),
                event,
                _winsock: winsock,
            })
        }
    }

    impl Lookup for NativeLookup {
        fn start(&self) -> i32 {
            // The pending guard borrows this owner through terminal notification.
            // Winsock may write through these cells until then, including after cancel.
            unsafe {
                GetAddrInfoExW(
                    self.name.as_ptr(),
                    ptr::null(),
                    NS_ALL,
                    ptr::null(),
                    &self.hints,
                    self.result.get(),
                    ptr::null(),
                    self.overlapped.get(),
                    None,
                    self.cancel_handle.get(),
                )
            }
        }

        fn wait(&self, millis: u32) -> io::Result<bool> {
            match unsafe { WaitForSingleObject(self.event.as_raw_handle(), millis) } {
                WAIT_OBJECT_0 => Ok(true),
                WAIT_TIMEOUT => Ok(false),
                WAIT_FAILED => Err(io::Error::last_os_error()),
                status => Err(io::Error::other(format!(
                    "unexpected Winsock event wait result {status}"
                ))),
            }
        }

        fn status(&self) -> i32 {
            unsafe { GetAddrInfoExOverlappedResult(self.overlapped.get()) }
        }

        fn cancel(&self) -> i32 {
            // This opaque handle belongs to Winsock and is only valid for this API.
            unsafe { GetAddrInfoExCancel(self.cancel_handle.get()) }
        }

        fn addresses(&self, port: u16) -> io::Result<Vec<SocketAddr>> {
            let mut addresses = Vec::new();
            let mut next = unsafe { *self.result.get() };
            while let Some(entry) = unsafe { next.as_ref() } {
                next = entry.ai_next;
                let expected_len = match entry.ai_family {
                    family if family == i32::from(AF_INET) => size_of::<SOCKADDR_IN>(),
                    family if family == i32::from(AF_INET6) => size_of::<SOCKADDR_IN6>(),
                    _ => continue,
                };
                if entry.ai_addr.is_null() || entry.ai_addrlen != expected_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Winsock sockaddr",
                    ));
                }
                let family = unsafe { ptr::addr_of!((*entry.ai_addr).sa_family).read_unaligned() };
                if i32::from(family) != entry.ai_family {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Winsock sockaddr family does not match its layout",
                    ));
                }
                // Copy the verified IPv4 or IPv6 layout into socket2's address storage.
                let mut storage = SockAddrStorage::zeroed();
                let native = unsafe {
                    ptr::copy_nonoverlapping(
                        entry.ai_addr.cast::<u8>(),
                        (&mut storage as *mut SockAddrStorage).cast::<u8>(),
                        expected_len,
                    );
                    SockAddr::new(storage, expected_len as i32)
                };
                if let Some(mut addr) = native.as_socket() {
                    addr.set_port(port);
                    addresses.push(addr);
                }
            }
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "hostname returned no IP addresses",
                ));
            }
            Ok(addresses)
        }
    }

    impl Drop for NativeLookup {
        fn drop(&mut self) {
            let result = *self.result.get_mut();
            if !result.is_null() {
                unsafe { FreeAddrInfoExW(result) };
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::{Cell, RefCell};
        use std::collections::VecDeque;
        use windows_sys::Win32::Networking::WinSock::{
            WSAHOST_NOT_FOUND, WSA_E_CANCELLED, WSA_INVALID_HANDLE,
        };

        struct Fixture<'a> {
            start_code: i32,
            cancel_code: i32,
            completions: RefCell<VecDeque<i32>>,
            in_flight: Cell<bool>,
            calls: &'a RefCell<Vec<&'static str>>,
        }

        impl Lookup for Fixture<'_> {
            fn start(&self) -> i32 {
                self.calls.borrow_mut().push("start");
                self.in_flight.set(self.start_code == WSA_IO_PENDING);
                self.start_code
            }

            fn wait(&self, millis: u32) -> io::Result<bool> {
                assert!(self.in_flight.get());
                self.calls
                    .borrow_mut()
                    .push(if millis == INFINITE { "settle" } else { "wait" });
                Ok(true)
            }

            fn status(&self) -> i32 {
                self.calls.borrow_mut().push("status");
                let code = self.completions.borrow_mut().pop_front().unwrap();
                self.in_flight
                    .set(matches!(code, WSA_IO_PENDING | WSA_IO_INCOMPLETE));
                code
            }

            fn cancel(&self) -> i32 {
                assert!(self.in_flight.get());
                self.calls.borrow_mut().push("cancel");
                self.cancel_code
            }

            fn addresses(&self, port: u16) -> io::Result<Vec<SocketAddr>> {
                assert!(!self.in_flight.get());
                self.calls.borrow_mut().push("addresses");
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            }
        }

        impl Drop for Fixture<'_> {
            fn drop(&mut self) {
                assert!(
                    !self.in_flight.get(),
                    "lookup released before terminal status"
                );
                self.calls.borrow_mut().push("release");
            }
        }

        fn fixture<'a>(
            calls: &'a RefCell<Vec<&'static str>>,
            start_code: i32,
            cancel_code: i32,
            completions: impl IntoIterator<Item = i32>,
        ) -> Fixture<'a> {
            Fixture {
                start_code,
                cancel_code,
                completions: RefCell::new(completions.into_iter().collect()),
                in_flight: Cell::new(false),
                calls,
            }
        }

        #[test]
        fn native_socket_addresses_preserve_families_and_port() {
            for ip in ["127.0.0.1", "::1"] {
                let addresses = resolve_system_hostname_until(
                    ip,
                    853,
                    Instant::now() + Duration::from_secs(5),
                    || false,
                )
                .unwrap();
                let expected = SocketAddr::new(ip.parse().unwrap(), 853);
                assert!(addresses.contains(&expected), "{addresses:?}");
            }
        }

        #[test]
        fn completed_lookup_releases_once_and_preserves_native_failure() {
            for code in [0, WSAHOST_NOT_FOUND] {
                let calls = RefCell::new(Vec::new());
                let lookup = fixture(&calls, WSA_IO_PENDING, 0, [code]);
                let result = resolve(&lookup, 443, &mut || Ok(CANCEL_POLL));
                drop(lookup);
                let mut expected_calls = vec!["start", "wait", "status"];
                if code == 0 {
                    assert_eq!(result.unwrap(), [SocketAddr::from(([127, 0, 0, 1], 443))]);
                    expected_calls.push("addresses");
                } else {
                    assert_eq!(result.unwrap_err().raw_os_error(), Some(WSAHOST_NOT_FOUND));
                }
                expected_calls.push("release");
                assert_eq!(calls.into_inner(), expected_calls);
            }
        }

        #[test]
        fn cancellation_reaps_once_even_when_completion_wins_race() {
            for (cancel, terminal) in [(0, WSA_E_CANCELLED), (WSA_INVALID_HANDLE, 0)] {
                let calls = RefCell::new(Vec::new());
                let lookup = fixture(&calls, WSA_IO_PENDING, cancel, [terminal]);
                let deadline = Instant::now() + Duration::from_secs(5);
                let error = resolve(&lookup, 853, &mut || {
                    remaining(deadline, &mut || lookup.in_flight.get())
                })
                .unwrap_err();
                drop(lookup);
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(error.to_string().contains(&format!(
                    "Winsock result {terminal}, cancel result {cancel}"
                )));
                assert_eq!(
                    calls.into_inner(),
                    ["start", "cancel", "settle", "status", "release"]
                );
            }
        }

        #[test]
        fn incomplete_signal_does_not_release_native_buffers() {
            let calls = RefCell::new(Vec::new());
            let lookup = fixture(
                &calls,
                WSA_IO_PENDING,
                0,
                [WSA_IO_INCOMPLETE, WSA_IO_INCOMPLETE, WSA_E_CANCELLED],
            );
            let error = resolve(&lookup, 853, &mut || Ok(CANCEL_POLL)).unwrap_err();
            drop(lookup);
            let detail = error.to_string();
            assert!(detail.contains(&WSA_IO_INCOMPLETE.to_string()));
            assert!(detail.contains("settlement wait error"));
            assert_eq!(
                calls.into_inner(),
                [
                    "start", "wait", "status", "cancel", "settle", "status", "settle", "status",
                    "release"
                ]
            );
        }

        #[test]
        fn deadline_expiry_cancels_and_settles_pending_lookup() {
            let calls = RefCell::new(Vec::new());
            let lookup = fixture(&calls, WSA_IO_PENDING, 0, [WSA_E_CANCELLED]);
            let error = resolve(&lookup, 443, &mut || {
                if lookup.in_flight.get() {
                    remaining(Instant::now(), &mut || false)
                } else {
                    Ok(CANCEL_POLL)
                }
            })
            .unwrap_err();
            drop(lookup);
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                calls.into_inner(),
                ["start", "cancel", "settle", "status", "release"]
            );
        }

        #[test]
        fn completion_after_deadline_cannot_publish_addresses() {
            let calls = RefCell::new(Vec::new());
            let lookup = fixture(&calls, WSA_IO_PENDING, 0, [0]);
            let error = resolve(&lookup, 443, &mut || {
                if calls.borrow().contains(&"status") {
                    remaining(Instant::now(), &mut || false)
                } else {
                    Ok(CANCEL_POLL)
                }
            })
            .unwrap_err();
            drop(lookup);
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(calls.into_inner(), ["start", "wait", "status", "release"]);
        }
    }
}

#[cfg(target_os = "windows")]
mod sys {
    pub const IPPROTO_IP: i32 = 0;
    pub const IPPROTO_IPV6: i32 = 41;
    /// IP_UNICAST_IF and IPV6_UNICAST_IF share the value.
    pub const UNICAST_IF: i32 = 31;

    #[link(name = "ws2_32")]
    extern "system" {
        pub fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        pub fn GetBestInterface(dest: u32, best_if_index: *mut u32) -> u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn an_unpinned_connect_is_the_plain_one() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bound");
        let addr = listener.local_addr().expect("addr");
        assert!(connect(addr, Duration::from_secs(2), 0).is_ok());
    }

    #[test]
    fn the_pin_is_off_until_the_relay_sets_it() {
        // Process-wide, so the test puts back what it found.
        let before = pin_interface();
        set_pin_interface(0);
        assert!(!tunnel_up());
        set_pin_interface(27);
        assert!(tunnel_up());
        assert_eq!(pin_interface(), 27);
        set_pin_interface(before);
    }

    /// Live: pinning must actually change where a TCP connection leaves, or the
    /// whole VPN fix is a no-op that looks like it works. Pinned to the adapter
    /// that holds the default route, a connection to a public address succeeds;
    /// pinned to an interface index nothing has, it must fail.
    ///
    ///     cargo test pinning_steers_a_tcp_connection -- --ignored --nocapture
    #[test]
    #[ignore = "needs a live network; run with --ignored"]
    fn pinning_steers_a_tcp_connection() {
        let dest: Ipv4Addr = "1.1.1.1".parse().unwrap();
        let best = best_interface(dest).expect("a default route");
        let addr = SocketAddr::from((dest, 443));
        let ok = connect(addr, Duration::from_secs(5), best);
        println!(
            "pinned to if{best}: {:?}",
            ok.as_ref().map(|s| s.local_addr())
        );
        assert!(ok.is_ok(), "pinned to the default interface must connect");
        let bogus = connect(addr, Duration::from_secs(3), 0x7fff);
        println!(
            "pinned to if{}: {:?}",
            0x7fff,
            bogus.as_ref().map(|s| s.local_addr())
        );
        assert!(
            bogus.is_err(),
            "an interface that does not exist must not carry it"
        );
    }
}
