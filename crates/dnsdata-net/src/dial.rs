//! TCP connections to a name that may have several addresses: Happy
//! Eyeballs (RFC 8305 §§4–5), so an address that does not answer
//! (typically an IPv6 route that drops packets) does not use up the
//! whole attempt before the next is tried.
//!
//! The addresses are taken in the order the system resolver gives them,
//! alternating between IPv6 and IPv4 starting with the family of the
//! first. One connection attempt starts, then the next after
//! [`ATTEMPT_DELAY`] or as soon as an attempt fails; the first
//! connection made wins and the others are dropped. When none connects,
//! the error is that of the earliest address tried (as dnsdata-go's
//! `net.Dialer` answers the first error). UDP is not raced: it has no
//! handshake to wait for.
//!
//! dnsdata-go gets the same effect from `net.Dialer`, which races the
//! first family against the other after 300 ms.

use std::future::{Future, poll_fn};
use std::io;
use std::iter::Enumerate;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use std::vec::IntoIter;

use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep, sleep};

/// How long one attempt runs alone before the next starts (RFC 8305
/// §5 recommends 250 ms).
pub(crate) const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Connects to `host`:`port` (a name or an address literal).
pub(crate) async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = interleave(tokio::net::lookup_host((host, port)).await?.collect());
    race(addrs, ATTEMPT_DELAY, TcpStream::connect).await
}

/// Connects to `addr` (`host:port`, IPv6 in brackets).
pub(crate) async fn connect_addr(addr: &str) -> io::Result<TcpStream> {
    let addrs = interleave(tokio::net::lookup_host(addr).await?.collect());
    race(addrs, ATTEMPT_DELAY, TcpStream::connect).await
}

/// `addrs` with the families alternating, each family in its own order,
/// starting with the family of the first address.
fn interleave(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else {
        return addrs;
    };
    let first_v6 = first.is_ipv6();
    let (mut lead, mut other): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.iter().partition(|a| a.is_ipv6() == first_v6);
    lead.reverse();
    other.reverse();
    let mut out = Vec::with_capacity(addrs.len());
    while !lead.is_empty() || !other.is_empty() {
        out.extend(lead.pop());
        out.extend(other.pop());
    }
    out
}

/// Starts `dial` on each address in turn, `delay` apart or at once when
/// an attempt fails, and answers the first connection.
async fn race<T, F, Fut>(addrs: Vec<SocketAddr>, delay: Duration, dial: F) -> io::Result<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address"));
    }
    let mut race = Race {
        next: addrs.into_iter().enumerate(),
        dial,
        running: Vec::new(),
        first_error: None,
        exhausted: false,
        failed: false,
    };
    let timer = sleep(Duration::ZERO);
    tokio::pin!(timer);
    poll_fn(|cx| {
        loop {
            race.start_due(&mut timer, delay, cx);
            if let Some(conn) = race.poll_running(cx) {
                return Poll::Ready(Ok(conn));
            }
            if race.running.is_empty() && race.exhausted {
                return Poll::Ready(Err(race.take_error()));
            }
            // An attempt has just failed and addresses remain: start the
            // next now. Otherwise every running attempt and the timer
            // (while addresses remain) hold the waker.
            if !race.failed || race.exhausted {
                return Poll::Pending;
            }
        }
    })
    .await
}

/// The state of one [`race`].
struct Race<F, Fut> {
    /// The addresses not tried yet, with their place in the order.
    next: Enumerate<IntoIter<SocketAddr>>,
    dial: F,
    /// The attempts running, with the place of their address.
    running: Vec<(usize, Pin<Box<Fut>>)>,
    /// The error of the earliest address that failed, with its place.
    first_error: Option<(usize, io::Error)>,
    /// Every address has been tried.
    exhausted: bool,
    /// An attempt failed since the last one started.
    failed: bool,
}

impl<T, F, Fut> Race<F, Fut>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    /// Starts attempts while one is due: nothing runs, one has failed, or
    /// the delay is up. Leaves the timer polled, so it wakes the task,
    /// while addresses remain.
    fn start_due(&mut self, timer: &mut Pin<&mut Sleep>, delay: Duration, cx: &mut Context<'_>) {
        while !self.exhausted
            && (self.running.is_empty() || self.failed || timer.as_mut().poll(cx).is_ready())
        {
            self.failed = false;
            match self.next.next() {
                Some((place, addr)) => {
                    self.running.push((place, Box::pin((self.dial)(addr))));
                    timer.as_mut().reset(Instant::now() + delay);
                }
                None => self.exhausted = true,
            }
        }
    }

    /// Polls the running attempts and answers the first connection.
    /// Failed attempts are removed and their errors kept.
    fn poll_running(&mut self, cx: &mut Context<'_>) -> Option<T> {
        let mut i = 0;
        while i < self.running.len() {
            match self.running[i].1.as_mut().poll(cx) {
                Poll::Ready(Ok(conn)) => return Some(conn),
                Poll::Ready(Err(e)) => {
                    let (place, _) = self.running.swap_remove(i);
                    self.keep_error(place, e);
                    self.failed = true;
                }
                Poll::Pending => i += 1,
            }
        }
        None
    }

    fn keep_error(&mut self, place: usize, e: io::Error) {
        if self
            .first_error
            .as_ref()
            .is_none_or(|(kept, _)| place < *kept)
        {
            self.first_error = Some((place, e));
        }
    }

    fn take_error(&mut self) -> io::Error {
        self.first_error
            .take()
            .map_or_else(|| io::Error::other("no address connected"), |(_, e)| e)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().expect(s)
    }

    #[test]
    fn interleaves_the_families_starting_with_the_first() {
        let got = interleave(vec![
            sa("[2001:db8::1]:53"),
            sa("[2001:db8::2]:53"),
            sa("[2001:db8::3]:53"),
            sa("192.0.2.1:53"),
        ]);
        assert_eq!(
            got,
            [
                sa("[2001:db8::1]:53"),
                sa("192.0.2.1:53"),
                sa("[2001:db8::2]:53"),
                sa("[2001:db8::3]:53"),
            ]
        );
        let got = interleave(vec![
            sa("192.0.2.1:53"),
            sa("[2001:db8::1]:53"),
            sa("192.0.2.2:53"),
        ]);
        assert_eq!(
            got,
            [
                sa("192.0.2.1:53"),
                sa("[2001:db8::1]:53"),
                sa("192.0.2.2:53")
            ]
        );
        assert!(interleave(Vec::new()).is_empty());
    }

    /// What a scripted address does when dialed.
    #[derive(Clone, Copy)]
    enum Plan {
        /// Never answers.
        Silent,
        /// Fails with this kind after this long.
        Fail(io::ErrorKind, Duration),
        /// Connects after this long.
        Connect(Duration),
    }

    type Scripted = Pin<Box<dyn Future<Output = io::Result<SocketAddr>>>>;

    /// Sets its flag when the attempt holding it is dropped.
    struct DropFlag(Rc<Cell<bool>>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    /// Races `plans` (addresses 192.0.2.1, .2, …) under paused time and
    /// answers the outcome, each address dialed with its start time in
    /// ms, and whether a silent attempt was dropped.
    async fn run(
        plans: &[Plan],
        delay: Duration,
    ) -> (io::Result<SocketAddr>, Vec<(u8, u64)>, bool) {
        let addrs: Vec<SocketAddr> = (1..=plans.len())
            .map(|i| SocketAddr::from(([192, 0, 2, u8::try_from(i).expect("few")], 53)))
            .collect();
        let started = Instant::now();
        let dialed = RefCell::new(Vec::new());
        let dropped = Rc::new(Cell::new(false));
        let dial = |addr: SocketAddr| -> Scripted {
            let host = host_of(addr);
            let ms = u64::try_from(started.elapsed().as_millis()).expect("ms");
            dialed.borrow_mut().push((host, ms));
            let flag = DropFlag(Rc::clone(&dropped));
            match plans[usize::from(host) - 1] {
                Plan::Silent => Box::pin(async move {
                    let _flag = flag;
                    std::future::pending::<io::Result<SocketAddr>>().await
                }),
                Plan::Fail(kind, after) => Box::pin(async move {
                    sleep(after).await;
                    Err(io::Error::from(kind))
                }),
                Plan::Connect(after) => Box::pin(async move {
                    sleep(after).await;
                    Ok(addr)
                }),
            }
        };
        let got = race(addrs, delay, dial).await;
        (got, dialed.take(), dropped.get())
    }

    fn host_of(addr: SocketAddr) -> u8 {
        match addr {
            SocketAddr::V4(v4) => v4.ip().octets()[3],
            SocketAddr::V6(_) => unreachable!("IPv4 only"),
        }
    }

    const NOW: Duration = Duration::ZERO;
    const DELAY: Duration = Duration::from_millis(100);

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_is_overtaken_after_the_delay_and_dropped() {
        let (got, dialed, dropped) = run(&[Plan::Silent, Plan::Connect(NOW)], DELAY).await;
        assert_eq!(host_of(got.expect("connected")), 2);
        assert_eq!(dialed, [(1, 0), (2, 100)]);
        assert!(dropped, "the losing attempt is dropped");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_starts_the_next_at_once() {
        let refused = Plan::Fail(io::ErrorKind::ConnectionRefused, NOW);
        let (got, dialed, _) = run(&[refused, Plan::Connect(NOW)], DELAY).await;
        assert_eq!(host_of(got.expect("connected")), 2);
        assert_eq!(dialed, [(1, 0), (2, 0)]);
    }

    /// RFC 8305 §5: a failure starts the next attempt even while an
    /// earlier one is still running.
    #[tokio::test(start_paused = true)]
    async fn a_failure_starts_the_next_while_another_runs() {
        let refused = Plan::Fail(io::ErrorKind::ConnectionRefused, NOW);
        let plans = [Plan::Silent, refused, Plan::Connect(NOW)];
        let (got, dialed, _) = run(&plans, DELAY).await;
        assert_eq!(host_of(got.expect("connected")), 3);
        assert_eq!(dialed, [(1, 0), (2, 100), (3, 100)]);
    }

    /// The earliest address's error, though a later one failed first.
    #[tokio::test(start_paused = true)]
    async fn no_address_connecting_gives_the_earliest_addresss_error() {
        let plans = [
            Plan::Fail(io::ErrorKind::TimedOut, Duration::from_millis(300)),
            Plan::Fail(io::ErrorKind::ConnectionRefused, NOW),
        ];
        let (got, dialed, _) = run(&plans, DELAY).await;
        assert_eq!(got.expect_err("none").kind(), io::ErrorKind::TimedOut);
        assert_eq!(dialed, [(1, 0), (2, 100)]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_address_is_not_found() {
        let (got, dialed, _) = run(&[], DELAY).await;
        assert_eq!(got.expect_err("none").kind(), io::ErrorKind::NotFound);
        assert!(dialed.is_empty());
    }

    /// The real dialer: a refused loopback port, then a listening one.
    #[tokio::test]
    async fn a_refused_socket_moves_on_to_a_listening_one() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_addr = dead.local_addr().expect("addr");
        drop(dead);
        let live = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let live_addr = live.local_addr().expect("addr");
        let started = std::time::Instant::now();
        let conn = race(
            vec![dead_addr, live_addr],
            Duration::from_secs(5),
            TcpStream::connect,
        )
        .await
        .expect("second address");
        assert_eq!(conn.peer_addr().expect("peer"), live_addr);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
