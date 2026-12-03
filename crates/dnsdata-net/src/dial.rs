//! TCP connections to a name that may have several addresses: Happy
//! Eyeballs (RFC 8305 §§4–5), so an address that does not answer
//! (typically an IPv6 route that drops packets) does not use up the
//! whole attempt before the next is tried.
//!
//! The addresses are taken in the order the system resolver gives them,
//! alternating between IPv6 and IPv4 starting with the family of the
//! first. One connection attempt starts, then the next after
//! [`ATTEMPT_DELAY`] or as soon as every running attempt has failed;
//! the first connection made wins and the others are dropped. UDP is not
//! raced: it has no handshake to wait for.
//!
//! dnsdata-go gets the same effect from `net.Dialer`, which races the
//! first family against the other after 300 ms.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, sleep};

/// How long one attempt runs alone before the next starts (RFC 8305
/// §5 recommends 250 ms).
pub(crate) const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

type Attempt = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

/// Connects to `host`:`port` (a name or an address literal). The error,
/// when no address connects, is the first attempt's.
pub(crate) async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = interleave(tokio::net::lookup_host((host, port)).await?.collect());
    race(addrs, ATTEMPT_DELAY).await
}

/// Connects to `addr` (`host:port`, IPv6 in brackets).
pub(crate) async fn connect_addr(addr: &str) -> io::Result<TcpStream> {
    let addrs = interleave(tokio::net::lookup_host(addr).await?.collect());
    race(addrs, ATTEMPT_DELAY).await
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

/// Starts an attempt per address, `delay` apart (or at once when all
/// running attempts have failed), and answers the first connection.
async fn race(addrs: Vec<SocketAddr>, delay: Duration) -> io::Result<TcpStream> {
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address"));
    }
    let mut next = addrs.into_iter();
    let mut running: Vec<Attempt> = Vec::new();
    let mut first_error: Option<io::Error> = None;
    let mut exhausted = false;
    let timer = sleep(Duration::ZERO);
    tokio::pin!(timer);
    poll_fn(|cx| {
        loop {
            // Start the next attempt when nothing runs or the delay is up.
            while !exhausted && (running.is_empty() || timer.as_mut().poll(cx).is_ready()) {
                match next.next() {
                    Some(a) => {
                        running.push(Box::pin(TcpStream::connect(a)));
                        timer.as_mut().reset(Instant::now() + delay);
                    }
                    None => exhausted = true,
                }
            }
            let mut i = 0;
            while i < running.len() {
                match running[i].as_mut().poll(cx) {
                    Poll::Ready(Ok(conn)) => return Poll::Ready(Ok(conn)),
                    Poll::Ready(Err(e)) => {
                        first_error.get_or_insert(e);
                        drop(running.swap_remove(i));
                    }
                    Poll::Pending => i += 1,
                }
            }
            if !running.is_empty() {
                return Poll::Pending;
            }
            if exhausted {
                let e = first_error
                    .take()
                    .unwrap_or_else(|| io::Error::other("no address connected"));
                return Poll::Ready(Err(e));
            }
            // Every attempt failed and addresses remain: start the next now.
        }
    })
    .await
}

#[cfg(test)]
mod tests {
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

    /// A refused address is skipped at once, without waiting the delay.
    #[tokio::test]
    async fn a_refused_address_moves_on_at_once() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_addr = dead.local_addr().expect("addr");
        drop(dead);
        let live = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let live_addr = live.local_addr().expect("addr");
        let started = std::time::Instant::now();
        race(vec![dead_addr, live_addr], Duration::from_secs(5))
            .await
            .expect("second address");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// An address that never answers does not hold up the next one
    /// beyond the delay. 192.0.2.1 (TEST-NET-1) is not routed: the SYN
    /// goes nowhere, or the host reports it unreachable at once.
    #[tokio::test]
    async fn a_silent_address_is_overtaken_after_the_delay() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let live_addr = live.local_addr().expect("addr");
        let started = std::time::Instant::now();
        race(
            vec![sa("192.0.2.1:9"), live_addr],
            Duration::from_millis(100),
        )
        .await
        .expect("second address");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn no_address_connecting_gives_the_first_error() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_addr = dead.local_addr().expect("addr");
        drop(dead);
        let err = race(vec![dead_addr, dead_addr], Duration::from_millis(50))
            .await
            .expect_err("refused");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        let err = race(Vec::new(), ATTEMPT_DELAY).await.expect_err("none");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
