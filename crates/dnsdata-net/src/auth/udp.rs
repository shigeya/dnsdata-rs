//! The UDP leg of a query: transmissions, retransmissions on the same
//! socket with the same ID, and the datagrams skipped while waiting.
//! Mirrors dnsdata-go `resolver/auth/udp.go`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use dnsdata::resolver::message::is_truncated;
use tokio::net::UdpSocket;

use super::{Client, Error};
use crate::deadline::{attempt_end, expired, run_until, run_until_deadline};
use crate::reply::{Rejection, check};

/// How one transmission ended without an accepted reply.
enum AttemptFailure {
    /// No reply before the attempt's end.
    TimedOut,
    /// The socket failed.
    Io(String),
}

/// The last rejection of each kind seen while waiting, so the final
/// error names every kind that arrived (dnsdata-go `strayDatagrams`).
#[derive(Default)]
struct Stray {
    id_mismatch: Option<Rejection>,
    too_short: Option<Rejection>,
}

impl Stray {
    fn record(&mut self, r: Rejection) {
        match r {
            Rejection::IdMismatch { .. } => self.id_mismatch = Some(r),
            Rejection::TooShort(_) => self.too_short = Some(r),
        }
    }

    /// The recorded rejections, ID mismatch first.
    fn into_errors(self) -> Vec<Error> {
        [self.id_mismatch, self.too_short]
            .into_iter()
            .flatten()
            .map(Error::from)
            .collect()
    }
}

impl Client {
    /// Sends `query` over UDP to one server, retransmitting it up to the
    /// configured number of attempts, and returns the first reply that
    /// carries `id`. Every attempt reuses the socket, so a late reply to
    /// an earlier transmission is accepted while a later attempt waits.
    /// Datagrams that are too short or carry another ID are skipped.
    /// Answers [`Error::Truncated`] when the reply has the TC flag.
    pub(super) async fn query_udp(
        &self,
        addr: &str,
        id: u16,
        query: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, Error> {
        let sock = match run_until_deadline(deadline, connect(addr)).await {
            None => return Err(Error::Timeout(format!("udp dial {addr}"))),
            Some(Err(e)) => return Err(Error::transport(format!("udp dial {addr}: {e}"))),
            Some(Ok(s)) => s,
        };
        let mut buf = vec![0u8; self.udp_buf_size];
        let mut stray = Stray::default();
        for _ in 0..self.udp_attempts {
            if expired(deadline) {
                return Err(Error::Timeout(format!("udp {addr}")));
            }
            match self
                .udp_attempt(&sock, &mut buf, id, query, deadline, &mut stray)
                .await
            {
                Ok(n) if is_truncated(&buf[..n]) => return Err(Error::Truncated),
                Ok(n) => return Ok(buf[..n].to_vec()),
                Err(_) if expired(deadline) => {
                    return Err(Error::Timeout(format!("udp {addr}")));
                }
                Err(AttemptFailure::Io(e)) => {
                    return Err(Error::transport(format!("udp {addr}: {e}")));
                }
                Err(AttemptFailure::TimedOut) => {}
            }
        }
        Err(Error::Transport {
            message: format!(
                "udp {addr}: no reply after {} attempts: read: timed out",
                self.udp_attempts
            ),
            stray: stray.into_errors(),
        })
    }

    /// Transmits `query` once and reads until a reply carrying `id`
    /// arrives or the attempt ends; answers the reply's length in `buf`.
    async fn udp_attempt(
        &self,
        sock: &UdpSocket,
        buf: &mut [u8],
        id: u16,
        query: &[u8],
        deadline: Option<Instant>,
        stray: &mut Stray,
    ) -> Result<usize, AttemptFailure> {
        let end = attempt_end(self.timeout, deadline);
        let exchange = async {
            sock.send(query)
                .await
                .map_err(|e| AttemptFailure::Io(format!("write: {e}")))?;
            loop {
                let n = sock
                    .recv(buf)
                    .await
                    .map_err(|e| AttemptFailure::Io(format!("read: {e}")))?;
                match check(&buf[..n], id) {
                    Ok(()) => return Ok(n),
                    Err(r) => stray.record(r),
                }
            }
        };
        run_until(end, exchange)
            .await
            .unwrap_or(Err(AttemptFailure::TimedOut))
    }
}

/// A UDP socket connected to `addr`, bound to the unspecified address of
/// the same family.
async fn connect(addr: &str) -> io::Result<UdpSocket> {
    let target = tokio::net::lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?;
    let local: SocketAddr = if target.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(local).await?;
    sock.connect(target).await?;
    Ok(sock)
}
