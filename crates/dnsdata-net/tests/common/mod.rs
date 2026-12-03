//! What the network tests share: loopback UDP / TCP servers, canned
//! replies, and the shared signed vectors served over UDP. Nothing here
//! leaves the host.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dnsdata::dnssec::Zone;
use dnsdata::resolver::Response;
use dnsdata::resolver::memory::Authority;
use dnsdata::types::{CLASS_IN, TYPE_A};
use dnsdata::wire::{Builder, domain_name_to_wire, parse_message};
use dnsdata::zone::{Registry, ResourceRecord};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

/// The per-attempt wait of the retransmission tests: short enough to
/// keep them fast, long enough for loopback.
pub const RETRY_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(250);

/// QR, RD, RA, RCODE 0.
const RESPONSE_FLAGS: u16 = 0x8180;
/// The TC flag.
const FLAG_TC: u16 = 0x0200;

/// The transaction ID of a message.
pub fn id_of(msg: &[u8]) -> u16 {
    u16::from_be_bytes([msg[0], msg[1]])
}

/// `msg` with its transaction ID replaced.
pub fn with_id(mut msg: Vec<u8>, id: u16) -> Vec<u8> {
    msg[..2].copy_from_slice(&id.to_be_bytes());
    msg
}

fn append_question(b: &mut Builder, name: &str, rr_type: u16) {
    b.append_bytes(&domain_name_to_wire(name).expect("name"));
    b.append_u16(rr_type);
    b.append_u16(CLASS_IN);
}

fn append_rr(b: &mut Builder, owner: &str, rr_type: u16, ttl: u32, rdata: &[u8]) {
    append_question(b, owner, rr_type);
    b.append_u32(ttl);
    b.append_u16(u16::try_from(rdata.len()).expect("rdata length"));
    b.append_bytes(rdata);
}

/// A reply to `query` (its ID copied) with one answer record, or with no
/// answer and the TC flag when `tc` (dnsdata-go `buildResponseTo`).
pub fn build_response_to(
    query: &[u8],
    name: &str,
    rr_type: u16,
    ttl: u32,
    rdata: &[u8],
    tc: bool,
) -> Vec<u8> {
    let mut b = Builder::new();
    b.append_u16(id_of(query));
    b.append_u16(if tc {
        RESPONSE_FLAGS | FLAG_TC
    } else {
        RESPONSE_FLAGS
    });
    for count in [1, u16::from(!tc), 0, 0] {
        b.append_u16(count);
    }
    append_question(&mut b, name, rr_type);
    if !tc {
        append_rr(&mut b, name, rr_type, ttl, rdata);
    }
    b.into_bytes()
}

/// A reply with one answer and one authority record
/// (dnsdata-go `buildResponseWithAuthority`).
pub fn build_response_with_authority(
    query: &[u8],
    qname: &str,
    qtype: u16,
    answer: &[u8],
    auth_owner: &str,
    auth_type: u16,
    auth_rdata: &[u8],
) -> Vec<u8> {
    let mut b = Builder::new();
    b.append_u16(id_of(query));
    for v in [RESPONSE_FLAGS, 1, 1, 1, 0] {
        b.append_u16(v);
    }
    append_question(&mut b, qname, qtype);
    append_rr(&mut b, qname, qtype, 60, answer);
    append_rr(&mut b, auth_owner, auth_type, 3600, auth_rdata);
    b.into_bytes()
}

/// A header-and-question reply with `flags`.
pub fn build_empty_response(query: &[u8], qname: &str, qtype: u16, flags: u16) -> Vec<u8> {
    let mut b = Builder::new();
    b.append_u16(id_of(query));
    for v in [flags, 1, 0, 0, 0] {
        b.append_u16(v);
    }
    append_question(&mut b, qname, qtype);
    b.into_bytes()
}

/// `example.com. A 192.0.2.1` in reply to `query`.
pub fn answer_a(query: &[u8]) -> Vec<u8> {
    build_response_to(query, "example.com.", TYPE_A, 300, &[192, 0, 2, 1], false)
}

/// One datagram a server sends back, after `delay`.
pub struct Reply {
    pub delay: Duration,
    pub bytes: Vec<u8>,
}

/// A reply sent at once.
pub fn now(bytes: Vec<u8>) -> Reply {
    Reply {
        delay: Duration::ZERO,
        bytes,
    }
}

/// A reply sent after `delay`.
pub fn after(delay: Duration, bytes: Vec<u8>) -> Reply {
    Reply { delay, bytes }
}

/// A loopback UDP server; it stops when dropped.
pub struct UdpServer {
    pub addr: String,
    count: Arc<AtomicUsize>,
    ids: Arc<Mutex<Vec<u16>>>,
    task: JoinHandle<()>,
}

impl UdpServer {
    /// How many datagrams it has received.
    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// The transaction IDs of the datagrams received, in order.
    pub fn ids(&self) -> Vec<u16> {
        self.ids.lock().expect("ids").clone()
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A UDP socket on a free loopback port.
pub async fn loopback_udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.expect("bind udp")
}

/// Serves `sock`: `handler` gets the 1-based index of each datagram and
/// the datagram, and returns the replies (dnsdata-go `startUDPServer`).
pub fn serve_udp<H>(sock: UdpSocket, handler: H) -> UdpServer
where
    H: Fn(usize, &[u8]) -> Vec<Reply> + Send + Sync + 'static,
{
    let addr = sock.local_addr().expect("local addr").to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let ids = Arc::new(Mutex::new(Vec::new()));
    let (c, i) = (count.clone(), ids.clone());
    let sock = Arc::new(sock);
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let query = buf[..n].to_vec();
            if n >= 2 {
                i.lock().expect("ids").push(id_of(&query));
            }
            let index = c.fetch_add(1, Ordering::SeqCst) + 1;
            for reply in handler(index, &query) {
                send_later(sock.clone(), from, reply);
            }
        }
    });
    UdpServer {
        addr,
        count,
        ids,
        task,
    }
}

fn send_later(sock: Arc<UdpSocket>, to: std::net::SocketAddr, reply: Reply) {
    if reply.delay.is_zero() {
        let _ = sock.try_send_to(&reply.bytes, to);
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(reply.delay).await;
        let _ = sock.send_to(&reply.bytes, to).await;
    });
}

/// [`serve_udp`] on a free loopback port.
pub async fn start_udp_server<H>(handler: H) -> UdpServer
where
    H: Fn(usize, &[u8]) -> Vec<Reply> + Send + Sync + 'static,
{
    serve_udp(loopback_udp().await, handler)
}

/// Drops the first `k` datagrams and answers the rest with an A record.
pub async fn start_dropping_udp_server(k: usize) -> UdpServer {
    start_udp_server(move |n, q| {
        if n <= k {
            Vec::new()
        } else {
            vec![now(answer_a(q))]
        }
    })
    .await
}

/// A UDP socket and a TCP listener on the same loopback port, or `None`
/// when the port is taken for TCP.
pub async fn udp_and_tcp_pair() -> Option<(UdpSocket, TcpListener)> {
    let udp = loopback_udp().await;
    let addr = udp.local_addr().expect("local addr");
    let tcp = TcpListener::bind(addr).await.ok()?;
    Some((udp, tcp))
}

/// Builds the reply to a query.
pub type Responder = Box<dyn Fn(&[u8]) -> Vec<u8> + Send>;

/// What a one-connection TCP server does.
pub enum TcpMode {
    /// Reads one framed query and answers with the handler's reply.
    Answer(Responder),
    /// Closes the connection at once.
    Close,
    /// Holds the connection open and never answers.
    Silent,
}

/// Accepts one connection on `ln` and handles it as `mode` says.
pub fn serve_tcp_once(ln: TcpListener, mode: TcpMode) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok((conn, _)) = ln.accept().await else {
            return;
        };
        handle_tcp(conn, mode).await;
    })
}

async fn handle_tcp(mut conn: TcpStream, mode: TcpMode) {
    match mode {
        TcpMode::Close => drop(conn),
        TcpMode::Silent => {
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(conn);
        }
        TcpMode::Answer(handler) => {
            let mut hdr = [0u8; 2];
            if conn.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
            if conn.read_exact(&mut query).await.is_err() {
                return;
            }
            let resp = handler(&query);
            let mut out = u16::try_from(resp.len())
                .expect("length")
                .to_be_bytes()
                .to_vec();
            out.extend_from_slice(&resp);
            let _ = conn.write_all(&out).await;
        }
    }
}

// --- The shared signed vectors ---------------------------------------

pub const ROOT: &str = include_str!("../../../../testdata/signed/root.zone");
pub const TLD: &str = include_str!("../../../../testdata/signed/test.zone");
pub const LEAF: &str = include_str!("../../../../testdata/signed/example.test.zone");
pub const ANCHORS: &str = include_str!("../../../../testdata/signed/root-anchors.json");
pub const CASES: &str = include_str!("../../../../testdata/signed/cases.json");
/// QR and AA.
const AUTHORITY_FLAGS: u16 = 0x8400;

#[derive(Deserialize)]
pub struct Case {
    pub qname: String,
    pub qtype: u16,
    pub clock: String,
    pub verdict: String,
    #[serde(rename = "reasonCode")]
    pub reason_code: Option<String>,
}

#[derive(Deserialize)]
struct Cases {
    cases: Vec<Case>,
}

pub fn cases() -> Vec<Case> {
    serde_json::from_str::<Cases>(CASES).expect("cases").cases
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

fn zone(text: &str) -> Zone {
    let mut z = Zone::with_registry(registry());
    z.read_string(text);
    z
}

pub fn authority() -> Authority {
    Authority::builder()
        .zone(".", &zone(ROOT))
        .zone("test.", &zone(TLD))
        .zone("example.test.", &zone(LEAF))
        .build()
        .expect("authority")
}

/// `resp` as the reply a server sends to `query`.
pub fn encode(query: &[u8], resp: &Response, qname: &str, qtype: u16) -> Vec<u8> {
    let reg = registry();
    let count = u16::try_from(resp.records.len()).expect("count");
    let mut b = Builder::new();
    for v in [
        id_of(query),
        AUTHORITY_FLAGS | u16::from(resp.rcode),
        1,
        count,
        0,
        0,
    ] {
        b.append_u16(v);
    }
    let question = ResourceRecord::new(qname, 0, CLASS_IN, qtype, "");
    question.wire_header(&mut b).expect("question");
    for rr in &resp.records {
        rr.wire_header(&mut b).expect("header");
        b.append_u32(rr.ttl);
        rr.wire_body(&reg, &mut b).expect("body");
    }
    b.into_bytes()
}

/// The shared signed zones served over UDP on a loopback port.
pub async fn start_authority_server() -> UdpServer {
    let auth = authority();
    start_udp_server(move |_, q| {
        let Ok(msg) = parse_message(q) else {
            return Vec::new();
        };
        let (name, qtype) = (msg.question.name.clone(), msg.question.rr_type);
        vec![now(encode(q, &auth.respond(&name, qtype), &name, qtype))]
    })
    .await
}

/// Unix seconds of `YYYY-MM-DDThh:mm:ssZ` (days from the civil date,
/// H. Hinnant's algorithm).
pub fn unix_seconds(s: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().expect("digits");
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}
