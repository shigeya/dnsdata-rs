//! Parsing DNS messages (RFC 1035 §4.1).

use super::{Error, be16, be32, parse_domain_name};

const HEADER_LENGTH: usize = 12;
/// QTYPE(2) + QCLASS(2).
const QUESTION_FIXED_LENGTH: usize = 4;
/// TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2).
const RR_FIXED_LENGTH: usize = 10;

const FLAG_QR: u16 = 1 << 15;
const FLAG_AA: u16 = 1 << 10;
const FLAG_TC: u16 = 1 << 9;
const FLAG_RD: u16 = 1 << 8;
const FLAG_RA: u16 = 1 << 7;
const FLAG_AD: u16 = 1 << 5;
const FLAG_CD: u16 = 1 << 4;
const RCODE_MASK: u16 = 0x000f;

/// The 12-octet message header (RFC 1035 §4.1.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qd_count: u16,
    pub an_count: u16,
    pub ns_count: u16,
    pub ar_count: u16,
}

impl Header {
    /// The message is a response.
    pub fn qr(&self) -> bool {
        self.flags & FLAG_QR != 0
    }

    /// The response is authoritative.
    pub fn aa(&self) -> bool {
        self.flags & FLAG_AA != 0
    }

    /// The response was truncated.
    pub fn tc(&self) -> bool {
        self.flags & FLAG_TC != 0
    }

    /// Recursion was desired.
    pub fn rd(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    /// The responder is willing to recurse.
    pub fn ra(&self) -> bool {
        self.flags & FLAG_RA != 0
    }

    /// The responder says it validated the data (RFC 4035 §3). A
    /// diagnostic only: this library never uses it in place of its own
    /// chain validation.
    pub fn ad(&self) -> bool {
        self.flags & FLAG_AD != 0
    }

    /// Checking was disabled by the requestor.
    pub fn cd(&self) -> bool {
        self.flags & FLAG_CD != 0
    }

    /// The 4-bit response code.
    pub fn rcode(&self) -> u8 {
        (self.flags & RCODE_MASK) as u8
    }
}

/// The (qname, qtype, qclass) of the question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub rr_type: u16,
    pub class: u16,
}

/// A resource record with its RDATA still in wire form. `rdata` borrows
/// the message; `rdata_start` is its offset in the message, so names in
/// RDATA can be decoded with [`parse_domain_name`] at the right position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRR<'a> {
    pub name: String,
    pub rr_type: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: &'a [u8],
    pub rdata_start: usize,
}

/// A decoded DNS message. It borrows the message octets, which it keeps
/// in `raw` so that names referenced from RDATA can be decompressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage<'a> {
    pub raw: &'a [u8],
    pub header: Header,
    pub question: Question,
    pub answer: Vec<RawRR<'a>>,
    pub authority: Vec<RawRR<'a>>,
    pub additional: Vec<RawRR<'a>>,
}

/// Decodes a DNS message. Exactly one question is accepted (real-world
/// practice); anything else, and any malformed part, fails with
/// [`Error::MessageMalformed`].
pub fn parse_message(msg: &[u8]) -> Result<RawMessage<'_>, Error> {
    if msg.len() < HEADER_LENGTH {
        return Err(Error::MessageMalformed(format!(
            "header truncated (len={})",
            msg.len()
        )));
    }
    let header = Header {
        id: be16(msg, 0),
        flags: be16(msg, 2),
        qd_count: be16(msg, 4),
        an_count: be16(msg, 6),
        ns_count: be16(msg, 8),
        ar_count: be16(msg, 10),
    };
    if header.qd_count != 1 {
        return Err(Error::MessageMalformed(format!(
            "QDCount={} (only 1 supported)",
            header.qd_count
        )));
    }
    let (question, pos) = parse_question(msg, HEADER_LENGTH)?;
    let (answer, pos) =
        parse_rr_section(msg, pos, header.an_count).map_err(|e| malformed("answer section", &e))?;
    let (authority, pos) = parse_rr_section(msg, pos, header.ns_count)
        .map_err(|e| malformed("authority section", &e))?;
    let (additional, _) = parse_rr_section(msg, pos, header.ar_count)
        .map_err(|e| malformed("additional section", &e))?;
    Ok(RawMessage {
        raw: msg,
        header,
        question,
        answer,
        authority,
        additional,
    })
}

fn malformed(part: &str, err: &str) -> Error {
    Error::MessageMalformed(format!("{part}: {err}"))
}

fn parse_question(msg: &[u8], pos: usize) -> Result<(Question, usize), Error> {
    let (name, pos) =
        parse_domain_name(msg, pos).map_err(|e| malformed("question qname", &e.to_string()))?;
    if pos + QUESTION_FIXED_LENGTH > msg.len() {
        return Err(Error::MessageMalformed(
            "question fields truncated".to_owned(),
        ));
    }
    let question = Question {
        name,
        rr_type: be16(msg, pos),
        class: be16(msg, pos + 2),
    };
    Ok((question, pos + QUESTION_FIXED_LENGTH))
}

/// Reads `count` RRs from `pos`; the error is the detail text.
fn parse_rr_section(
    msg: &[u8],
    mut pos: usize,
    count: u16,
) -> Result<(Vec<RawRR<'_>>, usize), String> {
    // Do not trust the header count for the allocation: an RR takes at
    // least a root owner name and the fixed fields.
    let fits = msg.len().saturating_sub(pos) / (1 + RR_FIXED_LENGTH);
    let mut out = Vec::with_capacity(usize::from(count).min(fits));
    for i in 0..count {
        let (rr, next) = parse_rr(msg, pos).map_err(|e| format!("RR {i}: {e}"))?;
        out.push(rr);
        pos = next;
    }
    Ok((out, pos))
}

/// One RR at `pos`: owner name (possibly compressed), the fixed fields
/// and RDATA.
fn parse_rr(msg: &[u8], pos: usize) -> Result<(RawRR<'_>, usize), String> {
    let (name, pos) = parse_domain_name(msg, pos).map_err(|e| format!("owner name: {e}"))?;
    if pos + RR_FIXED_LENGTH > msg.len() {
        return Err(format!("RR fixed fields truncated at {pos}"));
    }
    let rdlen = usize::from(be16(msg, pos + 8));
    let rdata_start = pos + RR_FIXED_LENGTH;
    let rdata = msg.get(rdata_start..rdata_start + rdlen).ok_or_else(|| {
        format!(
            "rdata truncated (need {rdlen}, have {})",
            msg.len() - rdata_start
        )
    })?;
    let rr = RawRR {
        name,
        rr_type: be16(msg, pos),
        class: be16(msg, pos + 2),
        ttl: be32(msg, pos + 4),
        rdata,
        rdata_start,
    };
    Ok((rr, rdata_start + rdlen))
}
