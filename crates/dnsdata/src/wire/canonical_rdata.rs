//! The canonical form of RDATA octets (dnsdata-go `internal/rdata`).

use std::borrow::Cow;

/// A field of the RDATA: a name, or what stands in front of one.
#[derive(Clone, Copy)]
enum Field {
    Name,
    CharacterString,
    Octets(usize),
}

use Field::{CharacterString, Name, Octets};

const A6_MAX_PREFIX: u8 = 128;
const A6_ADDRESS_OCTETS: usize = 16;
const MAX_LABEL_OCTETS: usize = 63;

/// The canonical form (RFC 4034 §6.2) of `rdata`, the uncompressed RDATA of
/// a record of type `rr_type`: the names in it with the letters A to Z in
/// lowercase, for the types where the form asks for that. RDATA that does
/// not have the shape of its type is returned as it is.
pub(crate) fn canonical_rdata(rr_type: u16, rdata: &[u8]) -> Cow<'_, [u8]> {
    let names = names_in(&layout_of(rr_type, rdata), rdata).unwrap_or_default();
    let is_canonical =
        |&(start, end): &(usize, usize)| !rdata[start..end].iter().any(u8::is_ascii_uppercase);
    if names.iter().all(is_canonical) {
        return Cow::Borrowed(rdata);
    }
    let mut out = rdata.to_vec();
    for (start, end) in names {
        // The length of a label is below 'A'.
        out[start..end].make_ascii_lowercase();
    }
    Cow::Owned(out)
}

/// The fields up to the last name, of the types whose names are lowercase in
/// the canonical form: the list of RFC 4034 §6.2 without NSEC (RFC 6840
/// §5.1) and HINFO, which holds no name. Later types are not on it, and none
/// may be added (RFC 3597 §7).
fn layout_of(rr_type: u16, rdata: &[u8]) -> Vec<Field> {
    match rr_type {
        // NS, MD, MF, CNAME, MB, MG, MR, PTR, NXT, DNAME
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 30 | 39 => vec![Name],
        // SOA, MINFO, RP
        6 | 14 | 17 => vec![Name, Name],
        // MX, AFSDB, RT, KX
        15 | 18 | 21 | 36 => vec![Octets(2), Name],
        // PX
        26 => vec![Octets(2), Name, Name],
        // SRV
        33 => vec![Octets(6), Name],
        // NAPTR
        35 => vec![
            Octets(4),
            CharacterString,
            CharacterString,
            CharacterString,
            Name,
        ],
        // SIG, RRSIG
        24 | 46 => vec![Octets(18), Name],
        // A6 (RFC 2874 §3.1): the length of the prefix, the rest of the
        // address, and the name of the prefix unless its length is 0.
        38 => match rdata.first() {
            Some(&prefix @ 1..=A6_MAX_PREFIX) => {
                let address = A6_ADDRESS_OCTETS - usize::from(prefix) / 8;
                vec![Octets(1 + address), Name]
            }
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Where each name of `rdata` starts and ends; `None` when `rdata` does not
/// have the fields of `layout`.
fn names_in(layout: &[Field], rdata: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut names = Vec::new();
    let mut pos = 0;
    for field in layout {
        let end = match *field {
            Name => name_end(rdata, pos)?,
            CharacterString => pos + 1 + usize::from(*rdata.get(pos)?),
            Octets(n) => pos + n,
        };
        if matches!(field, Name) {
            names.push((pos, end));
        }
        pos = end;
    }
    Some(names)
}

/// The offset just past the uncompressed name at `start`.
fn name_end(rdata: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    loop {
        let n = usize::from(*rdata.get(pos)?);
        if n > MAX_LABEL_OCTETS {
            return None;
        }
        pos += 1 + n;
        if n == 0 {
            return Some(pos);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    const VECTORS: usize = 34;

    #[derive(Deserialize)]
    struct Vectors {
        vectors: Vec<Vector>,
    }

    #[derive(Deserialize)]
    struct Vector {
        name: String,
        #[serde(rename = "type")]
        rr_type: u16,
        rdata: String,
        canonical: String,
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The shared `testdata/canonical_rdata.json` (dnsdata-go
    /// `TestCanonical`).
    #[test]
    fn shared_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/canonical_rdata.json"
        );
        let text = std::fs::read_to_string(path).expect("canonical_rdata.json");
        let parsed: Vectors = serde_json::from_str(&text).expect("canonical_rdata.json parses");
        assert_eq!(parsed.vectors.len(), VECTORS);
        for v in parsed.vectors {
            let rdata = unhex(&v.rdata);
            let got = canonical_rdata(v.rr_type, &rdata);
            assert_eq!(*got, unhex(&v.canonical), "{}", v.name);
        }
    }
}
