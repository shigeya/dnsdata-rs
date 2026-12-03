//! What every client checks of a reply before it accepts it, and the
//! random transaction ID of a query.

/// The fixed DNS message header.
const HEADER_LENGTH: usize = 12;

/// Why a reply was not accepted as the answer to a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// Shorter than the 12-octet header; carries the length.
    TooShort(usize),
    /// Another transaction ID than the query's.
    IdMismatch { response: u16, query: u16 },
}

/// Accepts `resp` as the reply to the query with ID `query_id` when it
/// has a full header and carries that ID (dnsdata-go `validateResponse`).
pub(crate) fn check(resp: &[u8], query_id: u16) -> Result<(), Rejection> {
    if resp.len() < HEADER_LENGTH {
        return Err(Rejection::TooShort(resp.len()));
    }
    let response = u16::from_be_bytes([resp[0], resp[1]]);
    if response != query_id {
        return Err(Rejection::IdMismatch {
            response,
            query: query_id,
        });
    }
    Ok(())
}

/// Whether the TC flag of the header is set.
pub(crate) fn is_truncated(resp: &[u8]) -> bool {
    resp.len() >= 4 && resp[2] & 0x02 != 0
}

/// A random transaction ID (dnsdata-go `wire.RandomQueryID`). The core
/// crate never reads a random source, so the network clients draw it.
pub(crate) fn random_query_id() -> Result<u16, getrandom::Error> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id)?;
    Ok(u16::from_be_bytes(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_length_and_id() {
        let mut resp = vec![0u8; 12];
        resp[0] = 0x12;
        resp[1] = 0x34;
        assert_eq!(check(&resp, 0x1234), Ok(()));
        assert_eq!(
            check(&resp, 0x1235),
            Err(Rejection::IdMismatch {
                response: 0x1234,
                query: 0x1235
            })
        );
        assert_eq!(check(&resp[..11], 0x1234), Err(Rejection::TooShort(11)));
    }

    #[test]
    fn reads_the_tc_flag() {
        assert!(is_truncated(&[0, 0, 0x02, 0]));
        assert!(!is_truncated(&[0, 0, 0x81, 0x80]));
        assert!(!is_truncated(&[0, 0, 0x02]));
    }
}
