//! The RFC 4034 §4.1.2 type bitmap used by NSEC, NSEC3 (RFC 5155) and
//! CSYNC (RFC 7477 §2.1).

use std::collections::BTreeMap;

use super::{Builder, Error};

/// A window covers 256 types in at most 32 octets.
const MAX_WINDOW_LENGTH: usize = 32;
/// Window number(1) + bitmap length(1).
const WINDOW_HEADER_LENGTH: usize = 2;
const BITS_PER_OCTET: usize = 8;
const HIGH_BIT: u8 = 0x80;

/// Encodes RR type numbers, in any order, into the bitmap form. Empty
/// input gives empty output.
pub fn encode_type_bitmap(rr_types: &[u16]) -> Vec<u8> {
    let mut windows: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
    for &t in rr_types {
        let [window, offset] = t.to_be_bytes();
        windows.entry(window).or_default().push(usize::from(offset));
    }
    let mut b = Builder::new();
    for (window, offsets) in windows {
        let max_offset = offsets.iter().copied().max().unwrap_or(0);
        let mut bitmap = vec![0u8; max_offset / BITS_PER_OCTET + 1];
        for off in offsets {
            bitmap[off / BITS_PER_OCTET] |= HIGH_BIT >> (off % BITS_PER_OCTET);
        }
        b.append_u8(window);
        b.append_u8(bitmap.len() as u8);
        b.append_bytes(&bitmap);
    }
    b.into_bytes()
}

/// Decodes a bitmap into its RR type numbers, window by window in the
/// order of the input. Fails with [`Error::TypeBitmap`] on a truncated
/// window or a window length outside 1-32.
pub fn decode_type_bitmap(bitmap: &[u8]) -> Result<Vec<u16>, Error> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < bitmap.len() {
        if pos + WINDOW_HEADER_LENGTH > bitmap.len() {
            return Err(Error::TypeBitmap(format!(
                "truncated window header at offset {pos}"
            )));
        }
        let window = u16::from(bitmap[pos]);
        let length = usize::from(bitmap[pos + 1]);
        pos += WINDOW_HEADER_LENGTH;
        if length == 0 || length > MAX_WINDOW_LENGTH {
            return Err(Error::TypeBitmap(format!("invalid window length {length}")));
        }
        let data = bitmap
            .get(pos..pos + length)
            .ok_or_else(|| Error::TypeBitmap("truncated window data".to_owned()))?;
        for (i, &octet) in data.iter().enumerate() {
            for bit in 0..BITS_PER_OCTET {
                if octet & (HIGH_BIT >> bit) != 0 {
                    out.push((window << 8) | (i * BITS_PER_OCTET + bit) as u16);
                }
            }
        }
        pos += length;
    }
    Ok(out)
}
