//! LOC (RFC 1876).

use std::any::Any;

use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::text::parse_decimal;
use super::{Error, ResourceRecord};
use crate::wire::Builder;

/// The RDATA length, fixed.
const LOC_LENGTH: u16 = 16;
/// 2^31: the origin of the latitude and longitude axes.
const LOC_EQUATOR: f64 = 2_147_483_648.0;
/// 100,000 m in centimetres: the origin of the altitude axis.
const LOC_ALT_OFFSET: f64 = 10_000_000.0;
/// The largest size or precision, 90,000,000.00 m, in centimetres.
const MAX_PRECISION_CM: f64 = 9e9;
const U16_MAX: u64 = 0xffff;
const CM_PER_M: f64 = 100.0;
const MS_PER_ARCSEC: f64 = 1000.0;
const ARCSEC_PER_DEGREE: f64 = 3600.0;
const ARCSEC_PER_MINUTE: f64 = 60.0;
/// The defaults of RFC 1876 §3, encoded: 1 m, 10,000 m and 10 m.
const DEFAULT_SIZE: u8 = 0x12;
const DEFAULT_HORIZ_PRE: u8 = 0x16;
const DEFAULT_VERT_PRE: u8 = 0x13;

/// The RDATA of a LOC record (RFC 1876 §2): 16 octets.
///
/// Latitude and longitude are thousandths of an arc-second from 2^31 (the
/// equator / prime meridian); altitude is centimetres from 100,000 m
/// below the WGS-84 spheroid. Size and the two precisions are each one
/// octet, `mantissa << 4 | exponent` for `mantissa × 10^exponent` cm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loc {
    /// The version (0).
    pub version: u8,
    /// The size, encoded.
    pub size: u8,
    /// The horizontal precision, encoded.
    pub horiz_pre: u8,
    /// The vertical precision, encoded.
    pub vert_pre: u8,
    /// The latitude.
    pub latitude: u32,
    /// The longitude.
    pub longitude: u32,
    /// The altitude.
    pub altitude: u32,
}

impl Loc {
    /// Parses the presentation form of RFC 1876 §3:
    /// `d1 [m1 [s1.frac]] {N|S} d2 [m2 [s2.frac]] {E|W} alt[m] [siz[m]
    /// [hp[m] [vp[m]]]]`. Text that does not parse, or a value out of
    /// range, is a presentation-form error.
    ///
    /// Numbers are decimal, without an exponent. A size or precision is at
    /// most 90,000,000.00 m.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let tokens: Vec<&str> = value.split_whitespace().collect();
        let (latitude, used) = parse_coordinate(&tokens, 0, "N", "S")
            .map_err(|e| presentation(format!("LOC latitude: {e}")))?;
        let (longitude, used2) = parse_coordinate(&tokens, used, "E", "W")
            .map_err(|e| presentation(format!("LOC longitude: {e}")))?;
        let mut rest = tokens[used + used2..].iter();
        let alt = rest
            .next()
            .ok_or_else(|| presentation(format!("LOC: missing altitude in {value:?}")))?;
        let altitude = parse_centimeters(alt)
            .and_then(|cm| field_u32(cm + LOC_ALT_OFFSET))
            .ok_or_else(|| presentation(format!("LOC altitude {alt:?}: invalid")))?;
        let mut precision = |default: u8, what: &str| match rest.next() {
            None => Ok(default),
            Some(t) => {
                parse_precision(t).ok_or_else(|| presentation(format!("LOC {what} {t:?}: invalid")))
            }
        };
        Ok(Self {
            version: 0,
            size: precision(DEFAULT_SIZE, "size")?,
            horiz_pre: precision(DEFAULT_HORIZ_PRE, "horiz_pre")?,
            vert_pre: precision(DEFAULT_VERT_PRE, "vert_pre")?,
            latitude,
            longitude,
            altitude,
        })
    }
}

impl RecordHandler for Loc {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(LOC_LENGTH);
        b.append_u8(self.version);
        b.append_u8(self.size);
        b.append_u8(self.horiz_pre);
        b.append_u8(self.vert_pre);
        b.append_u32(self.latitude);
        b.append_u32(self.longitude);
        b.append_u32(self.altitude);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for LOC.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Loc::parse(value))
}

/// Reads `d [m [s.frac]] {pos|neg}` from `tokens[start..]`: the encoded
/// value and the tokens used. Minutes and seconds that do not parse are
/// left for the direction check, as in the siblings.
fn parse_coordinate(
    tokens: &[&str],
    start: usize,
    pos: &str,
    neg: &str,
) -> Result<(u32, usize), String> {
    let is_dir = |t: &str| t == pos || t == neg;
    let mut idx = start;
    let deg_tok = tokens.get(idx).ok_or("missing degrees")?;
    let degrees =
        parse_decimal(deg_tok, U16_MAX).ok_or_else(|| format!("degrees {deg_tok:?}: invalid"))?;
    idx += 1;
    let mut minutes = 0;
    let mut seconds = 0.0;
    if let Some(m) = tokens.get(idx).filter(|t| !is_dir(t))
        && let Some(m) = parse_decimal(m, U16_MAX)
    {
        minutes = m;
        idx += 1;
        if let Some(s) = tokens.get(idx).filter(|t| !is_dir(t))
            && let Some(s) = parse_number(s)
        {
            seconds = s;
            idx += 1;
        }
    }
    let dir = tokens
        .get(idx)
        .ok_or_else(|| format!("missing direction indicator ({pos} or {neg})"))?;
    idx += 1;
    if !is_dir(dir) {
        return Err(format!("expected {pos} or {neg}, got {dir:?}"));
    }
    let arcsec = degrees as f64 * ARCSEC_PER_DEGREE + minutes as f64 * ARCSEC_PER_MINUTE + seconds;
    let total_ms = (arcsec * MS_PER_ARCSEC).round();
    let offset = if *dir == pos { total_ms } else { -total_ms };
    let coordinate = field_u32(LOC_EQUATOR + offset).ok_or("coordinate out of range")?;
    Ok((coordinate, idx - start))
}

/// An altitude, size or precision in centimetres, from metres with an
/// optional `m`. Halves are rounded away from zero.
fn parse_centimeters(s: &str) -> Option<f64> {
    parse_number(s.strip_suffix('m').unwrap_or(s)).map(|m| (m * CM_PER_M).round())
}

/// A size or precision as its octet: `mantissa << 4 | exponent` for
/// `mantissa × 10^exponent` cm. `None` for a value below 0 or above
/// 90,000,000.00 m, which the octet does not hold.
fn parse_precision(s: &str) -> Option<u8> {
    let mut cm = parse_centimeters(s).filter(|cm| (0.0..=MAX_PRECISION_CM).contains(cm))?;
    let mut exp = 0;
    while cm >= 10.0 {
        cm = (cm / 10.0).round();
        exp += 1;
    }
    Some(((cm as u8) << 4) | exp)
}

/// The whole number `x` as a 32-bit field, which holds no other number.
fn field_u32(x: f64) -> Option<u32> {
    (0.0..=f64::from(u32::MAX)).contains(&x).then_some(x as u32)
}

/// A number as RFC 1876 §3 writes it: a sign, digits and a decimal point.
/// `str::parse` also reads `nan`, `inf` and exponents.
fn parse_number(s: &str) -> Option<f64> {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if !unsigned.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_decimal() {
        for (text, want) in [("1.5", 1.5), ("+1.", 1.0), ("-.5", -0.5), ("007", 7.0)] {
            assert_eq!(parse_number(text), Some(want), "{text}");
        }
        for text in [
            "", ".", "+", "-.", "1.2.3", "+-1", "1_0", "1e1", "nan", "+Inf", "0x1p3",
        ] {
            assert_eq!(parse_number(text), None, "{text}");
        }
    }

    #[test]
    fn precision_has_a_range() {
        assert_eq!(parse_precision("1m"), Some(DEFAULT_SIZE));
        assert_eq!(parse_precision("10000"), Some(DEFAULT_HORIZ_PRE));
        assert_eq!(parse_precision("10"), Some(DEFAULT_VERT_PRE));
        assert_eq!(parse_precision("0"), Some(0));
        assert_eq!(parse_precision("90000000.00"), Some(0x99));
        assert_eq!(parse_precision("90000000.01"), None);
        assert_eq!(parse_precision("-0.01"), None);
    }
}
