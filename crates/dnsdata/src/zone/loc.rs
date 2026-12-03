//! LOC (RFC 1876).

use std::any::Any;

use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::{Error, ResourceRecord};
use crate::wire::Builder;

/// The RDATA length, fixed.
const LOC_LENGTH: u16 = 16;
/// 2^31: the origin of the latitude and longitude axes.
const LOC_EQUATOR: i64 = 1 << 31;
/// 100,000 m in centimetres: the origin of the altitude axis.
const LOC_ALT_OFFSET: i64 = 10_000_000;
const CM_PER_M: f64 = 100.0;
const MS_PER_ARCSEC: f64 = 1000.0;
const ARCSEC_PER_DEGREE: f64 = 3600.0;
const ARCSEC_PER_MINUTE: f64 = 60.0;
/// The defaults of RFC 1876 §3, in metres.
const DEFAULT_SIZE_M: f64 = 1.0;
const DEFAULT_HORIZ_PRE_M: f64 = 10_000.0;
const DEFAULT_VERT_PRE_M: f64 = 10.0;
/// The largest mantissa and exponent of a precision octet.
const MAX_PRECISION_DIGIT: i64 = 9;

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
    /// Numbers are read as Go's `strconv` reads them, except that a
    /// hexadecimal float (`0x1p3`) is not accepted here.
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
        let alt_m = parse_meters(alt)
            .ok_or_else(|| presentation(format!("LOC altitude {alt:?}: invalid")))?;
        let alt_cm = round_i64(alt_m * CM_PER_M).wrapping_add(LOC_ALT_OFFSET);
        let altitude = u32::try_from(alt_cm)
            .map_err(|_| presentation(format!("LOC altitude out of range: {alt_m} m")))?;
        let mut optional = |default: f64, what: &str| match rest.next() {
            None => Ok(default),
            Some(t) => {
                parse_meters(t).ok_or_else(|| presentation(format!("LOC {what} {t:?}: invalid")))
            }
        };
        let size = optional(DEFAULT_SIZE_M, "size")?;
        let horiz_pre = optional(DEFAULT_HORIZ_PRE_M, "horiz_pre")?;
        let vert_pre = optional(DEFAULT_VERT_PRE_M, "vert_pre")?;
        Ok(Self {
            version: 0,
            size: encode_precision(size),
            horiz_pre: encode_precision(horiz_pre),
            vert_pre: encode_precision(vert_pre),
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
    let degrees: i64 = deg_tok
        .parse()
        .map_err(|e| format!("degrees {deg_tok:?}: {e}"))?;
    idx += 1;
    let mut minutes = 0i64;
    let mut seconds = 0.0;
    if let Some(m) = tokens.get(idx).filter(|t| !is_dir(t))
        && let Ok(m) = m.parse::<i64>()
    {
        minutes = m;
        idx += 1;
        if let Some(s) = tokens.get(idx).filter(|t| !is_dir(t))
            && let Some(s) = go_parse_float(s)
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
    let total_ms = round_i64(arcsec * MS_PER_ARCSEC);
    let wire = if *dir == pos {
        LOC_EQUATOR.wrapping_add(total_ms)
    } else {
        LOC_EQUATOR.wrapping_sub(total_ms)
    };
    let wire = u32::try_from(wire).map_err(|_| "coordinate out of uint32 range".to_owned())?;
    Ok((wire, idx - start))
}

/// An altitude, size or precision in metres, with an optional `m`.
fn parse_meters(s: &str) -> Option<f64> {
    go_parse_float(s.strip_suffix('m').unwrap_or(s))
}

/// Metres as a precision octet: `mantissa << 4 | exponent` for
/// `mantissa × 10^exponent` cm, each saturating at 9. Zero or less is 0.
fn encode_precision(meters: f64) -> u8 {
    let mut cm = round_i64(meters * CM_PER_M);
    if cm <= 0 {
        return 0;
    }
    let mut exp = 0;
    while cm >= 10 && exp < MAX_PRECISION_DIGIT {
        cm = round_i64(cm as f64 / 10.0);
        exp += 1;
    }
    let mantissa = cm.min(MAX_PRECISION_DIGIT);
    ((mantissa << 4) | exp) as u8
}

/// Go's `int64(math.Round(x))`: halves away from zero, saturating at
/// the ends of the range, NaN to 0 (as Go does on arm64).
fn round_i64(x: f64) -> i64 {
    x.round() as i64
}

/// `strconv.ParseFloat(s, 64)` for decimal text: a value out of range is
/// an error rather than an infinity, and a signed NaN is rejected.
/// Hexadecimal floats, which Go accepts, are not.
fn go_parse_float(s: &str) -> Option<f64> {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    let lower = unsigned.to_ascii_lowercase();
    if lower == "nan" && unsigned.len() != s.len() {
        return None;
    }
    if lower.starts_with("0x") {
        return None;
    }
    let v: f64 = s.parse().ok()?;
    if v.is_infinite() && lower != "inf" && lower != "infinity" {
        return None;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_float_follows_strconv() {
        assert_eq!(go_parse_float("1.5"), Some(1.5));
        assert_eq!(go_parse_float("+Inf"), Some(f64::INFINITY));
        assert!(go_parse_float("NaN").is_some_and(f64::is_nan));
        assert_eq!(go_parse_float("-nan"), None);
        assert_eq!(go_parse_float("1e400"), None);
        assert_eq!(go_parse_float("1_0"), None);
        assert_eq!(go_parse_float(""), None);
    }

    #[test]
    fn precision_saturates() {
        assert_eq!(encode_precision(1.0), 0x12);
        assert_eq!(encode_precision(10_000.0), 0x16);
        assert_eq!(encode_precision(0.0), 0);
        assert_eq!(encode_precision(1e30), 0x99);
    }
}
