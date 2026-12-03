//! IP address text in the form Go's `net.IP.String` writes it, which the
//! presentation strings must match octet for octet.

pub(crate) const IPV4_LENGTH: usize = 4;
pub(crate) const IPV6_LENGTH: usize = 16;
const IPV6_FIELDS: usize = 8;
/// The octets that make an IPv6 address IPv4-mapped (::ffff:a.b.c.d).
const V4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// `a.b.c.d`.
pub(crate) fn format_ipv4(a: &[u8; IPV4_LENGTH]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

/// Whether `a` is an IPv4-mapped IPv6 address (Go `ip.To4() != nil`).
pub(crate) fn is_v4_mapped(a: &[u8; IPV6_LENGTH]) -> bool {
    a[..V4_MAPPED_PREFIX.len()] == V4_MAPPED_PREFIX
}

/// Go's `net.IP.String` for a 16-octet address: an IPv4-mapped address
/// is written in dotted form; any other in RFC 5952 form, the first of
/// the longest runs of two or more zero fields written as `::`.
pub(crate) fn format_ip16(a: &[u8; IPV6_LENGTH]) -> String {
    if is_v4_mapped(a) {
        return format_ipv4(&[a[12], a[13], a[14], a[15]]);
    }
    let fields: Vec<u16> = a
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p))
        .collect();
    let (zero_start, zero_end) = longest_zero_run(&fields);
    let mut out = String::new();
    let mut i = 0;
    while i < IPV6_FIELDS {
        if Some(i) == zero_start {
            out.push_str("::");
            i = zero_end;
            if i >= IPV6_FIELDS {
                break;
            }
        } else if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{:x}", fields[i]));
        i += 1;
    }
    out
}

/// The first longest run of at least two zero fields, as (start, end).
fn longest_zero_run(fields: &[u16]) -> (Option<usize>, usize) {
    let (mut best_start, mut best_len) = (None, 0);
    let mut i = 0;
    while i < fields.len() {
        let run = fields[i..].iter().take_while(|&&f| f == 0).count();
        if run >= 2 && run > best_len {
            best_start = Some(i);
            best_len = run;
        }
        i += run.max(1);
    }
    (best_start, best_start.map_or(0, |s| s + best_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(hex: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn ipv6_text_matches_go() {
        let cases = [
            ("20010db8000000000000000000000001", "2001:db8::1"),
            ("20010000000000000000000000000001", "2001::1"),
            ("00000000000000000000000000000000", "::"),
            ("00000000000000000000000000000001", "::1"),
            ("20010db8000000010000000000000000", "2001:db8:0:1::"),
            ("20010db8000100000001000000000001", "2001:db8:1:0:1::1"),
            ("20010db8000000010000000100000001", "2001:db8:0:1:0:1:0:1"),
            ("20010000000000010000000000000001", "2001:0:0:1::1"),
            ("20010000000000010000000000010001", "2001::1:0:0:1:1"),
            ("00000000000000000000ffffc0000201", "192.0.2.1"),
            ("000000000000000000000000c0000201", "::c000:201"),
        ];
        for (hex, want) in cases {
            assert_eq!(format_ip16(&v6(hex)), want, "{hex}");
        }
    }
}
