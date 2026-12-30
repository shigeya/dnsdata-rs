//! `host:port` strings, with the rules of Go's `net.SplitHostPort` and
//! `net.JoinHostPort`, so addresses normalise as in dnsdata-go.

/// The host and port of `addr`, or `None` when it is not `host:port`.
/// An IPv6 host must be in brackets (`[::1]:53`); the port is not
/// checked to be a number, as in Go.
pub(crate) fn split_host_port(addr: &str) -> Option<(&str, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        if host.contains('[') || host.contains(']') || port.contains([':', '[', ']']) {
            return None;
        }
        return Some((host, port));
    }
    let (host, port) = addr.rsplit_once(':')?;
    if host.contains([':', '[', ']']) || port.contains(['[', ']']) {
        return None;
    }
    Some((host, port))
}

/// `host:port`, bracketing a host that contains a colon (IPv6).
pub(crate) fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `addr` as is when it has a port, else `addr` with `default_port`. An
/// IPv6 address without a port may be in brackets.
pub(crate) fn with_default_port(addr: &str, default_port: &str) -> String {
    if split_host_port(addr).is_some() {
        return addr.to_owned();
    }
    let host = addr
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(addr);
    join_host_port(host, default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_like_go() {
        assert_eq!(split_host_port("1.2.3.4:53"), Some(("1.2.3.4", "53")));
        assert_eq!(split_host_port("[::1]:53"), Some(("::1", "53")));
        assert_eq!(split_host_port("host:"), Some(("host", "")));
        assert_eq!(split_host_port("1.2.3.4"), None);
        assert_eq!(split_host_port("::1"), None);
        assert_eq!(split_host_port("[::1]"), None);
        assert_eq!(split_host_port("[::1]:5:3"), None);
    }

    #[test]
    fn adds_the_default_port() {
        assert_eq!(with_default_port("1.2.3.4", "53"), "1.2.3.4:53");
        assert_eq!(with_default_port("1.2.3.4:5353", "53"), "1.2.3.4:5353");
        assert_eq!(with_default_port("[::1]:53", "53"), "[::1]:53");
        assert_eq!(with_default_port("::1", "853"), "[::1]:853");
        assert_eq!(with_default_port("[::1]", "853"), "[::1]:853");
        assert_eq!(with_default_port("dns.example", "853"), "dns.example:853");
    }
}
