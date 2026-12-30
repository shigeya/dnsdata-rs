//! The HTTP/1.1 of DoH: one POST per connection (RFC 9112), written by
//! hand so the crate needs no HTTP library. It covers what a DoH
//! exchange needs and no more: the request line and headers, the status
//! line, response headers, and a body framed by `Content-Length`,
//! `chunked`, or the end of the connection, read up to a limit.
//! Interim (1xx) responses are skipped. Connections are not reused
//! (`Connection: close`).

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt};

/// The longest status or header line, and the longest chunk-size line.
const MAX_LINE: usize = 8 * 1024;

/// The most octets the status line and headers of one response may take.
const MAX_HEAD: usize = 32 * 1024;

/// The most header lines of one response.
const MAX_HEADERS: usize = 100;

/// The most interim (1xx) responses skipped before the final one.
const MAX_INTERIM: usize = 8;

/// An `http` or `https` URL, split for the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    /// `https`.
    pub(crate) tls: bool,
    /// The host to dial and to name in TLS, without IPv6 brackets.
    pub(crate) host: String,
    /// The port to dial.
    pub(crate) port: u16,
    /// The `Host` header: the authority without a default port.
    pub(crate) authority: String,
    /// The request target: the path and query, `/` at least.
    pub(crate) target: String,
}

/// Splits `url`. Only `http` and `https` are accepted, with no user
/// information; a fragment is dropped. Spaces and control characters
/// are rejected, so the URL cannot add to the request line or headers, and
/// so is a character outside ASCII, which no request line can hold.
pub(crate) fn parse_url(url: &str) -> Result<Url, String> {
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(format!("{url:?}: spaces or control characters"));
    }
    if !url.is_ascii() {
        return Err(format!(
            "{url:?}: write a character outside ASCII as %XX in the path, and as an A-label in the host"
        ));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url:?}: not an absolute URL"))?;
    let (tls, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "https" => (true, 443),
        "http" => (false, 80),
        _ => return Err(format!("{url:?}: unsupported scheme {scheme:?}")),
    };
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') {
        return Err(format!("{url:?}: user information is not supported"));
    }
    let (host, port) = split_authority(authority).ok_or_else(|| format!("{url:?}: bad host"))?;
    let port = match port {
        None => default_port,
        Some(p) => p.parse().map_err(|_| format!("{url:?}: bad port {p:?}"))?,
    };
    let target = match path {
        "" => "/".to_owned(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_owned(),
    };
    let authority = if port == default_port {
        bracketed(host)
    } else {
        format!("{}:{port}", bracketed(host))
    };
    Ok(Url {
        tls,
        host: host.to_owned(),
        port,
        authority,
        target,
    })
}

/// The host and the port, if any, of an authority; an IPv6 host is in
/// brackets.
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        match after {
            "" => (host, None),
            _ => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    (!host.is_empty()).then_some((host, port))
}

fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// A POST of `body` to `url`: the request line, `Host`, the given
/// headers, `Content-Length` and `Connection: close`, then the body.
pub(crate) fn post_request(url: &Url, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\n",
        url.target, url.authority
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    [head.as_bytes(), body].concat()
}

/// The status and headers of a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Head {
    /// The status code.
    pub(crate) status: u16,
    /// The headers in order, names as received.
    headers: Vec<(String, String)>,
}

impl Head {
    /// The value of the first header named `name` (case ignored).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// How the body is delimited (RFC 9112 §6.3).
    fn framing(&self) -> Result<Framing, String> {
        if let Some(te) = self.header("transfer-encoding") {
            let last = te.rsplit(',').next().unwrap_or("").trim();
            return if last.eq_ignore_ascii_case("chunked") {
                Ok(Framing::Chunked)
            } else {
                Ok(Framing::UntilClose)
            };
        }
        let mut length = None;
        for (_, v) in self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        {
            for part in v.split(',') {
                let n = parse_digits(part.trim(), 10)
                    .ok_or_else(|| format!("bad Content-Length {v:?}"))?;
                if length.is_some_and(|l| l != n) {
                    return Err("conflicting Content-Length".to_owned());
                }
                length = Some(n);
            }
        }
        Ok(length.map_or(Framing::UntilClose, Framing::Length))
    }
}

/// A number of digits only in `radix` (no sign, unlike `u64::from_str`).
fn parse_digits(s: &str, radix: u32) -> Option<u64> {
    if s.is_empty() || !s.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(s, radix).ok()
}

/// How a response body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked,
    UntilClose,
}

/// Reads the status line and headers of the final response, skipping
/// up to [`MAX_INTERIM`] interim (1xx) responses.
pub(crate) async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Head, String> {
    for _ in 0..=MAX_INTERIM {
        let head = read_one_head(r).await?;
        if !(100..200).contains(&head.status) {
            return Ok(head);
        }
        if head.status == 101 {
            return Err("unexpected protocol switch (101)".to_owned());
        }
    }
    Err("too many interim responses".to_owned())
}

async fn read_one_head<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Head, String> {
    let mut budget = MAX_HEAD;
    let status_line = read_line(r, &mut budget).await?;
    let status = parse_status_line(&status_line)?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(r, &mut budget).await?;
        if line.is_empty() {
            return Ok(Head { status, headers });
        }
        if headers.len() == MAX_HEADERS {
            return Err("too many response headers".to_owned());
        }
        if line.starts_with([' ', '\t']) {
            return Err("folded response header".to_owned());
        }
        // RFC 9112 §5.1: no whitespace between the name and the colon.
        let (name, value) = line
            .split_once(':')
            .filter(|(n, _)| !n.is_empty() && !n.ends_with([' ', '\t']))
            .ok_or_else(|| format!("bad response header {line:?}"))?;
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
}

/// `HTTP/1.x SSS reason` → `SSS`.
fn parse_status_line(line: &str) -> Result<u16, String> {
    let bad = || format!("bad status line {line:?}");
    let rest = line.strip_prefix("HTTP/1.").ok_or_else(bad)?;
    let b = rest.as_bytes();
    let well_formed = b.len() >= 5
        && matches!(b[0], b'0' | b'1')
        && b[1] == b' '
        && b[2..5].iter().all(u8::is_ascii_digit)
        && (b.len() == 5 || b[5] == b' ');
    if !well_formed {
        return Err(bad());
    }
    rest[2..5].parse().map_err(|_| bad())
}

/// One line without its CRLF (or bare LF), taken from `budget`.
async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    budget: &mut usize,
) -> Result<String, String> {
    let cap = MAX_LINE.min(*budget);
    let mut buf = Vec::new();
    let n = (&mut *r)
        .take(cap as u64)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|e| format!("read response: {e}"))?;
    if buf.last() != Some(&b'\n') {
        return Err(if n == cap {
            "response header too long".to_owned()
        } else {
            "connection closed in the response header".to_owned()
        });
    }
    *budget -= n;
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    // Values outside ASCII (an old Latin-1 `Server:`) are not read as
    // anything but text, so a lossy decoding does not fail the response.
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Reads the body that follows `head`, keeping at most `limit` octets
/// (the rest is not read; dnsdata-go reads through `io.LimitReader`).
pub(crate) async fn read_body<R: AsyncBufRead + Unpin>(
    r: &mut R,
    head: &Head,
    limit: usize,
) -> Result<Vec<u8>, String> {
    match head.framing()? {
        Framing::Length(n) => {
            let want = usize::try_from(n).unwrap_or(usize::MAX).min(limit);
            let mut body = vec![0; want];
            r.read_exact(&mut body)
                .await
                .map_err(|e| format!("read body: {e}"))?;
            Ok(body)
        }
        Framing::Chunked => read_chunked(r, limit).await,
        Framing::UntilClose => read_to_close(r, limit).await,
    }
}

async fn read_chunked<R: AsyncBufRead + Unpin>(r: &mut R, limit: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let mut budget = MAX_LINE;
        let line = read_line(r, &mut budget)
            .await
            .map_err(|e| format!("read chunk size: {e}"))?;
        let size = line.split(';').next().unwrap_or("").trim();
        let size = parse_digits(size, 16).ok_or_else(|| format!("bad chunk size {line:?}"))?;
        if size == 0 {
            return Ok(body);
        }
        let room = limit - body.len();
        let take = usize::try_from(size).unwrap_or(usize::MAX).min(room);
        let start = body.len();
        body.resize(start + take, 0);
        r.read_exact(&mut body[start..])
            .await
            .map_err(|e| format!("read body: {e}"))?;
        if body.len() == limit {
            return Ok(body);
        }
        let mut crlf = MAX_LINE;
        let after = read_line(r, &mut crlf)
            .await
            .map_err(|e| format!("read body: {e}"))?;
        if !after.is_empty() {
            return Err("chunk not followed by CRLF".to_owned());
        }
    }
}

/// The body up to the end of the connection. Over TLS the end must be a
/// `close_notify`: a connection cut without one cannot be told from a
/// truncation, and fails (as in Go's net/http).
async fn read_to_close<R: AsyncRead + Unpin>(r: &mut R, limit: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    (&mut *r)
        .take(limit as u64)
        .read_to_end(&mut body)
        .await
        .map_err(|e| format!("read body: {e}"))?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        parse_url(s).expect(s)
    }

    #[test]
    fn parses_urls() {
        let u = url("https://dns.example/dns-query");
        assert!(u.tls);
        assert_eq!(
            (
                u.host.as_str(),
                u.port,
                u.authority.as_str(),
                u.target.as_str()
            ),
            ("dns.example", 443, "dns.example", "/dns-query")
        );
        let u = url("http://127.0.0.1:8080?x=1#frag");
        assert!(!u.tls);
        assert_eq!(
            (
                u.host.as_str(),
                u.port,
                u.authority.as_str(),
                u.target.as_str()
            ),
            ("127.0.0.1", 8080, "127.0.0.1:8080", "/?x=1")
        );
        let u = url("HTTPS://[2001:db8::1]:8443/q");
        assert_eq!(
            (u.host.as_str(), u.port, u.authority.as_str()),
            ("2001:db8::1", 8443, "[2001:db8::1]:8443")
        );
        assert_eq!(url("https://[::1]/").authority, "[::1]");
        for bad in [
            "dns.example/q",
            "ftp://x/",
            "https:///q",
            "https://u@x/",
            "https://x:99999/",
            "https://x:/",
            "https://[::1/",
            "https://h/p HTTP/1.1",
            "https://h/p\r\nX-Evil: 1",
            "https://h\t/",
            "https://h/caf\u{e9}",
            "https://b\u{fc}cher.example/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn writes_a_post() {
        let req = post_request(
            &url("https://dns.example:8443/dns-query"),
            &[("Content-Type", "application/dns-message")],
            b"\x01\x02",
        );
        assert_eq!(
            req,
            b"POST /dns-query HTTP/1.1\r\nHost: dns.example:8443\r\n\
              Content-Type: application/dns-message\r\n\
              Content-Length: 2\r\nConnection: close\r\n\r\n\x01\x02"
        );
    }

    async fn response(raw: &[u8], limit: usize) -> Result<(u16, Option<String>, Vec<u8>), String> {
        let mut r = raw;
        let head = read_head(&mut r).await?;
        let body = read_body(&mut r, &head, limit).await?;
        let ct = head.header("content-type").map(str::to_owned);
        Ok((head.status, ct, body))
    }

    #[tokio::test]
    async fn reads_a_content_length_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\
                    Content-Length: 3\r\n\r\nabcdef";
        let (status, ct, body) = response(raw, 1024).await.expect("response");
        assert_eq!(status, 200);
        assert_eq!(ct.as_deref(), Some("application/dns-message"));
        assert_eq!(body, b"abc");
        assert_eq!(response(raw, 2).await.expect("cut").2, b"ab");
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
        assert!(response(short, 1024).await.is_err());
    }

    #[tokio::test]
    async fn reads_a_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: x\r\n\r\n";
        assert_eq!(response(raw, 1024).await.expect("chunked").2, b"abcde");
        assert_eq!(response(raw, 4).await.expect("cut").2, b"abcd");
        let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
        assert!(response(bad, 1024).await.is_err());
        let short = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab";
        assert!(response(short, 1024).await.is_err());
        let no_crlf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabX\r\n0\r\n\r\n";
        assert!(response(no_crlf, 1024).await.is_err());
    }

    #[tokio::test]
    async fn reads_to_the_close_without_a_length() {
        let raw = b"HTTP/1.0 200 OK\nContent-Type: x\n\nabc";
        assert_eq!(response(raw, 1024).await.expect("close").2, b"abc");
        assert_eq!(response(raw, 2).await.expect("cut").2, b"ab");
    }

    #[tokio::test]
    async fn skips_interim_responses() {
        let raw =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
        let (status, _, body) = response(raw, 1024).await.expect("response");
        assert_eq!((status, body.len()), (204, 0));
        let endless = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INTERIM + 1);
        let raw = [
            &endless[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ]
        .concat();
        assert!(response(&raw, 1024).await.is_err());
    }

    #[tokio::test]
    async fn a_header_outside_utf8_is_kept_lossily() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: caf\xe9\r\nContent-Length: 1\r\n\r\nx";
        assert_eq!(response(raw, 1024).await.expect("latin-1").2, b"x");
    }

    #[tokio::test]
    async fn rejects_bad_heads() {
        for raw in [
            &b"HTTP/2 200\r\n\r\n"[..],
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 200OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n folded: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\n: no name\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n",
        ] {
            assert!(response(raw, 1024).await.is_err(), "{raw:?}");
        }
        let long = [
            &b"HTTP/1.1 200 OK\r\nX: "[..],
            &[b'a'; MAX_LINE],
            b"\r\n\r\n",
        ]
        .concat();
        assert!(response(&long, 1024).await.is_err());
        let status = response(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", 1)
            .await
            .expect("no reason phrase")
            .0;
        assert_eq!(status, 200);
    }
}
