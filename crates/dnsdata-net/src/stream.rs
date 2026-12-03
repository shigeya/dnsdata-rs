//! The framing of DNS messages on a byte stream: a two-octet length in
//! front of each message (RFC 1035 §4.2.2), for TCP (RFC 7766 §8) and
//! TLS (RFC 7858 §3.3). Mirrors dnsdata-go `resolver/internal/stream`.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_MESSAGE_LENGTH: usize = 0xFFFF;

/// Writes `query` behind its length prefix in a single write (RFC 7766
/// §8) and reads one length-prefixed message back. The error names the
/// step that failed; callers add their own context.
pub(crate) async fn exchange<S>(s: &mut S, query: &[u8]) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).map_err(|_| {
        format!(
            "query of {} octets exceeds {MAX_MESSAGE_LENGTH}",
            query.len()
        )
    })?;
    let mut out = Vec::with_capacity(2 + query.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(query);
    s.write_all(&out).await.map_err(|e| format!("write: {e}"))?;
    // A TLS stream may hold the record until flushed; TCP sends at once.
    s.flush().await.map_err(|e| format!("write: {e}"))?;
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("read length: {e}"))?;
    let mut resp = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
    s.read_exact(&mut resp)
        .await
        .map_err(|e| format!("read body: {e}"))?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_the_query_and_reads_one_reply() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let peer = tokio::spawn(async move {
            let mut hdr = [0u8; 2];
            server.read_exact(&mut hdr).await.unwrap();
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
            server.read_exact(&mut q).await.unwrap();
            server.write_all(&[0, 3, 7, 8, 9]).await.unwrap();
            q
        });
        let resp = exchange(&mut client, &[1, 2]).await.unwrap();
        assert_eq!(resp, vec![7, 8, 9]);
        assert_eq!(peer.await.unwrap(), vec![1, 2]);
    }

    #[tokio::test]
    async fn rejects_an_oversized_query() {
        let (mut client, _server) = tokio::io::duplex(16);
        let err = exchange(&mut client, &vec![0u8; MAX_MESSAGE_LENGTH + 1])
            .await
            .unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
    }

    #[tokio::test]
    async fn names_a_short_read() {
        let (mut client, server) = tokio::io::duplex(16);
        drop(server);
        let err = exchange(&mut client, &[1]).await.unwrap_err();
        assert!(
            err.starts_with("write") || err.starts_with("read length"),
            "{err}"
        );
    }
}
