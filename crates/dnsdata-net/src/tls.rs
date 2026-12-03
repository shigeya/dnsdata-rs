//! The TLS client of DoT (and DoH). Every use of rustls is in this
//! module: the rest of the crate sees a [`Connector`] that turns a TCP
//! stream into an authenticated byte stream, and the public API takes
//! root certificates as DER octets and server names as strings. Replacing
//! the TLS stack, or its crypto provider (ring today), touches only this
//! file and `Cargo.toml`.
//!
//! Servers are authenticated as in the strict privacy profile of
//! RFC 8310: the certificate must chain to a trusted root and match the
//! name or address the client expects, over TLS 1.2 or 1.3.

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// TLS 1.2 and 1.3; rustls has nothing older.
const PROTOCOL_VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS13, &rustls::version::TLS12];

/// Opens authenticated TLS sessions over TCP streams. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Connector(TlsConnector);

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Connector")
    }
}

impl Connector {
    /// A connector that trusts `roots` (DER certificates), or the
    /// operating system's trust store when `roots` is `None`, and offers
    /// the application protocols `alpn` (RFC 7301; none for DoT,
    /// `http/1.1` for DoH).
    pub(crate) fn new(roots: Option<&[Vec<u8>]>, alpn: &[&[u8]]) -> Result<Self, String> {
        let store = match roots {
            Some(ders) => store_of(ders)?,
            None => system_roots()?,
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&PROTOCOL_VERSIONS)
            .map_err(|e| format!("tls configuration: {e}"))?
            .with_root_certificates(store)
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Self(TlsConnector::from(Arc::new(config))))
    }

    /// Runs the handshake on `tcp` and checks that the certificate names
    /// `server_name` (a DNS name or an IP address).
    pub(crate) async fn connect(
        &self,
        tcp: TcpStream,
        server_name: &str,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + use<>, String> {
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|e| format!("server name {server_name:?}: {e}"))?;
        self.0
            .connect(name, tcp)
            .await
            .map_err(|e| format!("tls handshake: {e}"))
    }
}

fn store_of(ders: &[Vec<u8>]) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    for (i, der) in ders.iter().enumerate() {
        store
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| format!("root certificate {i}: {e}"))?;
    }
    Ok(store)
}

/// The operating system's trust store. Certificates that do not parse
/// are skipped; none at all is an error.
fn system_roots() -> Result<RootCertStore, String> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut store = RootCertStore::empty();
    let (added, _skipped) = store.add_parsable_certificates(loaded.certs);
    if added == 0 {
        let why = loaded
            .errors
            .first()
            .map_or_else(|| "none found".to_owned(), ToString::to_string);
        return Err(format!("system root certificates: {why}"));
    }
    Ok(store)
}
