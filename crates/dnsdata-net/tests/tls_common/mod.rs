//! The TLS side of the loopback test servers (DoT and DoH): a
//! self-signed certificate made per test and the server configuration
//! that presents it. Kept apart from `common` because dnsview's tests
//! read `common` and need no TLS.

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::TlsAcceptor;

/// The name the test certificate carries besides 127.0.0.1.
pub const TEST_SERVER_NAME: &str = "dot.test";

/// A self-signed certificate for 127.0.0.1 and [`TEST_SERVER_NAME`]: the
/// DER of the certificate, which a client trusts as its root, and of its
/// key.
pub struct TestCert {
    pub der: Vec<u8>,
    pub key: Vec<u8>,
}

pub fn test_cert() -> TestCert {
    let key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![
        SanType::DnsName(TEST_SERVER_NAME.try_into().expect("name")),
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).expect("certificate");
    TestCert {
        der: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}

/// An acceptor presenting `cert` and offering the ALPN protocols `alpn`.
pub fn acceptor(cert: &TestCert, alpn: &[&[u8]]) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.clone())),
        )
        .expect("server config");
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsAcceptor::from(Arc::new(config))
}
