//! Root-zone trust anchors and their JSON document, shared with
//! dnsdata-go and dnsdata-js (`root-anchors.json`).
//!
//! The document is read from and written to strings: this crate does not
//! touch the file system. dnsdata-go's `DefaultAnchorsPath` is left to
//! the caller.
//!
//! Reading is stricter than Go's `encoding/json` in ways a document
//! written by any of the siblings never meets: keys must match in case,
//! a scalar may not be `null`, a key may not repeat, and nothing may
//! follow the document.

use serde::{Deserialize, Serialize};

use super::Error;

/// A DS entry of a trust-anchor document: [`super::Ds`] with the digest
/// as upper-case hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorDs {
    /// The key tag.
    #[serde(default)]
    pub key_tag: u16,
    /// The algorithm.
    #[serde(default)]
    pub algorithm: u8,
    /// The digest type.
    #[serde(default)]
    pub digest_type: u8,
    /// The digest, hex in which white space is allowed.
    #[serde(default)]
    pub digest: String,
}

/// A DNSKEY entry of a trust-anchor document, the key as base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorDnskey {
    /// The flags.
    #[serde(default)]
    pub flags: u16,
    /// The protocol.
    #[serde(default)]
    pub protocol: u8,
    /// The algorithm.
    #[serde(default)]
    pub algorithm: u8,
    /// The public key, base64.
    #[serde(default)]
    pub public_key: String,
}

/// A snapshot of root-zone trust anchors. A list that is absent (`null`
/// in JSON, as dnsdata-go writes an empty one) is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootAnchors {
    /// When the snapshot was taken (`YYYY-MM-DD`).
    #[serde(default)]
    pub last_updated: String,
    /// Where it came from (`"builtin"` for the embedded one).
    #[serde(default)]
    pub source: String,
    /// The DS entries.
    #[serde(default)]
    pub ds: Option<Vec<AnchorDs>>,
    /// The DNSKEY entries.
    #[serde(default)]
    pub dnskeys: Option<Vec<AnchorDnskey>>,
}

/// The algorithm and digest type of the built-in root DS records
/// (RSASHA256, SHA-256).
const ROOT_DS_ALGORITHM: u8 = 8;
const ROOT_DS_DIGEST_TYPE: u8 = 2;

/// The IANA root trust anchors, KSK-2017 (key tag 20326) and KSK-2024
/// (key tag 38696), from <https://data.iana.org/root-anchors/root-anchors.xml>.
/// No DNSKEY is embedded: the validator fetches the root DNSKEY RRset and
/// authenticates it against these digests.
pub fn builtin_root_anchors() -> RootAnchors {
    let ds = |key_tag, digest: &str| AnchorDs {
        key_tag,
        algorithm: ROOT_DS_ALGORITHM,
        digest_type: ROOT_DS_DIGEST_TYPE,
        digest: digest.to_owned(),
    };
    RootAnchors {
        last_updated: "2024-11-05".to_owned(),
        source: "builtin".to_owned(),
        ds: Some(vec![
            ds(
                20326,
                "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
            ),
            ds(
                38696,
                "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
            ),
        ]),
        dnskeys: None,
    }
}

/// Decodes a trust-anchor document. A field that is not known, or a
/// value out of range, is an anchors error.
pub fn read_anchors(json: &str) -> Result<RootAnchors, Error> {
    serde_json::from_str(json).map_err(|e| Error::Anchors(e.to_string()))
}

/// Encodes a trust-anchor document as dnsdata-go writes it: indented by
/// two spaces, a final line feed, and `<`, `>`, `&`, U+2028 and U+2029
/// escaped (Go's `encoding/json` HTML-safe form).
pub fn write_anchors(anchors: &RootAnchors) -> Result<String, Error> {
    let text = serde_json::to_string_pretty(anchors).map_err(|e| Error::Anchors(e.to_string()))?;
    let mut out = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        if matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}') {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out.push('\n');
    Ok(out)
}
