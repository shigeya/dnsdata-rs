use std::fmt;

/// Errors returned by the lookup functions in [`crate::types`].
///
/// The variants stand for the sentinel errors of dnsdata-go's `types`
/// package. Use the `is_*` methods where Go code would use `errors.Is`:
/// the OPKEY mnemonic, while the OPKEY type value is unallocated, is both
/// an unknown RR type and an unallocated OPKEY type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An opcode value or mnemonic not assigned by IANA.
    UnknownOpCode(String),
    /// An rcode value or mnemonic not assigned by IANA.
    UnknownRCode(String),
    /// An RR type value or mnemonic this library does not know.
    UnknownRRType(String),
    /// An RR class value or mnemonic this library does not know.
    UnknownRRClass(String),
    /// A DNSSEC algorithm value or mnemonic not assigned by IANA.
    UnknownAlgo(String),
    /// [`crate::types::opkey_type`] while IANA has not allocated the
    /// OPKEY type value.
    OpkeyTypeUnallocated,
    /// [`crate::types::string_to_rr_type`] given `"OPKEY"` while the type
    /// value is unallocated.
    OpkeyMnemonicUnallocated,
}

impl Error {
    /// Whether this is an unknown RR type (Go `ErrUnknownRRType`).
    pub fn is_unknown_rr_type(&self) -> bool {
        matches!(
            self,
            Self::UnknownRRType(_) | Self::OpkeyMnemonicUnallocated
        )
    }

    /// Whether the OPKEY type value is unallocated (Go
    /// `ErrOPKEYTypeUnallocated`).
    pub fn is_opkey_type_unallocated(&self) -> bool {
        matches!(
            self,
            Self::OpkeyTypeUnallocated | Self::OpkeyMnemonicUnallocated
        )
    }
}

const OPKEY_UNALLOCATED: &str = "OPKEY type value not allocated; publish the TLSA form";

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOpCode(d) => write!(f, "unknown opcode: {d}"),
            Self::UnknownRCode(d) => write!(f, "unknown rcode: {d}"),
            Self::UnknownRRType(d) => write!(f, "unknown rr type: {d}"),
            Self::UnknownRRClass(d) => write!(f, "unknown rr class: {d}"),
            Self::UnknownAlgo(d) => write!(f, "unknown dnssec algorithm: {d}"),
            Self::OpkeyTypeUnallocated => f.write_str(OPKEY_UNALLOCATED),
            Self::OpkeyMnemonicUnallocated => {
                write!(f, "{OPKEY_UNALLOCATED} (unknown rr type)")
            }
        }
    }
}

impl std::error::Error for Error {}
