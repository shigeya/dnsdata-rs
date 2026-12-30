use std::fmt;

/// Errors returned by [`crate::wire`]. Each variant stands for one
/// sentinel error of dnsdata-go's `wire` package and carries the detail
/// text. Match on the variant where Go code would use `errors.Is`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A label longer than 63 octets.
    LabelTooLong(String),
    /// A name longer than 255 octets in wire form.
    NameTooLong(String),
    /// Name wire data ends early, or a length octet is invalid.
    Truncated(String),
    /// A compression pointer where none is allowed.
    Compressed(String),
    /// A compression pointer loop, or too many pointer hops.
    PointerLoop(String),
    /// A compression pointer that does not point earlier in the message.
    PointerForward(String),
    /// A query name that cannot be encoded.
    InvalidQName(String),
    /// A DNS message that cannot be parsed.
    MessageMalformed(String),
    /// A malformed OPT pseudo-RR.
    Opt(String),
    /// A malformed RFC 4034 §4.1.2 type bitmap.
    TypeBitmap(String),
    /// RDATA that cannot be written in presentation form.
    RData(String),
    /// A backslash escape in a name that RFC 1035 §5.1 does not allow: a
    /// backslash at the end, or a `\DDD` that is not three decimal digits
    /// or is above 255 (UF-014).
    BadEscape(String),
    /// A name such as `a..b.` or `.a.`; only the root, `.`, has an empty
    /// label.
    EmptyLabel(String),
    /// A character outside ASCII in a name. An octet above 127 is written
    /// `\DDD` (RFC 1035 §5.1), and an internationalized domain name with
    /// A-labels (`xn--...`, RFC 5890).
    NotAscii(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, detail) = match self {
            Self::LabelTooLong(d) => ("dns label exceeds 63 octets", d),
            Self::NameTooLong(d) => ("dns name exceeds 255 octets", d),
            Self::Truncated(d) => ("dns name wire data truncated", d),
            Self::Compressed(d) => ("dns name uses compression pointer", d),
            Self::PointerLoop(d) => ("dns name compression pointer loop", d),
            Self::PointerForward(d) => ("dns name compression pointer points forward", d),
            Self::InvalidQName(d) => ("dns query: invalid qname", d),
            Self::MessageMalformed(d) => ("dns message malformed", d),
            Self::Opt(d) => ("invalid OPT pseudo-RR", d),
            Self::TypeBitmap(d) => ("invalid RFC 4034 type bitmap", d),
            Self::RData(d) => ("dns rdata decode", d),
            Self::BadEscape(d) => ("dns name has a bad escape", d),
            Self::EmptyLabel(d) => ("dns name has an empty label", d),
            Self::NotAscii(d) => ("dns name has a character outside ASCII", d),
        };
        write!(f, "{what}: {detail}")
    }
}

impl std::error::Error for Error {}
