//! The command line, read as Go's `flag` package reads it, so dnsview
//! takes the same arguments as dnsdata-go's: `-name value`,
//! `-name=value`, `--name`, bool flags without a value, and flags only
//! before the first NAME (or up to `--`).

use std::io::Write;
use std::time::Duration;

use dnsdata::dnssec::{RootAnchors, builtin_root_anchors, read_anchors};
use dnsdata::types::{rr_type_to_string, string_to_rr_type};
use dnsdata::verifier::CutDiscovery;
use dnsdata_net::{auth, dot};

use crate::{Config, Query, Transport};

/// How long one query's validation may take unless `-timeout` says.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

const DEFAULT_TYPES: &str = "A";
const OPKEY_DEFAULT_TYPES: &str = "TLSA";

/// The synopsis and the flags in the layout of Go's `PrintDefaults`.
const USAGE: &str = "usage: dnsview -server ADDR [-transport udp|dot|doh] [-type A,AAAA] [-anchors FILE] [-cd] [-opkey] [-cut-discovery label|signer] [-timeout 10s] NAME...
  -anchors string
    \troot trust anchors JSON (default: built-in IANA root anchors)
  -cd
    \tset the CD (checking disabled) bit on queries
  -cut-discovery string
    \thow to find zone cuts: label (ask for DS at every name) or signer (follow RRSIG signer names) (default \"label\")
  -opkey
    \tread TLSA answers as OPKEY RDATA (draft-shigeya-dns-opkey); -type defaults to TLSA
  -server string
    \tserver to query: ip or ip:port (udp), host or host:port (dot), https:// URL (doh) (required)
  -timeout duration
    \ttime limit for each query's validation (default 10s)
  -transport string
    \tudp (TCP on truncation), dot (DNS over TLS) or doh (DNS over HTTPS) (default \"udp\")
  -type string
    \tcomma-separated RR types; mnemonics or TYPE<n>, any case (default \"A\")
";

/// What the command line asks for.
#[derive(Debug)]
pub enum Parsed {
    /// Validate the queries of the configuration.
    Run(Config),
    /// `-h` or `-help`: the usage has been printed.
    Help,
    /// A usage error: it has been printed, with the usage.
    Usage,
}

/// The flags as given, before they are checked.
#[derive(Debug, Default)]
struct Flags {
    server: String,
    transport: Option<String>,
    anchors: String,
    types: Option<String>,
    cd: bool,
    opkey: bool,
    cut_discovery: Option<String>,
    /// The text given and its value in nanoseconds (Go `time.Duration`).
    timeout: Option<(String, i128)>,
}

/// Why the flags could not be read.
enum FlagError {
    Help,
    Bad(String),
}

/// Reads `args` (without the program name). Errors are written to
/// `stderr`, followed by the usage.
pub fn parse_args(args: &[String], stderr: &mut dyn Write) -> Parsed {
    let (flags, first_name) = match scan(args) {
        Ok(scanned) => scanned,
        Err(FlagError::Help) => {
            let _ = stderr.write_all(USAGE.as_bytes());
            return Parsed::Help;
        }
        Err(FlagError::Bad(msg)) => {
            let _ = writeln!(stderr, "{msg}");
            let _ = stderr.write_all(USAGE.as_bytes());
            return Parsed::Usage;
        }
    };
    match config(flags, &args[first_name..]) {
        Ok(cfg) => Parsed::Run(cfg),
        Err(msg) => {
            let _ = writeln!(stderr, "dnsview: {msg}");
            let _ = stderr.write_all(USAGE.as_bytes());
            Parsed::Usage
        }
    }
}

/// The flags, and the index of the first NAME.
fn scan(args: &[String]) -> Result<(Flags, usize), FlagError> {
    let mut flags = Flags::default();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg.len() < 2 || !arg.starts_with('-') {
            break;
        }
        i += 1;
        let name = match arg[1..].strip_prefix('-') {
            Some("") => break,
            Some(rest) => rest,
            None => &arg[1..],
        };
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return Err(FlagError::Bad(format!("bad flag syntax: {arg}")));
        }
        let (name, value) = match name.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (name, None),
        };
        if is_bool_flag(name) {
            set_bool(&mut flags, name, value.as_deref())?;
            continue;
        }
        let value = match value {
            Some(v) => v,
            None => take_value(args, &mut i, name)?,
        };
        set_value(&mut flags, name, value)?;
    }
    Ok((flags, i))
}

fn is_bool_flag(name: &str) -> bool {
    matches!(name, "cd" | "opkey")
}

/// The argument after a flag that needs one.
fn take_value(args: &[String], i: &mut usize, name: &str) -> Result<String, FlagError> {
    if matches!(name, "h" | "help") {
        return Err(FlagError::Help);
    }
    if !matches!(
        name,
        "server" | "transport" | "anchors" | "type" | "timeout" | "cut-discovery"
    ) {
        return Err(FlagError::Bad(format!(
            "flag provided but not defined: -{name}"
        )));
    }
    let v = args
        .get(*i)
        .ok_or_else(|| FlagError::Bad(format!("flag needs an argument: -{name}")))?;
    *i += 1;
    Ok(v.clone())
}

fn set_bool(flags: &mut Flags, name: &str, value: Option<&str>) -> Result<(), FlagError> {
    let b = match value {
        None => true,
        Some(v) => parse_bool(v).ok_or_else(|| {
            FlagError::Bad(format!(
                "invalid boolean value {v:?} for -{name}: parse error"
            ))
        })?,
    };
    if name == "cd" {
        flags.cd = b;
    } else {
        flags.opkey = b;
    }
    Ok(())
}

fn set_value(flags: &mut Flags, name: &str, value: String) -> Result<(), FlagError> {
    match name {
        "server" => flags.server = value,
        "transport" => flags.transport = Some(value),
        "anchors" => flags.anchors = value,
        "type" => flags.types = Some(value),
        "cut-discovery" => flags.cut_discovery = Some(value),
        "timeout" => {
            let nanos = parse_duration(&value).ok_or_else(|| {
                FlagError::Bad(format!(
                    "invalid value {value:?} for flag -{name}: parse error"
                ))
            })?;
            flags.timeout = Some((value, nanos));
        }
        "h" | "help" => return Err(FlagError::Help),
        _ => {
            return Err(FlagError::Bad(format!(
                "flag provided but not defined: -{name}"
            )));
        }
    }
    Ok(())
}

/// Go's `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Checks the flags and builds the configuration, in the order
/// dnsdata-go checks them.
fn config(flags: Flags, names: &[String]) -> Result<Config, String> {
    if flags.server.is_empty() {
        return Err("-server is required".to_string());
    }
    if names.is_empty() {
        return Err("at least one NAME is required".to_string());
    }
    let transport = match flags.transport.as_deref() {
        None => Transport::Udp,
        Some(t) => Transport::from_flag(t)
            .ok_or_else(|| format!("-transport must be udp, dot or doh, got {t:?}"))?,
    };
    let server = server_for(transport, &flags.server)?;
    let timeout = match &flags.timeout {
        None => DEFAULT_TIMEOUT,
        Some((text, nanos)) => positive(text, *nanos)?,
    };
    let cut_discovery = match flags.cut_discovery.as_deref() {
        None | Some("label") => CutDiscovery::Label,
        Some("signer") => CutDiscovery::Signer,
        Some(c) => return Err(format!("-cut-discovery must be label or signer, got {c:?}")),
    };
    let default_types = if flags.opkey {
        OPKEY_DEFAULT_TYPES
    } else {
        DEFAULT_TYPES
    };
    let qtypes = parse_types(flags.types.as_deref().unwrap_or(default_types))?;
    Ok(Config {
        transport,
        server,
        anchors: load_anchors(&flags.anchors)?,
        cd: flags.cd,
        opkey: flags.opkey,
        cut_discovery,
        timeout,
        queries: cross_queries(names, &qtypes),
    })
}

/// `server` as `transport` reaches it: port 53 or 853 added when none is
/// given; a DoH server must be an `https://` URL.
fn server_for(transport: Transport, server: &str) -> Result<String, String> {
    match transport {
        Transport::Udp => Ok(auth::normalize_addr(server)),
        Transport::Dot => Ok(dot::normalize_addr(server)),
        Transport::Doh if server.starts_with("https://") => Ok(server.to_string()),
        Transport::Doh => Err(format!(
            "-transport doh needs an https:// URL as -server, got {server:?}"
        )),
    }
}

fn positive(text: &str, nanos: i128) -> Result<Duration, String> {
    match u64::try_from(nanos) {
        Ok(n) if n > 0 => Ok(Duration::from_nanos(n)),
        _ => {
            let shown = if nanos == 0 { "0s" } else { text };
            Err(format!("-timeout must be positive, got {shown}"))
        }
    }
}

/// The type codes of a comma-separated list, mnemonics or `TYPE<n>` in
/// any case.
pub fn parse_types(list: &str) -> Result<Vec<u16>, String> {
    list.split(',')
        .map(|s| {
            string_to_rr_type(&s.trim().to_ascii_uppercase())
                .map_err(|e| format!("-type {s:?}: {e}"))
        })
        .collect()
}

/// Each name with each type, names outermost.
pub fn cross_queries(names: &[String], qtypes: &[u16]) -> Vec<Query> {
    names
        .iter()
        .flat_map(|n| {
            qtypes.iter().map(move |&t| Query {
                name: n.clone(),
                type_name: type_name(t),
                qtype: t,
            })
        })
        .collect()
}

/// The mnemonic of `t`, or `TYPE<n>`.
pub fn type_name(t: u16) -> String {
    rr_type_to_string(t).map_or_else(|_| format!("TYPE{t}"), str::to_string)
}

/// The root anchors in the JSON file at `path`, or the built-in IANA
/// anchors when `path` is empty.
pub fn load_anchors(path: &str) -> Result<RootAnchors, String> {
    if path.is_empty() {
        return Ok(builtin_root_anchors());
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("-anchors: {path}: {e}"))?;
    read_anchors(&text).map_err(|e| format!("-anchors {path}: {e}"))
}

const NANOS_PER_MICRO: i128 = 1_000;
const NANOS_PER_MILLI: i128 = 1_000_000;
const NANOS_PER_SECOND: i128 = 1_000_000_000;
const NANOS_PER_MINUTE: i128 = 60 * NANOS_PER_SECOND;
const NANOS_PER_HOUR: i128 = 60 * NANOS_PER_MINUTE;
/// Fraction digits beyond this cannot change a nanosecond count.
const MAX_FRACTION_DIGITS: usize = 18;

/// Go's `time.ParseDuration`, in nanoseconds: a sign, then one or more
/// decimal numbers each with a unit (`ns`, `us`, `µs`, `ms`, `s`, `m`,
/// `h`), or a bare `0`. Out of the range of Go's `Duration` is `None`.
pub fn parse_duration(s: &str) -> Option<i128> {
    let (negative, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if body == "0" {
        return Some(0);
    }
    if body.is_empty() {
        return None;
    }
    let mut rest = body;
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let (nanos, next) = duration_component(rest)?;
        total = total.checked_add(nanos)?;
        rest = next;
    }
    if total > i128::from(i64::MAX) {
        return None;
    }
    Some(if negative { -total } else { total })
}

/// One `<number><unit>` at the start of `s`, and what follows it.
fn duration_component(s: &str) -> Option<(i128, &str)> {
    let int_len = s.bytes().take_while(u8::is_ascii_digit).count();
    let (int, after) = s.split_at(int_len);
    let (frac, after) = match after.strip_prefix('.') {
        Some(a) => a.split_at(a.bytes().take_while(u8::is_ascii_digit).count()),
        None => ("", after),
    };
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    let unit_len = after
        .find(|c: char| c == '.' || c.is_ascii_digit())
        .unwrap_or(after.len());
    let (unit, next) = after.split_at(unit_len);
    let scale = unit_nanos(unit)?;
    let whole: i128 = if int.is_empty() { 0 } else { int.parse().ok()? };
    let mut nanos = whole.checked_mul(scale)?;
    if !frac.is_empty() {
        let digits = &frac[..frac.len().min(MAX_FRACTION_DIGITS)];
        let f: i128 = digits.parse().ok()?;
        nanos += f * scale / 10i128.pow(u32::try_from(digits.len()).ok()?);
    }
    Some((nanos, next))
}

fn unit_nanos(unit: &str) -> Option<i128> {
    match unit {
        "ns" => Some(1),
        "us" | "µs" | "μs" => Some(NANOS_PER_MICRO),
        "ms" => Some(NANOS_PER_MILLI),
        "s" => Some(NANOS_PER_SECOND),
        "m" => Some(NANOS_PER_MINUTE),
        "h" => Some(NANOS_PER_HOUR),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_as_go_parses_them() {
        for (s, want) in [
            ("10s", Some(10 * NANOS_PER_SECOND)),
            ("0", Some(0)),
            ("-1s", Some(-NANOS_PER_SECOND)),
            ("+2ms", Some(2 * NANOS_PER_MILLI)),
            ("1.5s", Some(1_500_000_000)),
            (".5s", Some(500_000_000)),
            ("1.s", Some(NANOS_PER_SECOND)),
            (
                "1h2m3s",
                Some(NANOS_PER_HOUR + 2 * NANOS_PER_MINUTE + 3 * NANOS_PER_SECOND),
            ),
            ("3µs", Some(3_000)),
            ("250us", Some(250_000)),
            ("7ns", Some(7)),
            ("", None),
            ("10", None),
            ("1x", None),
            ("s", None),
            (".s", None),
            ("3000000h", None),
        ] {
            assert_eq!(parse_duration(s), want, "{s:?}");
        }
    }

    #[test]
    fn bools_parse_as_go_parses_them() {
        assert_eq!(parse_bool("True"), Some(true));
        assert_eq!(parse_bool("0"), Some(false));
        assert_eq!(parse_bool("yes"), None);
    }

    #[test]
    fn type_names_fall_back_to_the_generic_form() {
        assert_eq!(type_name(1), "A");
        assert_eq!(type_name(15), "MX");
        assert_eq!(type_name(65400), "TYPE65400");
        let q = cross_queries(&["a.".to_string()], &[1, 28]);
        assert_eq!(
            q.iter().map(|q| q.type_name.as_str()).collect::<Vec<_>>(),
            ["A", "AAAA"]
        );
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    fn scan_ok(args: &[&str]) -> (Flags, usize) {
        match scan(&strings(args)) {
            Ok(r) => r,
            Err(FlagError::Help) => panic!("help"),
            Err(FlagError::Bad(m)) => panic!("{m}"),
        }
    }

    #[test]
    fn flags_take_the_forms_go_takes() {
        let (f, i) = scan_ok(&[
            "--server=192.0.2.1",
            "-cd",
            "-opkey=false",
            "-type",
            "MX",
            "x.",
        ]);
        assert_eq!(
            (f.server.as_str(), f.cd, f.opkey, f.types.as_deref(), i),
            ("192.0.2.1", true, false, Some("MX"), 5)
        );
        assert_eq!(scan_ok(&["-cd", "--", "-x"]).1, 2);
        assert_eq!(scan_ok(&["-cd", "-", "y."]).1, 1);
        let (f, i) = scan_ok(&["a.", "-cd"]);
        assert_eq!((f.cd, i), (false, 0));
    }

    #[test]
    fn flag_errors_name_the_flag() {
        for (args, want) in [
            (&["-bogus"][..], "flag provided but not defined: -bogus"),
            (&["-server"][..], "flag needs an argument: -server"),
            (
                &["-timeout", "soon"][..],
                "invalid value \"soon\" for flag -timeout: parse error",
            ),
            (
                &["-cd=maybe"][..],
                "invalid boolean value \"maybe\" for -cd: parse error",
            ),
            (&["---x"][..], "bad flag syntax: ---x"),
        ] {
            match scan(&strings(args)) {
                Err(FlagError::Bad(m)) => assert_eq!(m, want),
                _ => panic!("{args:?}: no error"),
            }
        }
        assert!(matches!(scan(&strings(&["-help"])), Err(FlagError::Help)));
        assert!(matches!(scan(&strings(&["-h"])), Err(FlagError::Help)));
    }
}
