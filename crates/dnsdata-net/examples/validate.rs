//! Validates one name over DNS over HTTPS and prints the result as JSON
//! (dnsdata-go's `Result` JSON, byte for byte).
//!
//! ```sh
//! cargo run -p dnsdata-net --example validate -- example.com.
//! ```
//!
//! It queries the default DoH providers (Cloudflare, then Google) and
//! validates against the built-in IANA root anchors.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnsdata::types::TYPE_A;
use dnsdata::verifier::Verifier;
use dnsdata_net::doh;

/// How long the whole validation may take, retries and failover included.
const DEADLINE: Duration = Duration::from_secs(10);

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().try_into().unwrap_or(i64::MAX))
}

// The verifier's futures are not `Send`, so one thread runs them.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let name = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "example.com.".to_string());
    let client = doh::Client::builder().build();
    let verifier = Verifier::builder()
        .resolver(client.resolver(Some(Instant::now() + DEADLINE)))
        .clock(unix_seconds)
        .build()?;
    let result = verifier.validate(&name, TYPE_A).await?;
    println!("{}", result.to_json());
    Ok(())
}
