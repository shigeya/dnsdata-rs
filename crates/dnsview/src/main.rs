//! The dnsview command; see the library documentation.

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use dnsview::{EXIT_USAGE, Env, auth_resolver, run};

    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("dnsview: {e}");
            return EXIT_USAGE.into();
        }
    };
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    };
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr();
    let code = runtime.block_on(run(
        &args,
        Env {
            stdout: &mut stdout,
            stderr: &mut stderr,
            now: Arc::new(now),
            new_resolver: Box::new(auth_resolver),
        },
    ));
    code.into()
}

/// There are no sockets on wasm32-unknown-unknown.
#[cfg(target_arch = "wasm32")]
fn main() {}
