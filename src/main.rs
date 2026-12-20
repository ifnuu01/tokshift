use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::Result;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "agy-switch {} (rust core scaffold)",
        env!("CARGO_PKG_VERSION")
    )?;
    Ok(())
}
