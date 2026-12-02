//! A test that returned without asserting, recorded where a runner asked for the record.
//!
//! A gate that runs only when it is asked to returns at its first line everywhere else, and
//! a test that returns is counted as a test that passed. The runner that holds a tier to a
//! floor names a file in `FERROSYS_NOT_RUN_LOG`, each such return adds a line to it, and
//! the floor is held against the tests that ran.

use std::io::Write as _;

/// Record that the test on this thread is returning without having asserted, and why.
///
/// A line is the test's name and the reason. Where no runner asked, nothing is written.
pub(crate) fn not_run(why: &str) {
    if let Some(log) = std::env::var_os("FERROSYS_NOT_RUN_LOG")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
    {
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        let _ = writeln!(file, "{test}\t{why}");
    }
}
