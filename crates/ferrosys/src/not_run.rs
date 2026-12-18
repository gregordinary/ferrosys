//! A test that returned without asserting, recorded where a runner asked for the record.
//!
//! A gate that runs only when it is asked to returns at its first line everywhere else, and
//! a test that returns is counted as a test that passed. The runner that holds a tier to a
//! floor names a file in `FERROSYS_NOT_RUN_LOG`, each such return adds a line to it, and
//! the floor is held against the tests that ran.

use std::io::Write as _;

/// Whether the unit tests run from the repository and not from the published package, which
/// holds this crate alone: neither the fuzz corpus nor the scripts under `ci/`. A test that
/// reads one of those has nothing to read there. In the repository the same file missing is a
/// file that went, and the test that reads it fails.
pub(crate) fn in_repository() -> bool {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../ci")
        .is_dir()
}

/// Record that the test on this thread is returning without having asserted, and why.
///
/// A line is the target the test is in, its name, whether the run asked for it, and the
/// reason. Where no runner asked, nothing is written.
pub(crate) fn not_run(why: &str) {
    record("asked", why);
}

/// Record that the test on this thread is a gate that runs only when asked, and returns
/// without having asserted because the run did not ask for it.
pub(crate) fn not_asked(why: &str) {
    record("not asked", why);
}

fn record(asked: &str, why: &str) {
    if let Some(log) = std::env::var_os("FERROSYS_NOT_RUN_LOG")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
    {
        let target = env!("CARGO_CRATE_NAME");
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        // One write a line: tests run on threads of their own, and a line written in pieces
        // is interleaved with another test's.
        let _ = file.write_all(format!("{target}\t{test}\t{asked}\t{why}\n").as_bytes());
    }
}
