//! Native Messaging host scaffold; no protocol or vault access yet.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // Until the host is implemented, fail closed without writing to stdout.
    std::process::ExitCode::FAILURE
}
