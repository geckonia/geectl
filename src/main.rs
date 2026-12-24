//! geectl — Geeko Controller, a CLI for openSUSE packaging workflows.
//!
//! The binary is a thin entry over the library dispatch
//! ([`geectl::run_cli`]): parsing, config, command dispatch, and
//! the single output/error exit path live in the library's CLI
//! layer, internal to the crate.

// The binary entry point spawns the main thread directly,
// outside the library env seam.
#![allow(clippy::disallowed_methods)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // The Windows main thread carries a 1 MiB stack, and the CLI
    // parse in an unoptimized build needs more than that (measured
    // 1.0-1.5 MiB for `--version` on arm64 debug, over 1 MiB on
    // x86_64 debug). Run the real
    // entry on a thread with an explicit stack; 32 MiB is virtual
    // reservation only, committed on demand. The thread is named
    // `main` so panic reports keep naming it, and a panic resumes
    // on the joining thread so the exit behaviour is unchanged.
    // A thread that cannot start leaves no other way to run: run
    // inline on the current stack instead of failing outright.
    const STACK_SIZE: usize = 32 * 1024 * 1024;
    match std::thread::Builder::new()
        .name("main".to_string())
        .stack_size(STACK_SIZE)
        .spawn(geectl::run_cli)
    {
        Ok(child) => match child.join() {
            Ok(code) => code,
            Err(payload) => std::panic::resume_unwind(payload),
        },
        Err(err) => {
            eprintln!("geectl: cannot start the main thread ({err}); running inline");
            geectl::run_cli()
        }
    }
}
