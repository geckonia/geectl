//! A leaf command's output: the JSON payload, the text
//! rendering of the same data, and the process exit code the
//! outcome asks for.
//!
//! Every leaf command returns this one type — the CLI arms, the
//! shared plan helpers, and dispatch all speak it, so a payload
//! and its rendering can never be separated or re-paired by a
//! caller, and a non-clean outcome (a `forward-check` UNKNOWN
//! verdict, a cut-off run, something needing action) carries its
//! code with it instead of dropping it at a wrapper. Error exits
//! still come only from the error store (`error.rs`); the binary
//! stays the single place that turns a code into a process exit,
//! so the one-exit-path rule holds: this carries an outcome
//! code, never an error identity.
//!
//! The type lives outside the CLI layer so shared helpers
//! (`plan`) can return it without importing `cli_*`: library
//! modules do not import the CLI layer.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandOutput {
    /// The JSON payload.
    pub(crate) payload: Value,
    /// The text rendering of the same data.
    pub(crate) text: String,
    /// The process exit code for this outcome: 0 when the run is
    /// clean, a non-zero outcome code otherwise.
    pub(crate) exit_code: u8,
}

impl CommandOutput {
    /// A clean outcome: exit code 0.
    pub(crate) fn new(payload: Value, text: String) -> Self {
        CommandOutput {
            payload,
            text,
            exit_code: 0,
        }
    }

    /// The same output with a non-zero outcome code.
    pub(crate) fn with_exit_code(mut self, exit_code: u8) -> Self {
        self.exit_code = exit_code;
        self
    }
}
