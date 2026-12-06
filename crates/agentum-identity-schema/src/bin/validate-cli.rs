//! Parity-test driver for `AgentSchema::parse` / `parse_value`.
//!
//! Reads YAML or JSON from stdin, runs it through the Rust validator, and
//! prints a one-line JSON result on stdout:
//!
//!   `{"ok":true}` on accept
//!   `{"ok":false,"code":"<SchemaError::code()>"}` on reject
//!
//! The `code` field is the stable variant identifier from
//! `SchemaError::code()` — it mirrors `ValidationIssueCode` in
//! `sdk/typescript/src/manifest/errors.ts` so the parity-check Node
//! script can diff Rust and TS outcomes by name.
//!
//! This binary is intentionally minimal: no flags, no file IO, no
//! logging. The CI workflow shells to it once per fixture entry.

use std::io::{self, Read};
use std::process::ExitCode;

use agentum_identity_schema::AgentSchema;
use serde_json::json;

fn main() -> ExitCode {
    let mut input = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut input) {
        eprintln!("validate-cli: failed to read stdin: {e}");
        return ExitCode::from(2);
    }

    // Sniff JSON vs YAML. Anything starting with `{` or `[` goes through
    // the JSON parser (so the same byte-input that hits the HTTP install
    // route also works here); everything else is treated as YAML.
    let result = if input.trim_start().starts_with(['{', '[']) {
        serde_json::from_str::<serde_json::Value>(&input)
            .map_err(|e| {
                // JSON parse failures map to the same `Yaml` code the YAML
                // path uses — `Yaml` is the catch-all "did not deserialise"
                // signal in `SchemaError`. The TS validator's deserialise
                // failure surfaces the same way.
                eprintln!("validate-cli: invalid json: {e}");
                "Yaml"
            })
            .and_then(|v| AgentSchema::parse_value(v).map_err(|e| e.code()))
    } else {
        AgentSchema::parse(&input).map_err(|e| e.code())
    };

    let line = match result {
        Ok(_) => json!({ "ok": true }),
        Err(code) => json!({ "ok": false, "code": code }),
    };
    println!("{line}");
    // Exit 0 even on reject — the parity script discriminates on the
    // JSON body, not the exit code. Reserving non-zero for stdin / IO
    // failures keeps the contract simple.
    ExitCode::SUCCESS
}
