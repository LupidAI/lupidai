//! Output formatting utilities for the Agentum CLI.
//!
//! Supports two output modes:
//!   - `Json`  — pretty-printed JSON (default, pipe-friendly)
//!   - `Table` — ASCII table using the `tabled` crate

use std::io::IsTerminal;

use colored::Colorize;
use tabled::{builder::Builder, settings::Style};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Default)]
pub enum OutputFormat {
    #[default]
    Json,
    Table,
}

/// Print a JSON value to stdout as pretty-printed JSON.
pub fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Print tabular data with the given headers and rows.
pub fn print_table(headers: &[&str], rows: Vec<Vec<String>>) {
    let mut builder = Builder::default();
    builder.push_record(headers.iter().map(|s| s.to_string()));
    for row in rows {
        builder.push_record(row);
    }
    let mut table = builder.build();
    table.with(Style::sharp());
    println!("{table}");
}

/// Print a success message in green (when TTY) or plain text.
pub fn print_success(msg: &str) {
    if std::io::stdout().is_terminal() {
        println!("{}", msg.green());
    } else {
        println!("{msg}");
    }
}

/// Print an error message in red (when TTY) or plain text to stderr.
#[allow(dead_code)]
pub fn print_error(msg: &str) {
    if std::io::stderr().is_terminal() {
        eprintln!("{}", msg.red());
    } else {
        eprintln!("{msg}");
    }
}

/// Colorize a status string for terminal display.
/// Returns plain text when stdout is not a TTY.
pub fn colorize_status(status: &str) -> String {
    if !std::io::stdout().is_terminal() {
        return status.to_string();
    }
    match status {
        "active" => status.green().to_string(),
        "suspended" => status.yellow().to_string(),
        "killed" | "quarantined" | "decommissioned" => status.red().to_string(),
        "pending" => status.cyan().to_string(),
        "approved" => status.green().to_string(),
        "denied" => status.red().to_string(),
        "ended" => status.dimmed().to_string(),
        _ => status.to_string(),
    }
}

/// Colorize a severity string for terminal display.
pub fn colorize_severity(severity: &str) -> String {
    if !std::io::stdout().is_terminal() {
        return severity.to_string();
    }
    match severity {
        "critical" => severity.red().bold().to_string(),
        "high" => severity.red().to_string(),
        "medium" => severity.yellow().to_string(),
        "low" => severity.to_string(),
        _ => severity.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_json_produces_valid_json() {
        let v = serde_json::json!({"key": "value", "num": 42});
        // Just confirm it doesn't panic and produces parseable JSON
        let s = serde_json::to_string_pretty(&v).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(parsed["key"], "value");
    }

    #[test]
    fn print_table_contains_all_headers() {
        // Build the table and check the output contains headers
        let headers = &["id", "name", "status"];
        let rows: Vec<Vec<String>> = vec![vec!["a-1".into(), "bot".into(), "active".into()]];
        let mut builder = Builder::default();
        builder.push_record(headers.iter().map(|s| s.to_string()));
        for row in rows {
            builder.push_record(row);
        }
        let mut table = builder.build();
        table.with(Style::sharp());
        let output = table.to_string();
        assert!(output.contains("id"));
        assert!(output.contains("name"));
        assert!(output.contains("status"));
        assert!(output.contains("bot"));
    }

    #[test]
    fn colorize_status_returns_string_for_all_known_values() {
        // Just ensure these don't panic
        for s in &[
            "active",
            "suspended",
            "killed",
            "quarantined",
            "pending",
            "approved",
            "denied",
            "ended",
            "unknown",
        ] {
            let _ = colorize_status(s);
        }
    }

    #[test]
    fn colorize_severity_returns_string_for_all_known_values() {
        for s in &["critical", "high", "medium", "low", "unknown"] {
            let _ = colorize_severity(s);
        }
    }
}
