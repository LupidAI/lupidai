//! `flags::*`: option values bound to their option (R23 §5.1).

use serde_json::{json, Value};

use super::program;

/// `flag_values`, `args` and `masked_flags` of the one `bin` request.
fn facts(cmd: &str, action: &str) -> (Value, Value, Value) {
    let c = program(cmd, action);
    (
        c["flag_values"].clone(),
        c["args"].clone(),
        c["masked_flags"].clone(),
    )
}

#[test]
fn bound_forms() {
    for cmd in [
        "journalctl --unit=nginx",
        "journalctl --unit nginx",
        "journalctl -u nginx",
        "journalctl -unginx",
    ] {
        let (values, args, masked) = facts(cmd, "tool:bash:journalctl");
        assert_eq!(values, json!({ "--unit": ["nginx"] }), "{cmd}");
        // The value is the option's, not a positional.
        assert_eq!(args, json!([]), "{cmd}");
        assert_eq!(masked, json!([]), "{cmd}");
    }
    // `flags` keeps the names as written.
    let c = program("journalctl -u nginx --since=1h -f", "tool:bash:journalctl");
    assert_eq!(c["flags"], json!(["--since", "-f", "-u"]));
    assert_eq!(
        c["flag_values"],
        json!({ "--since": ["1h"], "--unit": ["nginx"] })
    );
    // A cluster: the letter that takes a value takes the next word.
    let c = program("tar -xzf /tmp/a.tgz -C /opt", "tool:bash:tar");
    assert_eq!(
        c["flag_values"],
        json!({ "--directory": ["/opt"], "--file": ["/tmp/a.tgz"] })
    );
    assert_eq!(c["flags"], json!(["-C", "-f", "-x", "-z"]));
    assert_eq!(c["args"], json!([]));
    // Positionals stay positionals.
    let c = program("grep -m 5 -e foo -i /var/log/syslog", "tool:bash:grep");
    assert_eq!(
        c["flag_values"],
        json!({ "--max-count": ["5"], "--regexp": ["foo"] })
    );
    assert_eq!(c["args"], json!(["/var/log/syslog"]));
    // After `--` nothing is an option.
    let c = program("grep -e foo -- -m 5", "tool:bash:grep");
    assert_eq!(c["flag_values"], json!({ "--regexp": ["foo"] }));
    assert_eq!(c["args"], json!(["-m", "5"]));
}

#[test]
fn repeat_last_vs_all() {
    // `--unit` is cumulative, `--since` is read once: the last one counts.
    let (values, _, _) = facts(
        "journalctl -u nginx -u redis --since 1h --since=2h",
        "tool:bash:journalctl",
    );
    assert_eq!(
        values,
        json!({ "--since": ["2h"], "--unit": ["nginx", "redis"] })
    );
    // The value the program honours, not the one shown first.
    let c = program("kubectl -n r0 get pods -n prod", "tool:bash:kubectl:get");
    assert_eq!(c["flag_values"]["--namespace"], json!(["prod"]));
    assert_eq!(c["kube"]["namespace"], "prod");
    assert_eq!(c["args"], json!(["get", "pods"]));
    // The same value twice is one value.
    let (values, _, _) = facts("journalctl -u nginx -u nginx", "tool:bash:journalctl");
    assert_eq!(values, json!({ "--unit": ["nginx"] }));
}

#[test]
fn runtime_value_is_star() {
    for cmd in [
        "journalctl -u \"$UNIT\"",
        "journalctl --unit \"$UNIT\"",
        "journalctl --unit=\"$UNIT\"",
        "journalctl --unit=ngi\"$X\"",
        "journalctl -u\"$UNIT\"",
        "journalctl -u $UNIT",
    ] {
        let c = program(cmd, "tool:bash:journalctl");
        assert_eq!(c["flag_values"], json!({ "--unit": ["*"] }), "{cmd}");
        assert_eq!(c["dynamic_args"], true, "{cmd}");
        assert_eq!(c["args"], json!([]), "{cmd}");
    }
    // An allow-list fails on `*`: a literal and a run-time unit.
    let c = program("journalctl -u nginx -u \"$U\"", "tool:bash:journalctl");
    assert_eq!(c["flag_values"]["--unit"], json!(["nginx", "*"]));
    // A program without a table: only the attached long form says which
    // option the run-time value belongs to.
    let c = program("frobctl --mode=\"$M\" --level \"$L\"", "tool:bash:frobctl");
    assert_eq!(c["flag_values"], json!({ "--mode": ["*"] }));
}

#[test]
fn no_spec_binds_only_attached_long() {
    let c = program(
        "frobctl --mode=fast --level 3 -x 4 -ofile.txt run",
        "tool:bash:frobctl",
    );
    // `--mode=fast` is unambiguous. Whether `--level` takes `3`, or `-x`
    // takes `4`, is not known: the words stay positionals, as before R23.
    assert_eq!(c["flag_values"], json!({ "--mode": ["fast"] }));
    assert_eq!(c["args"], json!(["3", "4", "run"]));
    assert_eq!(
        c["flags"],
        json!(["--level", "--mode", "-e", "-f", "-i", "-l", "-o", "-x"])
    );
    // Every value of a repeated unknown option is kept.
    let c = program("frobctl --tag=a --tag=b", "tool:bash:frobctl");
    assert_eq!(c["flag_values"], json!({ "--tag": ["a", "b"] }));
    // An option the table of a known program does not list is read the
    // same way.
    let c = program(
        "journalctl --frobnicate=yes --wibble 7 -u nginx",
        "tool:bash:journalctl",
    );
    assert_eq!(
        c["flag_values"],
        json!({ "--frobnicate": ["yes"], "--unit": ["nginx"] })
    );
    assert_eq!(c["args"], json!(["7"]));
}

/// Programs that do not read options the getopt way are read their way.
#[test]
fn program_conventions() {
    // aws: a list option takes every word up to the next `--option`; the
    // SSM parameters carry the commands and are never recorded.
    let c = program(
        "aws --profile r0 ssm send-command --instance-ids i-0aaa i-0bbb \
         --document-name AWS-RunShellScript --parameters 'commands=[\"df -h\"]'",
        "tool:bash:aws:ssm:send-command",
    );
    assert_eq!(
        c["flag_values"],
        json!({
            "--document-name": ["AWS-RunShellScript"],
            "--instance-ids": ["i-0aaa", "i-0bbb"],
            "--parameters": ["<redacted>"],
            "--profile": ["r0"]
        })
    );
    assert_eq!(c["masked_flags"], json!(["--parameters"]));
    assert_eq!(c["args"], json!(["ssm", "send-command"]));
    // kubectl (pflag): `-n=prod`, `_` for `-`, and `logs -f` is a boolean.
    let c = program(
        "kubectl -n=prod get pods --field_selector=status.phase=Running -o=wide",
        "tool:bash:kubectl:get",
    );
    assert_eq!(
        c["flag_values"],
        json!({
            "--field-selector": ["status.phase=Running"],
            "--namespace": ["prod"],
            "--output": ["wide"]
        })
    );
    let c = program("kubectl logs -f web-1 --since 5m", "tool:bash:kubectl:logs");
    assert_eq!(c["flag_values"], json!({ "--since": ["5m"] }));
    assert_eq!(c["args"], json!(["logs", "web-1"]));
    // A sub-command's own reading of a letter: `docker run -v` / `-p`.
    let c = program(
        "docker run -v /:/host -p 0.0.0.0:22:22 --name x img",
        "tool:bash:docker:run",
    );
    assert_eq!(
        c["flag_values"],
        json!({ "--name": ["x"], "--publish": ["0.0.0.0:22:22"], "--volume": ["/:/host"] })
    );
    assert_eq!(c["masked_flags"], json!([]));
    assert_eq!(c["args"], json!(["run", "img"]));
    // Single-dash long options are options of their own.
    let c = program(
        "find /var/log -name '*.log' -maxdepth 2 -delete",
        "tool:bash:find",
    );
    assert_eq!(
        c["flag_values"],
        json!({ "-maxdepth": ["2"], "-name": ["*.log"] })
    );
    for name in ["-name", "-maxdepth", "-delete"] {
        assert!(
            c["flags"]
                .as_array()
                .is_some_and(|f| f.contains(&json!(name))),
            "{name}: {}",
            c["flags"]
        );
    }
    assert_eq!(c["args"], json!(["/var/log"]));
    // An option listed without a value, given one, keeps it.
    let c = program("journalctl --lines=50 -u nginx", "tool:bash:journalctl");
    assert_eq!(
        c["flag_values"],
        json!({ "--lines": ["50"], "--unit": ["nginx"] })
    );
}

/// The caps of `flag_values` leave a fact (`context.truncated`).
#[test]
fn caps_are_not_silent() {
    let units: Vec<String> = (0..20).map(|i| format!("-u u{i}")).collect();
    let c = program(
        &format!("journalctl {}", units.join(" ")),
        "tool:bash:journalctl",
    );
    let values = c["flag_values"]["--unit"].as_array().expect("values");
    assert_eq!(values.len(), 17, "16 values and the marker");
    assert_eq!(values[16], "…truncated");
    assert_eq!(c["truncated"], json!(["flag_values"]));
}

/// What the program's option table says about each spelling a program
/// model reads: `(contradictions, unlisted)`.
fn table_disagreements() -> (Vec<String>, Vec<String>) {
    use agentum_policy_model::program::spec_for;
    let mut contradictions = Vec::new();
    let mut unlisted = Vec::new();
    for m in crate::shell_model::model_option_tables() {
        for bin in m.bins {
            let Some(spec) = spec_for(bin) else {
                contradictions.push(format!("{bin}: no option table ({})", m.what));
                continue;
            };
            let sides = [(&m.value, true), (&m.boolean, false)];
            for (names, takes_value) in sides {
                for name in names {
                    match spec.flag_in(m.verb, name) {
                        Some(flag) if flag.takes_value == takes_value => {}
                        Some(_) => contradictions.push(format!(
                            "{bin} {name} ({}): the model reads takes_value={takes_value}",
                            m.what
                        )),
                        None => unlisted.push(format!("{bin} {name} ({})", m.what)),
                    }
                }
            }
        }
    }
    contradictions.sort();
    contradictions.dedup();
    unlisted.sort();
    unlisted.dedup();
    (contradictions, unlisted)
}

/// R23 §5.1 "one table": the program models (`kubectl.rs`, `aws.rs`,
/// `ssh.rs`, `http.rs`, `verbs.rs`, `db/*`) read a command line with their
/// own option lists, which also say what is a scope, a credential or a
/// sub-command option; `context.flag_values` is bound with
/// `PROGRAM_SPECS`. Both must read every word the same way, or
/// `flag_values` and the program's own facts (`kube.namespace`,
/// `net.hosts`, the verb) would describe two different commands. No
/// spelling may be a value option on one side and a plain one on the
/// other.
///
/// A spelling a model reads and the table does not list is bound as for a
/// program without a table (nothing is consumed), which is only the same
/// reading for an option WITHOUT a value: the pinned list below may hold
/// nothing else.
#[test]
fn models_read_options_as_the_program_tables_do() {
    let (contradictions, unlisted) = table_disagreements();
    assert_eq!(contradictions, Vec::<String>::new());
    assert_eq!(
        unlisted,
        vec![
            "systemctl --after (systemctl)",
            "systemctl --before (systemctl)",
            "systemctl --ignore-inhibitors (systemctl)",
        ]
    );
    // None of them takes a value in the model.
    let systemctl_values: Vec<String> = crate::shell_model::model_option_tables()
        .into_iter()
        .filter(|m| m.bins.contains(&"systemctl"))
        .flat_map(|m| m.value)
        .collect();
    for name in ["--after", "--before", "--ignore-inhibitors"] {
        assert!(!systemctl_values.iter().any(|v| v == name), "{name}");
    }
}

/// The verb the binder reads sub-command options with
/// (`ProgramSpec::verb_flags`) is the sub-command the program model
/// reads, also after global options that take a value.
#[test]
fn sub_command_options_after_global_value_options() {
    let (values, args, _) = facts(
        "docker --log-level debug -H unix:///run/d.sock run -v /:/host -p 0.0.0.0:22:22 alpine",
        "tool:bash:docker:run",
    );
    assert_eq!(values["--volume"], json!(["/:/host"]), "{values}");
    assert_eq!(values["--publish"], json!(["0.0.0.0:22:22"]), "{values}");
    assert_eq!(values["--log-level"], json!(["debug"]), "{values}");
    assert_eq!(args, json!(["run", "alpine"]));
}
