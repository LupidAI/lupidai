use std::collections::BTreeSet;

use crate::mask::REDACTED;
use crate::program::*;

#[test]
fn specs_have_canonical_long_name_and_no_duplicate_alias() {
    let mut bins = BTreeSet::new();
    for spec in PROGRAM_SPECS {
        assert!(!spec.bins.is_empty());
        for bin in spec.bins {
            assert!(bins.insert(*bin), "{bin} has two tables");
            assert_eq!(spec_for(bin).map(|s| s.bins), Some(spec.bins));
        }
        let mut seen = BTreeSet::new();
        for flag in spec.flags {
            let bin = spec.bins[0];
            assert!(!flag.names.is_empty(), "{bin}: a flag without a name");
            for name in flag.names {
                assert!(name.starts_with('-') && name.len() >= 2, "{bin}: `{name}`");
                assert!(
                    !name.contains('=') && !name.contains(' '),
                    "{bin}: `{name}`"
                );
                assert!(seen.insert(*name), "{bin}: `{name}` is listed twice");
            }
            // The canonical name is the long name when the flag has one.
            let has_long = flag.names.iter().any(|n| n.starts_with("--"));
            assert!(
                !has_long || flag.canonical().starts_with("--"),
                "{bin}: `{}` is not the long name",
                flag.canonical()
            );
            assert_eq!(
                spec.flag(flag.canonical()).map(FlagSpec::canonical),
                Some(flag.canonical())
            );
            // Only an option with a value can be secret, a header or cumulative.
            if !flag.takes_value {
                assert!(
                    !flag.secret && !flag.header && flag.repeat == Repeat::Last,
                    "{bin}: `{}`",
                    flag.canonical()
                );
            }
            assert!(
                !(flag.secret && flag.header),
                "{bin}: `{}`",
                flag.canonical()
            );
        }
        // Sub-command entries: the same rules, no spelling twice within a
        // sub-command, and each overrides or extends the program-wide table.
        for vf in spec.verb_flags {
            let bin = spec.bins[0];
            assert!(!vf.verbs.is_empty() && !vf.flags.is_empty(), "{bin}");
            let mut seen = BTreeSet::new();
            for flag in vf.flags {
                assert!(flag.canonical().starts_with("--"), "{bin}");
                for name in flag.names {
                    assert!(name.starts_with('-') && name.len() >= 2, "{bin}: `{name}`");
                    assert!(seen.insert(*name), "{bin}: `{name}` is listed twice");
                    for verb in vf.verbs {
                        assert_eq!(
                            spec.flag_in(Some(verb), name).map(FlagSpec::canonical),
                            Some(flag.canonical()),
                            "{bin} {verb} {name}"
                        );
                    }
                }
                assert!(spec.has_value_flag(flag.canonical()) == flag.takes_value);
            }
        }
        for key in spec.opts {
            assert!(
                key.contains('.'),
                "{bin:?}: opts key `{key}`",
                bin = spec.bins
            );
        }
    }
    // The programs R23 §5.1 requires a table for.
    for bin in [
        "kubectl",
        "oc",
        "aws",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "curl",
        "wget",
        "http",
        "xh",
        "git",
        "gh",
        "helm",
        "docker",
        "podman",
        "nerdctl",
        "gcloud",
        "systemctl",
        "journalctl",
        "service",
        "psql",
        "mysql",
        "mariadb",
        "sqlite3",
        "mongosh",
        "mongo",
        "redis-cli",
        "valkey-cli",
        "keydb-cli",
        "grep",
        "tail",
        "head",
        "find",
        "sed",
        "awk",
        "jq",
        "yq",
        "tar",
        "timeout",
        "sudo",
    ] {
        assert!(spec_for(bin).is_some(), "{bin}");
    }
    assert!(spec_for("someclient").is_none());
    assert!(
        spec_for("Kubectl").is_none(),
        "bins are lower-case base names"
    );
}

fn flag(bin: &str, name: &str) -> &'static FlagSpec {
    spec_for(bin)
        .and_then(|s| s.flag(name))
        .unwrap_or_else(|| panic!("{bin} has no {name}"))
}

#[test]
fn bound_names_and_secrets() {
    // Every spelling binds to the canonical name.
    for name in ["--unit", "-u"] {
        let f = flag("journalctl", name);
        assert_eq!(f.canonical(), "--unit");
        assert!(f.takes_value && !f.secret && f.repeat == Repeat::All);
    }
    assert_eq!(flag("kubectl", "-n").canonical(), "--namespace");
    assert_eq!(flag("kubectl", "--since").canonical(), "--since");
    assert_eq!(flag("psql", "--set").canonical(), "--variable");
    assert!(!flag("kubectl", "--all-namespaces").takes_value);
    assert_eq!(
        flag("ssh", "-i").canonical(),
        "-i",
        "no long name: the short one is canonical"
    );

    // Per-program masking (R23 §5.2): exactly the flags marked secret.
    for (bin, name) in [
        ("mysql", "-p"),
        ("mysql", "--password"),
        ("mariadb", "-p"),
        ("redis-cli", "-a"),
        ("redis-cli", "--pass"),
        ("curl", "-u"),
        ("curl", "--user"),
        ("curl", "--oauth2-bearer"),
        ("curl", "--proxy-user"),
        ("wget", "--password"),
        ("wget", "--http-password"),
        ("http", "-a"),
        ("kubectl", "--token"),
        ("kubectl", "--from-literal"),
        ("helm", "--kube-token"),
        ("docker", "-p"),
        ("mongosh", "-p"),
        ("aws", "--parameters"),
    ] {
        let f = flag(bin, name);
        assert!(f.secret && f.takes_value, "{bin} {name}");
        assert_eq!(
            mask_flag_value(f, "hunter2"),
            (REDACTED.to_string(), true),
            "{bin} {name}"
        );
    }
    // ... and what the generic list would have hidden is visible.
    for (bin, name) in [
        ("journalctl", "-u"),
        ("sudo", "-u"),
        ("mysql", "-u"),
        ("mysql", "-P"),
        ("psql", "-U"),
        ("psql", "-p"),
        ("kubectl", "-p"),
        ("ssh", "-p"),
        ("grep", "-A"),
        ("tail", "-n"),
        ("docker", "-u"),
        ("redis-cli", "-p"),
        ("curl", "-A"),
    ] {
        let f = flag(bin, name);
        assert!(f.takes_value && !f.secret && !f.header, "{bin} {name}");
        assert_eq!(
            mask_flag_value(f, "nginx"),
            ("nginx".to_string(), false),
            "{bin} {name}"
        );
    }
    // psql has no secret flag at all: `-W` only forces a prompt.
    let psql = spec_for("psql").expect("psql");
    assert!(psql.flags.iter().all(|f| !f.secret));
    assert!(!flag("psql", "--password").takes_value);

    // A header is masked only when it carries a credential.
    for (bin, name) in [
        ("curl", "-H"),
        ("curl", "--header"),
        ("curl", "--proxy-header"),
        ("wget", "--header"),
        ("gh", "--header"),
    ] {
        let f = flag(bin, name);
        assert!(
            f.header && !f.secret && f.repeat == Repeat::All,
            "{bin} {name}"
        );
    }
    let h = flag("curl", "-H");
    for line in [
        "Authorization: Bearer abc.def",
        "authorization:Basic Zm9v",
        "Cookie: session=1",
        "X-Api-Key: 123",
        "Proxy-Authorization: Basic Zm9v",
        "X-Auth-Token: t",
    ] {
        let (shown, masked) = mask_flag_value(h, line);
        assert!(masked, "{line}");
        assert!(
            shown.ends_with(REDACTED) && !shown.contains("abc") && !shown.contains("Zm9v"),
            "{shown}"
        );
    }
    assert_eq!(
        mask_flag_value(h, "Authorization: Bearer abc").0,
        format!("Authorization: {REDACTED}")
    );
    for line in [
        "Accept: application/json",
        "Content-Type: text/plain",
        "X-Request-Id: 7",
    ] {
        assert_eq!(mask_flag_value(h, line), (line.to_string(), false));
    }

    // The unions the base schema uses.
    let names = all_value_flag_names();
    assert!(
        names.contains(&"--unit") && names.contains(&"--since") && names.contains(&"--namespace")
    );
    // Aliases and options without a value are not attributes.
    assert!(!names.contains(&"--xform") && !names.contains(&"--follow"));
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(names, sorted);
    let opts = all_opts_keys();
    for key in [
        "git.dir",
        "git.no_pager",
        "gh.repo",
        "helm.namespace",
        "docker.host",
        "gcloud.project",
        "systemctl.no_pager",
        "sudo.edit",
    ] {
        assert!(opts.contains(&key), "{key}");
    }
}

#[test]
fn generic_lists_are_the_pre_r23_lists() {
    // A program without a table keeps exactly the conservative lists of
    // `shell_model/generic.rs` before R23.
    use crate::mask::{looks_secret, GENERIC_SECRET_FLAGS, GENERIC_SECRET_SHORT};
    assert_eq!(
        GENERIC_SECRET_FLAGS,
        &[
            "-p",
            "--password",
            "--pass",
            "--passwd",
            "-a",
            "--auth",
            "--token",
            "-H",
            "--header",
            "-u",
            "--user",
            "--oauth2-bearer",
            "--proxy-user",
            "-U",
            "--http-password",
            "--http-user",
            "--secret",
            "--api-key",
            "--apikey",
            "--access-token",
            "--bearer",
            "-P",
        ]
    );
    assert_eq!(GENERIC_SECRET_SHORT, &['p', 'a', 'u', 'U', 'P', 'H']);
    for s in [
        "Authorization",
        "X-API-KEY",
        "db_password",
        "secretName",
        "my-private-key",
        "COOKIE",
        "aws_credentials",
    ] {
        assert!(looks_secret(s), "{s}");
    }
    for s in ["namespace", "unit", "since", "user", "key"] {
        assert!(!looks_secret(s), "{s}");
    }
}
