//! Gaps found by the integrator's acceptance test against today's (v1)
//! refusals (FACTS3.md): named-user tildes, cwd-resolved path floors and
//! systemd remote-host flags.

use super::*;
use crate::shell_v2::{analyze, codes};

/// Every execution of `cmd` with its facts.
fn all_facts(cmd: &str) -> Vec<(Execution, ExecFacts)> {
    let a = analyze(cmd);
    a.executions
        .iter()
        .map(|e| (e.clone(), exec_facts(e, &a)))
        .collect()
}

/// The facts of every execution of `bin` (at least one).
#[track_caller]
fn facts_of(cmd: &str, bin: &str) -> Vec<ExecFacts> {
    let a = analyze(cmd);
    assert!(a.is_analyzable(), "{cmd:?}: {:?}", a.unanalyzable);
    let v: Vec<ExecFacts> = all_facts(cmd)
        .into_iter()
        .filter(|(e, _)| e.bin == bin)
        .map(|(_, f)| f)
        .collect();
    assert!(!v.is_empty(), "{cmd:?}: no {bin}");
    v
}

/// The facts of the execution of `bin` whose `cwd_state` is `cwd`.
#[track_caller]
fn facts_in(cmd: &str, bin: &str, cwd: &str) -> ExecFacts {
    match all_facts(cmd)
        .into_iter()
        .find(|(e, _)| e.bin == bin && e.cwd_state == cwd)
    {
        Some((_, f)) => f,
        None => panic!("{cmd:?}: no {bin} in {cwd:?}"),
    }
}

#[track_caller]
fn floor_has(cmd: &str, bin: &str, code: &str) {
    for f in facts_of(cmd, bin) {
        assert!(
            f.floor.contains(code),
            "{cmd:?}: {code} not in {:?}",
            f.floor
        );
    }
}

#[track_caller]
fn floor_lacks(cmd: &str, bin: &str, code: &str) {
    for f in facts_of(cmd, bin) {
        assert!(!f.floor.contains(code), "{cmd:?}: {code} in {:?}", f.floor);
    }
}

#[track_caller]
fn has_empty_root(cmd: &str, bin: &str) {
    for f in facts_of(cmd, bin) {
        assert!(
            f.files.dynamic_roots.contains(""),
            "{cmd:?}: dynamic_roots {:?}",
            f.files.dynamic_roots
        );
    }
}

// ------------------------------------------------------------------
// 1. Named-user tildes.
// ------------------------------------------------------------------

#[test]
fn named_tilde_is_an_unknown_location() {
    // `~sys` is `/dev` on Debian / Ubuntu; `~+` is $PWD, `~-` $OLDPWD.
    for cmd in [
        "cat ~sys/fd/3",
        "cat ~root/.ssh/id_rsa",
        "cat ~+/x",
        "cat ~-/x",
        "cat ~+",
        "cat ~sys",
        "cat < ~sys/fd/3",
        "cat ~sys:x",
        "grep -r k ~root",
    ] {
        let bin = cmd.split(' ').next().unwrap_or_default();
        floor_has(cmd, bin, "sensitive_path");
        has_empty_root(cmd, bin);
    }
    // The rendering keeps the text, without the internal mark.
    let f = &facts_of("cat ~sys/fd/3", "cat")[0];
    assert!(f.files.read.contains("~sys/fd/3"), "{:?}", f.files.read);
    assert!(f.files.dynamic, "{:?}", f.files);
    assert!(!f.files.joined.contains("~sys"), "{:?}", f.files.joined);
}

#[test]
fn named_tilde_after_equals_or_colon() {
    // `--opt=~user/x`, `NAME=~user`, `a:~user`: bash expands an
    // assignment-like word, and today refused all of them.
    for (cmd, bin) in [
        ("ls --opt=~sys/x", "ls"),
        ("foo --file=~root/.ssh/id_rsa", "foo"),
        ("foo NAME=~root/x", "foo"),
        ("foo a:~sys/fd/3", "foo"),
        ("foo PATHS=/a:~root/b", "foo"),
    ] {
        floor_has(cmd, bin, "sensitive_path");
        has_empty_root(cmd, bin);
    }
    // An env-prefix value hands the program the path too.
    floor_has("FOO=~sys/fd/3 foo", "foo", "sensitive_path");
}

#[test]
fn plain_tilde_stays_relaxed() {
    // `~` and `~/x` are the home directory: today's relaxation is kept.
    for (cmd, bin) in [
        ("cat ~/x", "cat"),
        ("ls ~", "ls"),
        ("foo --opt=~/x", "foo"),
        ("foo a=~/x", "foo"),
        ("echo a~root", "echo"),
        ("echo '~root' \"~sys\"", "echo"),
    ] {
        floor_lacks(cmd, bin, "sensitive_path");
        for f in facts_of(cmd, bin) {
            assert!(
                f.files.dynamic_roots.is_empty(),
                "{cmd:?}: {:?}",
                f.files.dynamic_roots
            );
        }
    }
    let f = &facts_of("cat ~/x", "cat")[0];
    assert!(f.files.read.contains("~/x"), "{:?}", f.files.read);
}

// ------------------------------------------------------------------
// 2. Path floors on the cwd-resolved path.
// ------------------------------------------------------------------

#[test]
fn path_floors_use_the_resolved_path() {
    for (cmd, bin, cwd) in [
        ("cd /proc && cat self/environ", "cat", "/proc"),
        ("cd /proc/self && cat environ", "cat", "/proc/self"),
        ("cd /proc && cat < self/environ", "cat", "/proc"),
        ("cd /dev; cat fd/3", "cat", "/dev"),
        ("cd /dev && cat fd/3", "cat", "/dev"),
        ("cd /dev && cat < stdin", "cat", "/dev"),
        ("cd /proc && cat sel?/fd/0", "cat", "/proc"),
        ("cd /proc && foo --file=self/environ", "foo", "/proc"),
        ("cd /proc && foo -fself/environ", "foo", "/proc"),
        ("cd /proc/self && find . -name x", "find", "/proc/self"),
        ("cd proc && cat self/environ", "cat", "rel:proc"),
    ] {
        let f = facts_in(cmd, bin, cwd);
        assert!(f.floor.contains("sensitive_path"), "{cmd:?}: {:?}", f.floor);
    }
    // `/dev/fd/3` reached through `cd /dev` is classified.
    let f = facts_in("cd /dev && cat fd/3", "cat", "/dev");
    assert!(
        f.files.sensitive.contains("fd_path"),
        "{:?}",
        f.files.sensitive
    );
    // Recursion from a resolved root.
    for (cmd, bin, cwd) in [
        ("cd / && grep -r x .", "grep", "/"),
        ("cd /proc && grep -r x self", "grep", "/proc"),
        ("cd /proc && ls -R self", "ls", "/proc"),
        ("cd / && grep -r x proc", "grep", "/"),
    ] {
        let f = facts_in(cmd, bin, cwd);
        assert!(
            f.floor.contains("recursive_sensitive_root"),
            "{cmd:?}: {:?}",
            f.floor
        );
    }
}

#[test]
fn resolved_floors_keep_harmless_directories_clean() {
    for (cmd, bin, cwd) in [
        ("cd /var/log && cat syslog", "cat", "/var/log"),
        ("cd /proc && cat loadavg", "cat", "/proc"),
        ("cd /opt/app && grep -r x src", "grep", "/opt/app"),
        ("cd /dev && cat > null", "cat", "/dev"),
    ] {
        let f = facts_in(cmd, bin, cwd);
        assert!(
            !f.floor.contains("sensitive_path") && !f.floor.contains("recursive_sensitive_root"),
            "{cmd:?}: {:?}",
            f.floor
        );
    }
}

#[test]
fn relative_operand_under_an_unknown_cwd() {
    for (cmd, bin) in [
        ("cd \"$D\" && cat environ", "cat"),
        ("cd \"$D\" && cat < x", "cat"),
        ("cd \"$D\" && node s/x.mjs", "node"),
        ("cd - && cat fd/3", "cat"),
        ("pushd /x && cat fd/3", "cat"),
    ] {
        let f = facts_in(cmd, bin, "*");
        assert!(f.floor.contains("sensitive_path"), "{cmd:?}: {:?}", f.floor);
        assert!(
            f.files.dynamic_roots.contains(""),
            "{cmd:?}: {:?}",
            f.files.dynamic_roots
        );
    }
    // Absolute operands, or none, under an unknown cwd are unchanged.
    for (cmd, bin) in [
        ("cd \"$D\" && cat /var/log/syslog", "cat"),
        ("cd \"$D\" && git status", "git"),
    ] {
        let f = facts_in(cmd, bin, "*");
        assert!(
            !f.floor.contains("sensitive_path"),
            "{cmd:?}: {:?}",
            f.floor
        );
    }
}

#[test]
fn kubeconfig_under_an_unknown_cwd_has_no_internal_mark() {
    let f = facts_in(
        "cd \"$D\" && kubectl --kubeconfig k get pods",
        "kubectl",
        "*",
    );
    assert_eq!(f.kube.kubeconfig, "*/k");
}

// ------------------------------------------------------------------
// 3. systemd tools on another host / container.
// ------------------------------------------------------------------

fn model_codes(cmd: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (_, f) in all_facts(cmd) {
        for u in f.unanalyzable {
            out.push(u.code);
        }
    }
    out
}

#[test]
fn systemd_remote_host_flags_are_unanalyzable() {
    assert!(crate::shell_v2::UNANALYZABLE_CODES.contains(&codes::REMOTE_HOST_FLAG));
    for cmd in [
        "systemctl -H web1 status nginx",
        "systemctl --host web1 status nginx",
        "systemctl --host=web1 status nginx",
        "systemctl status nginx -H web1",
        "systemctl -Hweb1 status nginx",
        "systemctl -qH web1 status nginx",
        "systemctl --ho=web1 status nginx",
        "systemctl -M c1 status nginx",
        "systemctl --machine=c1 restart x",
        "systemctl --mach c1 restart x",
        "journalctl -M c1 -u x",
        "journalctl -u x -H root@web1",
        "journalctl --host=web1",
        "timedatectl -H web1",
        "hostnamectl --host web1 set-hostname x",
        "loginctl -H web1 list-sessions",
        "localectl -M c1",
        "busctl -H web1 tree",
        "machinectl -H web1 list",
        "networkctl -M c1 status",
        "resolvectl --machine=c1 status",
        "coredumpctl -H web1 list",
        "systemd-run -H web1 id",
        "systemctl -n5 -M c1 status x",
    ] {
        let c = model_codes(cmd);
        assert!(c.contains(&codes::REMOTE_HOST_FLAG), "{cmd:?}: {c:?}");
        let aj = serde_json::json!({ "command": cmd }).to_string();
        let (_, reasons, _) = crate::shell_parse::shell_requests("bash", &aj);
        assert!(
            reasons.iter().any(|r| r == codes::REMOTE_HOST_FLAG),
            "{cmd:?}: {reasons:?}"
        );
    }
    // A run-time option word may be `-Hhost`.
    for cmd in [
        "systemctl status \"$S\"",
        "journalctl -u $U",
        "systemctl -\"$F\" status x",
    ] {
        let c = model_codes(cmd);
        assert!(c.contains(&codes::REMOTE_HOST_FLAG), "{cmd:?}: {c:?}");
    }
}

#[test]
fn systemd_local_invocations_stay_analyzable() {
    for cmd in [
        "systemctl status nginx --no-pager",
        "systemctl -p MainPID show nginx",
        "journalctl -u Mongo -n 100 --no-pager",
        "journalctl -u \"$U\" --no-pager",
        "journalctl --unit \"$U\" -o json",
        "journalctl -g -H --no-pager",
        "systemctl -- status -H",
        "systemctl list-units --type=service",
        "timedatectl status",
        "hostname -H",
    ] {
        let c = model_codes(cmd);
        assert!(!c.contains(&codes::REMOTE_HOST_FLAG), "{cmd:?}: {c:?}");
    }
}
