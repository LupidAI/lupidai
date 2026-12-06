//! Argument constant propagation, literal `for` enumeration and working
//! directory tracking (R01 follow-up, FACTS.md items 1–3).

use super::*;

#[track_caller]
fn analyzed(cmd: &str) -> Analysis {
    let a = analyze(cmd);
    assert!(
        a.unanalyzable.is_empty(),
        "{cmd:?} unexpectedly unanalyzable: {:?}",
        a.unanalyzable
    );
    a
}

/// `(bin, literal args)` of every execution.
#[track_caller]
fn argv(cmd: &str) -> Vec<(String, Vec<Option<String>>)> {
    analyzed(cmd)
        .executions
        .iter()
        .map(|e| (e.bin.clone(), e.literal_args()))
        .collect()
}

/// The literal args of the only execution of `bin`.
#[track_caller]
fn args_of(cmd: &str, bin: &str) -> Vec<Option<String>> {
    // One execution per possible directory: the same argv.
    let mut all: Vec<_> = argv(cmd)
        .into_iter()
        .filter(|(b, _)| b == bin)
        .map(|(_, a)| a)
        .collect();
    all.dedup();
    assert_eq!(all.len(), 1, "{cmd:?}: {all:?}");
    all.into_iter().next().unwrap_or_default()
}

fn lits(xs: &[&str]) -> Vec<Option<String>> {
    xs.iter().map(|s| Some(s.to_string())).collect()
}

/// The `cwd_state`s `bin` is recorded with, sorted and joined by `|`
/// (one execution per directory it may run in).
#[track_caller]
fn cwd_of(cmd: &str, bin: &str) -> String {
    let a = analyzed(cmd);
    let mut v: Vec<String> = a
        .executions
        .iter()
        .filter(|e| e.bin == bin)
        .map(|e| e.cwd_state.clone())
        .collect();
    assert!(!v.is_empty(), "{cmd:?}: no {bin}");
    v.sort();
    v.dedup();
    v.join("|")
}

// ------------------------------------------------------------------
// 1. Argument constant propagation.
// ------------------------------------------------------------------

#[test]
fn propagates_into_arguments() {
    assert_eq!(
        args_of("F=/opt/x; jq . \"$F\"", "jq"),
        lits(&[".", "/opt/x"])
    );
    assert_eq!(
        args_of(
            "K=/etc/sre-agent/kubeconfig; kubectl --kubeconfig $K --context r0 get pods",
            "kubectl"
        ),
        lits(&[
            "--kubeconfig",
            "/etc/sre-agent/kubeconfig",
            "--context",
            "r0",
            "get",
            "pods"
        ])
    );
    assert_eq!(
        args_of(
            "U=https://monitoring.infra.example.com/api; curl -s \"$U/x\"",
            "curl"
        ),
        lits(&["-s", "https://monitoring.infra.example.com/api/x"])
    );
    // `${NAME}`, inside a larger word, concatenations, chains.
    assert_eq!(
        args_of("D=/var; ls ${D}/log x${D}", "ls"),
        lits(&["/var/log", "x/var"])
    );
    assert_eq!(args_of("A=/x; B=$A/y; cat $B", "cat"), lits(&["/x/y"]));
    // `--flag=$X`.
    assert_eq!(
        args_of("C=r1; kubectl get pods --context=$C", "kubectl"),
        lits(&["get", "pods", "--context=r1"])
    );
}

#[test]
fn quoting_rules() {
    // Quoted: any value (one field).
    assert_eq!(args_of("X='a b'; cat \"$X\"", "cat"), lits(&["a b"]));
    assert_eq!(args_of("X='*'; cat \"$X\"", "cat"), lits(&["*"]));
    assert_eq!(args_of("X=''; cat \"$X\"", "cat"), lits(&[""]));
    // Unquoted: IFS / glob / backslash / empty values stay dynamic.
    for v in [
        "'a b'", "'a\tb'", "'*.log'", "'x?y'", "'[ab]'", "'a\\b'", "''", "'@(a|b)'",
    ] {
        let cmd = format!("X={v}; cat $X");
        assert_eq!(args_of(&cmd, "cat"), vec![None], "{cmd}");
    }
    // Never into single quotes / escaped `$`.
    assert_eq!(args_of("X=/a; cat '$X' \\$X", "cat"), lits(&["$X", "$X"]));
    // Operators are not substituted (`${X:-d}`, `${#X}`).
    assert_eq!(args_of("X=/a; cat ${X:-d} ${#X}", "cat"), vec![None, None]);
    // The value is final text: no brace / tilde expansion of it.
    assert_eq!(args_of("X='{a,b}'; cat $X", "cat"), lits(&["{a,b}"]));
    assert_eq!(args_of("X='~'; cat $X", "cat"), lits(&["~"]));
    // An adjacent unquoted glob still globs.
    let a = analyzed("D=/etc/s; cat $D*");
    assert!(a.executions[0].args[0].has_glob());
    assert_eq!(a.executions[0].args[0].literal_prefix(), "/etc/s");
}

#[test]
fn propagates_into_redirects_and_env_prefixes() {
    let a = analyzed("F=/tmp/o; date > $F");
    let r = &a.executions[0].redirects[0];
    assert_eq!(
        r.target.as_ref().and_then(Word::literal).as_deref(),
        Some("/tmp/o")
    );
    let a = analyzed("K=/etc/k; KUBECONFIG=$K kubectl get pods");
    assert_eq!(
        a.executions[0].env[0].1.literal().as_deref(),
        Some("/etc/k")
    );
    // Env-prefix / assignment values are not field-split.
    let a = analyzed("X='a b'; Y=$X cmd");
    assert_eq!(a.executions[0].env[0].1.literal().as_deref(), Some("a b"));
    let a = analyzed("Q='rs.status()'; mongosh <<< \"$Q\"");
    assert_eq!(a.executions[0].stdin.literal(), Some("rs.status()\n"));
}

#[test]
fn propagation_kill_conditions() {
    let dynamic = |cmd: &str| {
        let args = args_of(cmd, "cat");
        assert!(args.iter().all(Option::is_none), "{cmd:?}: {args:?}");
    };
    // Assignments that are not straight-line top-level statements.
    dynamic("F=/a; if x; then F=/b; fi; cat $F");
    dynamic("F=/a; while x; do F=/b; done; cat $F");
    dynamic("F=/a; f() { F=/b; }; f; cat $F");
    dynamic("F=/a; (F=/b); cat $F");
    dynamic("F=/a; F=/b | x; cat $F");
    dynamic("F=/a && cat $F");
    dynamic("F=/a & cat $F");
    // Other writers.
    dynamic("F=/a; read F; cat $F");
    dynamic("F=/a; command read F; cat $F");
    dynamic("F=/a; unset F; cat $F");
    dynamic("F=/a; local F; cat $F");
    dynamic("F=/a; export F=$(x); cat $F");
    dynamic("F=/a; printf -v F %s x; cat $F");
    dynamic("F=/a; for F in b; do :; done; cat $F");
    dynamic("F=$(x); F=/a; cat $F");
    dynamic("F=/a; : ${F:=/b}; cat $F");
    dynamic("F=/a; wait -p F; cat $F");
    // A variable named at run time may be any variable.
    dynamic("F=/a; n=F; export \"$n=/b\"; cat $F");
    dynamic("F=/a; n=$(x); read \"$n\"; cat $F");
    dynamic("F=/a; unset \"$n\"; cat $F");
    // Shell-managed variables.
    dynamic("PWD=/x; cd /etc; cat $PWD");
    dynamic("RANDOM=1; cat $RANDOM");
    dynamic("SECONDS=1; cat $SECONDS");
    // Script-wide off switches.
    dynamic("F=/a; eval x; cat $F");
    dynamic("IFS=/; F=/a; cat $F");
    dynamic("F=/a; IFS=/ eval x; cat $F");
    dynamic("f() { :; }; F=/a; IFS=/ f; cat $F");
    // An `IFS=` prefix of a regular command only reaches that command.
    assert_eq!(
        args_of("F=/a; while IFS= read -r l; do :; done < x; cat $F", "cat"),
        lits(&["/a"])
    );
    dynamic("F=/a:~/b; cat $F");
    // Function bodies see no constants.
    let a = analyzed("F=/a; f() { cat $F; }; f");
    assert_eq!(a.executions[0].args[0].literal(), None);
}

#[test]
fn straight_line_reassignment() {
    assert_eq!(
        argv("F=/a; cat $F; F=/b; cat $F"),
        vec![
            ("cat".to_string(), lits(&["/a"])),
            ("cat".to_string(), lits(&["/b"])),
        ]
    );
}

// ------------------------------------------------------------------
// 2. Literal `for` enumeration.
// ------------------------------------------------------------------

#[test]
fn literal_for_lists_are_enumerated() {
    let a = analyzed("for r in r0 r1; do kubectl --context \"$r\" get pods; done");
    let got: Vec<_> = a.executions.iter().map(|e| e.literal_args()).collect();
    assert_eq!(
        got,
        vec![
            lits(&["--context", "r0", "get", "pods"]),
            lits(&["--context", "r1", "get", "pods"]),
        ]
    );
    assert!(a.executions.iter().all(|e| e.origin == Origin::Loop));
    // Quoted items, duplicates, an unquoted constant split on blanks.
    assert_eq!(argv("for x in 'a b' a a; do cat \"$x\"; done").len(), 2);
    assert_eq!(
        argv("R='r0 r1'; for r in $R; do cat $r; done"),
        vec![
            ("cat".to_string(), lits(&["r0"])),
            ("cat".to_string(), lits(&["r1"])),
        ]
    );
    // Items from propagated constants.
    assert_eq!(
        args_of("B=/x; for p in \"$B/a\"; do cat $p; done", "cat"),
        lits(&["/x/a"])
    );
    // The program name itself.
    let bins: Vec<String> = analyzed("for c in id whoami; do $c; done")
        .executions
        .into_iter()
        .map(|e| e.bin)
        .collect();
    assert_eq!(bins, ["id", "whoami"]);
}

#[test]
fn identical_iterations_are_deduplicated() {
    assert_eq!(argv("for i in 1 2 3; do date; done").len(), 1);
    // Nested lists.
    assert_eq!(
        argv("for a in x y; do for b in 1 2; do cat $a$b; done; done").len(),
        4
    );
}

#[test]
fn non_literal_for_lists_stay_dynamic() {
    for cmd in [
        "for f in /etc/*; do cat $f; done",
        "for f in {a,b}; do cat $f; done",
        "for f in $(ls); do cat $f; done",
        "for f in \"$@\"; do cat $f; done",
        "for f in ~; do cat $f; done",
        "for f; do cat $f; done",
        "select f in a b; do cat $f; done",
        "for f in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do cat $f; done",
        // The variable is also written elsewhere.
        "g() { f=x; }; for f in a b; do g; cat $f; done",
        "f=x; read f; for f in a; do cat $f; done; read f",
    ] {
        let a = analyze(cmd);
        let cat: Vec<_> = a.executions.iter().filter(|e| e.bin == "cat").collect();
        assert!(
            cat.iter().any(|e| e.args[0].literal().is_none()),
            "{cmd:?}: {:?}",
            cat.iter().map(|e| e.literal_args()).collect::<Vec<_>>()
        );
    }
}

#[test]
fn loop_variable_after_the_loop_and_reassigned_in_the_body() {
    assert_eq!(args_of("for f in a; do :; done; cat $f", "cat"), vec![None]);
    let a = analyzed("for f in a b; do f=x$(y); cat $f; done");
    assert!(a
        .executions
        .iter()
        .filter(|e| e.bin == "cat")
        .all(|e| e.args[0].literal().is_none()));
}

#[test]
fn dangerous_loop_variable() {
    let a = analyzed("for PATH in /tmp; do ls; done");
    assert_eq!(a.dangerous_env_names, ["PATH"]);
}

// ------------------------------------------------------------------
// 3. Working directory.
// ------------------------------------------------------------------

#[test]
fn cwd_states() {
    assert_eq!(cwd_of("ls", "ls"), "");
    assert_eq!(cwd_of("cd /var/log && ls", "ls"), "/var/log");
    assert_eq!(cwd_of("cd /var/log && cd ../tmp/ && ls", "ls"), "/var/tmp");
    assert_eq!(cwd_of("cd sub/dir && ls", "ls"), "rel:sub/dir");
    assert_eq!(cwd_of("cd sub && cd .. && ls", "ls"), "");
    assert_eq!(cwd_of("cd \"$D\" && ls", "ls"), "*");
    assert_eq!(cwd_of("D=/opt/x; cd $D && ls", "ls"), "/opt/x");
    assert_eq!(cwd_of("cd && ls", "ls"), "*");
    assert_eq!(cwd_of("cd - && ls", "ls"), "*");
    assert_eq!(cwd_of("pushd /x && ls", "ls"), "*");
    assert_eq!(cwd_of("cd -P /a/../b && ls", "ls"), "*");
    assert_eq!(
        cwd_of(
            "cd /opt/agent/repos/sre-runbooks && node skills/x.mjs",
            "node"
        ),
        "/opt/agent/repos/sre-runbooks"
    );
}

#[test]
fn a_cd_that_may_fail() {
    // `;` / newline: the next statement runs on both paths (recorded once
    // per directory).
    assert_eq!(cwd_of("cd /x; ls", "ls"), "|/x");
    assert_eq!(cwd_of("cd /x\nls", "ls"), "|/x");
    assert_eq!(cwd_of("cd /x && date; ls", "ls"), "|/x");
    // ... unless failure ends the script.
    assert_eq!(cwd_of("cd /x || exit; ls", "ls"), "/x");
    assert_eq!(cwd_of("cd /x || exit 1\nls", "ls"), "/x");
    assert_eq!(cwd_of("cd /x || { echo no; exit 1; }; ls", "ls"), "/x");
    assert_eq!(cwd_of("set -e; cd /x; ls", "ls"), "/x");
    assert_eq!(cwd_of("set -euo pipefail\ncd /x\nls", "ls"), "/x");
    assert_eq!(cwd_of("set -e; set +e; cd /x; ls", "ls"), "|/x");
    assert_eq!(cwd_of("set -- -e; cd /x; ls", "ls"), "|/x");
    // `||`: the right side runs on the failure path.
    assert_eq!(cwd_of("cd /x || ls", "ls"), "");
    // A function named `exit` makes `exit` return.
    assert_eq!(cwd_of("exit() { :; }; cd /x || exit; ls", "ls"), "|/x");
    // Unchanged directory stays known.
    assert_eq!(cwd_of("cd /x && cd /x; ls", "ls"), "|/x");
    assert_eq!(cwd_of("date; ls", "ls"), "");
    // Up to four directories are tracked, then it is unknown.
    assert_eq!(cwd_of("cd /a; cd b; ls", "ls"), "|/a|/a/b|rel:b");
    assert_eq!(cwd_of("cd /a; cd /b; cd /c; cd /d; cd /e; ls", "ls"), "*");
}

#[test]
fn subshells_and_children() {
    assert_eq!(cwd_of("(cd /x); ls", "ls"), "");
    assert_eq!(cwd_of("echo $(cd /x); ls", "ls"), "");
    assert_eq!(cwd_of("cd /x | cat; ls", "ls"), "");
    assert_eq!(cwd_of("cat | cd /x; ls", "ls"), "*"); // bash `lastpipe`
    assert_eq!(cwd_of("cd /x & ls", "ls"), "");
    // A child shell starts in the parent's directory.
    assert_eq!(cwd_of("cd /etc && sh -c 'cat shadow'", "cat"), "/etc");
    assert_eq!(cwd_of("cd /etc && eval 'cat shadow'", "cat"), "/etc");
    // ... a remote one in its default directory.
    let a = analyzed("cd /etc && ssh h cat x");
    let e = a.executions.iter().find(|e| e.bin == "cat");
    assert_eq!(e.map(|e| e.cwd_state.as_str()), Some(""));
    // eval / trap / a function that may `cd` move this shell.
    assert_eq!(cwd_of("eval 'cd /root'; ls", "ls"), "*");
    assert_eq!(cwd_of("f() { cd /root; }; f; ls", "ls"), "*");
    assert_eq!(cwd_of("true && f() { cd /root; }; f; ls", "ls"), "*");
    assert_eq!(cwd_of("trap 'cd /root' DEBUG; ls", "ls"), "*");
    assert_eq!(cwd_of("time cd /root; ls", "ls"), "*");
    // A function body runs in an unknown directory unless the script never
    // changes it.
    assert_eq!(cwd_of("f() { ls; }; f", "ls"), "");
    assert_eq!(cwd_of("f() { ls; }; cd /x && f", "ls"), "*");
}

#[test]
fn branches_and_loops() {
    assert_eq!(cwd_of("if a; then exit 1; fi; ls", "ls"), "");
    assert_eq!(cwd_of("if a; then exit 1; else ls; fi", "ls"), "");
    // Branches start where the `if` / `case` does; their exits are joined.
    assert_eq!(cwd_of("if a; then cd /x; fi; ls", "ls"), "|/x");
    assert_eq!(cwd_of("if a; then cd /x || exit; fi; ls", "ls"), "|/x");
    assert_eq!(cwd_of("if a; then cd /x && ls; fi", "ls"), "/x");
    assert_eq!(cwd_of("if a; then cd /x; else cd /y; ls; fi", "ls"), "|/y");
    assert_eq!(
        cwd_of("if a; then cd /x; elif b; then cd /y; fi; ls", "ls"),
        "|/x|/y"
    );
    assert_eq!(cwd_of("case $v in a) cd /a;; *) ls;; esac", "ls"), "");
    assert_eq!(cwd_of("case $v in a) cd /a;; esac; ls", "ls"), "|/a");
    // A condition that may move the shell, a `;&` fall-through, a function
    // call: unknown.
    assert_eq!(
        cwd_of("if a; then :; elif cd /y; then :; else ls; fi", "ls"),
        "*"
    );
    assert_eq!(cwd_of("case $v in a) cd /a;& b) ls;; esac", "ls"), "*");
    assert_eq!(cwd_of("f() { cd /r; }; if a; then f; fi; ls", "ls"), "*");
    assert_eq!(cwd_of("if cd /x; then ls; fi", "ls"), "/x");
    assert_eq!(cwd_of("if cd /x; then :; else ls; fi", "ls"), "*");
    assert_eq!(cwd_of("for i in 1 2; do ls; done", "ls"), "");
    assert_eq!(cwd_of("for i in 1 2; do cd /x && ls; done", "ls"), "/x");
    assert_eq!(cwd_of("while a; do cd x; done; ls", "ls"), "*");
}

#[test]
fn wrappers_that_change_directory() {
    assert_eq!(cwd_of("env -C /root cat x", "cat"), "*");
    assert_eq!(cwd_of("env --chdir=/root cat x", "cat"), "*");
    assert_eq!(cwd_of("sudo -u a -D /root cat x", "cat"), "*");
    assert_eq!(cwd_of("chroot /mnt cat x", "cat"), "*");
    assert_eq!(cwd_of("find /etc -name s -execdir cat {} \\;", "cat"), "*");
    assert_eq!(cwd_of("find /etc -name s -exec cat {} \\;", "cat"), "");
    assert_eq!(cwd_of("env A=1 cat x", "cat"), "");
}
