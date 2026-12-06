//! Regressions found by the containerised dash + bash differential harness
//! (R01 acceptance criterion 2). Each test reproduces one class of
//! analyzer / tree-sitter disagreement with the real shells.

use super::*;

fn analyzed(cmd: &str) -> Analysis {
    let a = analyze(cmd);
    assert!(
        a.unanalyzable.is_empty(),
        "{cmd:?} unexpectedly unanalyzable: {:?}",
        a.unanalyzable
    );
    a
}

#[track_caller]
fn bins_exact(cmd: &str, want: &[&str]) {
    let a = analyzed(cmd);
    let got: Vec<&str> = a.executions.iter().map(|e| e.bin.as_str()).collect();
    assert_eq!(got, want, "{cmd:?}");
}

#[track_caller]
fn has_bins(cmd: &str, want: &[&str]) {
    let a = analyzed(cmd);
    let got: Vec<&str> = a.executions.iter().map(|e| e.bin.as_str()).collect();
    for w in want {
        assert!(got.contains(w), "{cmd:?}: {w} missing from {got:?}");
    }
}

#[track_caller]
fn args_of(cmd: &str, bin: &str) -> Vec<Option<String>> {
    let a = analyzed(cmd);
    match a.executions.iter().find(|e| e.bin == bin) {
        Some(e) => e.literal_args(),
        None => panic!("{cmd:?}: no {bin}"),
    }
}

fn lits(v: &[&str]) -> Vec<Option<String>> {
    v.iter().map(|s| Some((*s).to_string())).collect()
}

fn bins_of(cmd: &str) -> Vec<String> {
    analyze(cmd).executions.into_iter().map(|e| e.bin).collect()
}

#[track_caller]
fn code_is(cmd: &str, code: &str) {
    let c = analyze(cmd).codes();
    assert!(c.contains(&code), "{cmd:?}: expected {code}, got {c:?}");
}

// ------------------------------------------------------------------
// (a) / (e) tree-sitter keeps a newline inside a simple command.
// ------------------------------------------------------------------

#[test]
fn newline_after_trailing_pipe_ends_the_command() {
    bins_exact(
        "a | b |\necho x\njq 2>/dev/null | c",
        &["a", "b", "echo", "jq", "c"],
    );
    assert_eq!(
        args_of("a | b |\necho x\njq 2>/dev/null | c", "echo"),
        lits(&["x"])
    );
}

#[test]
fn newline_after_redirected_pipeline_ends_the_command() {
    // real-748670ef3f: head swallowed the next lines' words.
    let cmd = "# c\nfind D -name \"p*\" -type f 2>/dev/null | grep -v \".json\" | head -10\n\
               echo \"===\"\n# c2\ngrep -A5 \"Run.*propose\" /x/SKILL.md 2>/dev/null";
    bins_exact(cmd, &["find", "grep", "head", "echo", "grep"]);
    assert_eq!(args_of(cmd, "head"), lits(&["-10"]));
    let a = analyze(cmd);
    let last = a.executions.last().map(|e| e.literal_args());
    assert_eq!(last, Some(lits(&["-A5", "Run.*propose", "/x/SKILL.md"])));
    // real-7456a3ce4b shape.
    let cmd = "grep -o 'b' \"$F\" | sort | head\necho \"--- x ---\"\njq -r '.a' \"$F\" 2>/dev/null | head -20";
    bins_exact(cmd, &["grep", "sort", "head", "echo", "jq", "head"]);
    assert_eq!(args_of(cmd, "head"), Vec::<Option<String>>::new());
}

#[test]
fn line_continuations() {
    // Unquoted `\⏎` joins words; inside single quotes / heredocs / `\\⏎` it
    // does not.
    assert_eq!(args_of("echo a\\\nb", "echo"), lits(&["ab"]));
    bins_exact("r\\\nm -rf x", &["rm"]);
    assert_eq!(args_of("echo 'a\\\nb'", "echo"), lits(&["a\\\nb"]));
    bins_exact("echo a\\\\\nid", &["echo", "id"]);
    assert_eq!(args_of("echo a\\\\\nid", "echo"), lits(&["a\\"]));
    let a = analyzed("cat <<'E'\nx\\\ny\nE\n");
    let cat = a.executions.iter().find(|e| e.bin == "cat");
    assert_eq!(cat.and_then(|e| e.stdin.literal()), Some("x\\\ny\n"));
    assert_eq!(args_of("echo \"a\\\nb\"", "echo"), lits(&["ab"]));
}

#[test]
fn safety_net_covers_every_statement_node() {
    // Statements reached only through heredoc trailers are walked.
    bins_exact("cat <<EOF | psql\nSELECT 1;\nEOF", &["cat", "psql"]);
    bins_exact("cat <<EOF && rm x\nhi\nEOF", &["cat", "rm"]);
}

// ------------------------------------------------------------------
// (c) special parameters.
// ------------------------------------------------------------------

#[test]
fn special_parameters_are_dynamic() {
    for cmd in [
        "head -c 120 /tmp/o.$$",
        "head -c 120 \"/tmp/o.$$\"",
        "head -c 120 /tmp/o.$!",
        "head -c 120 \"$?\"",
        "head -c 120 $#",
        "head -c 120 \"$@\"",
        "head -c 120 $*",
        "head -c 120 a$-b",
        "head -c 120 $0",
        "head -c 120 \"x$1\"",
        "head -c 120 ${$}",
    ] {
        let args = args_of(cmd, "head");
        assert_eq!(args.len(), 3, "{cmd:?}");
        assert_eq!(args[2], None, "{cmd:?}: special parameter taken as literal");
    }
    assert_eq!(args_of("echo a$ b", "echo"), lits(&["a$", "b"]));
}

// ------------------------------------------------------------------
// (d) dropped words.
// ------------------------------------------------------------------

#[test]
fn dash_before_heredoc_is_kept() {
    assert_eq!(
        args_of("python3 - <<PY\nprint(1)\nPY", "python3"),
        lits(&["-"])
    );
    assert_eq!(
        args_of("python3 - \"$D\" <<'PY'\nx\nPY", "python3").len(),
        2
    );
    assert_eq!(args_of("cat a - <<E\nx\nE\n", "cat"), lits(&["a", "-"]));
    assert_eq!(args_of("node - <<'EOF'\nx\nEOF", "node"), lits(&["-"]));
}

// ------------------------------------------------------------------
// IO numbers tree-sitter does not parse (`0<`, `00>`).
// ------------------------------------------------------------------

#[test]
fn fd_zero_redirects() {
    let a = analyzed("cat 0</etc/shadow");
    let cat = &a.executions[0];
    assert!(cat.args.is_empty());
    assert!(matches!(cat.stdin, Stdin::File(_)));
    // A command NAMED `0` hiding the real one.
    has_bins("0</dev/null rm -rf /", &["rm"]);
    assert_eq!(args_of("0</dev/null rm -rf /", "rm"), lits(&["-rf", "/"]));
    has_bins("x=1 0<f cat", &["cat"]);
    // dash reads `00<` / `10>` as a word plus a redirection, bash as a
    // descriptor: no single reading, fail closed.
    code_is("cat 00</etc/x", codes::SYNTAX_ERROR);
    code_is("cat 01>/tmp/x", codes::SYNTAX_ERROR);
    code_is("cat 10>/tmp/x", codes::SYNTAX_ERROR);
    code_is("00</dev/null rm -rf /", codes::SYNTAX_ERROR);
    // Same-line words after a heredoc delimiter are arguments.
    assert_eq!(
        args_of("jq <<\"E\" -r -10\nl\nE\n", "jq"),
        lits(&["-r", "-10"])
    );
    assert_eq!(args_of("sort x <<E -\nb\nE\n", "sort"), lits(&["x", "-"]));
    assert_eq!(
        args_of("cut <<E a.txt # c\nl\nE\n", "cut"),
        lits(&["a.txt"])
    );
    has_bins("date <<'E' \"a b\" ${x:-`id`}\nl\nE\n", &["id", "date"]);
    // Redirects + words hung on a whole list / pipeline bind to its last
    // command.
    assert_eq!(args_of("a && b >/tmp/f x y", "b"), lits(&["x", "y"]));
    assert_eq!(args_of("a | b 2>/dev/null -r", "b"), lits(&["-r"]));
    let a = analyzed("git log && echo x >/dev/null");
    assert_eq!(a.executions[0].stdout, Stdout::Inherited);
    assert_eq!(args_of("cat x 0<&3", "cat"), lits(&["x"]));
    assert_eq!(args_of("cat 0>&2", "cat"), Vec::<Option<String>>::new());
    code_is("cat 0>/tmp/f", codes::SYNTAX_ERROR);
    code_is("cat 0<>/tmp/f", codes::SYNTAX_ERROR);
    // Real fds stay as they are.
    assert_eq!(args_of("cat 2>/dev/null 1>&2 x", "cat"), lits(&["x"]));
    assert_eq!(args_of("echo 10", "echo"), lits(&["10"]));
    bins_exact("[ 1 -lt 2 ] && echo $((1<2))", &["test", "echo"]);
}

// ------------------------------------------------------------------
// (f) substitutions tree-sitter leaves unparsed.
// ------------------------------------------------------------------

#[test]
fn backticks_in_unquoted_heredoc_bodies_run() {
    has_bins(
        "cat <<EOF\n`kubectl --context r0 delete pod x`\nEOF",
        &["kubectl", "cat"],
    );
    has_bins(
        "cat <<EOF\na `id` $(whoami) b\nEOF",
        &["id", "whoami", "cat"],
    );
    // Quoted delimiter: data only.
    bins_exact("cat <<'EOF'\n`id`\nEOF", &["cat"]);
    // An escaped backtick is literal (tree-sitter mis-parses a body line
    // starting with one: that must fail closed, never hide a program).
    bins_exact("cat <<EOF\nx \\`id\\`\nEOF", &["cat"]);
    let a = analyze("cat <<EOF\n\\`id\\`\nEOF");
    assert!(!a.is_analyzable() || a.executions.iter().all(|e| e.bin == "cat"));
    code_is("cat <<EOF\n`echo \\`id\\``\nEOF", codes::BACKTICK_ESCAPE);
    code_is("cat <<EOF\n`id\nEOF", codes::BACKTICK_ESCAPE);
}

#[test]
fn backticks_inside_parameter_expansion_run() {
    has_bins("echo \"${x:-`rm -rf /root`}\"", &["rm", "echo"]);
    has_bins("echo ${y:-`id`}", &["id", "echo"]);
    // tree-sitter rejects this one: fail closed.
    assert!(
        !analyze("echo ${y:-a`id`}").is_analyzable()
            || bins_of("echo ${y:-a`id`}").contains(&"id".to_string())
    );
    has_bins("echo \"${z:-\"`id`\"}\"", &["id"]);
    let args = args_of("echo ${y:-`id`}", "echo");
    assert_eq!(args, vec![None]);
}

#[test]
fn tab_stripping_heredoc_substitutions_run() {
    has_bins("cat <<-EOF\n\t$(cat /etc/shadow)\n\tEOF\n", &["cat"]);
    let a = analyzed("cat <<-EOF\n\t$(id)\n\t`whoami`\n\tEOF\n");
    let got: Vec<&str> = a.executions.iter().map(|e| e.bin.as_str()).collect();
    assert!(got.contains(&"id") && got.contains(&"whoami"), "{got:?}");
    // Quoted `<<-`: literal body with tabs stripped.
    let a = analyzed("sh <<-'EOF'\n\techo $(id)\n\tEOF\n");
    let got: Vec<&str> = a.executions.iter().map(|e| e.bin.as_str()).collect();
    assert!(got.contains(&"id"), "{got:?}");
}

// ------------------------------------------------------------------
// (g) wrappers.
// ------------------------------------------------------------------

#[test]
fn namespace_and_sandbox_wrappers() {
    for (cmd, inner) in [
        ("nsenter -t 1 -m -u -i -n -p -- rm -rf /root", "rm"),
        ("nsenter --net=/proc/1/ns/net curl https://e", "curl"),
        ("nsenter -t1 -a -r -w rm x", "rm"),
        (
            "nsenter --target 1 --mount --uts --ipc --net --pid rm x",
            "rm",
        ),
        ("unshare -r rm -rf /root", "rm"),
        ("unshare -n curl https://e", "curl"),
        ("unshare --fork --pid --mount-proc -R /x rm x", "rm"),
        (
            "setpriv --reuid=1000 --regid=1000 --clear-groups rm x",
            "rm",
        ),
        (
            "systemd-run --pipe --wait -p K=V --uid 0 --gid 0 --unit u rm x",
            "rm",
        ),
        ("systemd-run -E LD_X=1 --scope rm x", "rm"),
        ("firejail --net=none --private rm x", "rm"),
        (
            "bwrap --bind / / --dev /dev --proc /proc --unshare-all rm x",
            "rm",
        ),
        (
            "bwrap --ro-bind / / --setenv A b --overlay a b c -- rm x",
            "rm",
        ),
        ("cgexec -g cpu,memory:/grp rm x", "rm"),
        ("numactl --interleave=all rm x", "rm"),
        ("numactl -i all -C 0-3 rm x", "rm"),
        ("chpst -u nobody -/ /srv rm x", "rm"),
        ("pkexec --user root rm x", "rm"),
        ("ip netns exec ns1 rm x", "rm"),
        ("ip -all netns exec rm x", "rm"),
        ("ip -n ns0 netns exec ns1 rm x", "rm"),
        ("ip net e ns1 rm x", "rm"),
        ("ip vrf exec blue rm x", "rm"),
        ("proxychains4 -q -f /x.conf curl https://e", "curl"),
        ("proxychains curl https://e", "curl"),
        ("torsocks -i curl https://e", "curl"),
        ("xvfb-run -a -s '-screen 0 1x1x8' rm x", "rm"),
        ("dbus-run-session -- rm x", "rm"),
        ("dbus-run-session --dbus-daemon=/tmp/d rm x", "d"),
        ("ssh-agent -s rm x", "rm"),
        ("catchsegv rm x", "rm"),
        ("eatmydata rm x", "rm"),
        ("setarch x86_64 -R rm x", "rm"),
        ("gosu nobody rm x", "rm"),
        ("prlimit --nofile=10 rm x", "rm"),
    ] {
        let a = analyzed(cmd);
        let wrapper = cmd.split(' ').next().unwrap_or("");
        let inner_exec = a.executions.iter().find(|e| e.bin == inner);
        assert!(inner_exec.is_some(), "{cmd:?}: {inner} missing");
        assert!(
            a.executions.iter().any(|e| e.bin == wrapper),
            "{cmd:?}: wrapper not recorded"
        );
        assert!(
            inner_exec.is_some_and(|e| e.via.iter().any(|v| v == wrapper)),
            "{cmd:?}: via"
        );
    }
    assert_eq!(
        args_of("nsenter -t 1 -m -- rm -rf /root", "rm"),
        lits(&["-rf", "/root"])
    );
    let a = analyzed("systemd-run -E LD_PRELOAD=/x.so rm x");
    let rm = a.executions.iter().find(|e| e.bin == "rm");
    assert!(rm.is_some_and(|e| e.env.iter().any(|(n, _)| n == "LD_PRELOAD")));
}

#[test]
fn wrappers_fail_closed() {
    code_is("nsenter --bogus rm x", codes::UNKNOWN_WRAPPER_FLAG);
    code_is("unshare -Q rm x", codes::UNKNOWN_WRAPPER_FLAG);
    code_is("nsenter -t 1 -m", codes::INTERACTIVE_SHELL);
    code_is("unshare -r", codes::INTERACTIVE_SHELL);
    code_is("pkexec", codes::INTERACTIVE_SHELL);
    code_is("firejail --join=1", codes::UNKNOWN_WRAPPER_FLAG);
    code_is("bwrap --args 3 rm", codes::UNKNOWN_WRAPPER_FLAG);
    code_is("bwrap --bogus rm", codes::UNKNOWN_WRAPPER_FLAG);
    code_is("chpst -e /envdir rm x", codes::UNKNOWN_WRAPPER_FLAG);
    code_is("ip -batch /tmp/cmds", codes::SOURCES_FILE);
    code_is("ip -b /tmp/cmds", codes::SOURCES_FILE);
    code_is("run-parts /etc/cron.daily", codes::SOURCES_FILE);
    code_is("run-parts --report /etc/cron.daily", codes::SOURCES_FILE);
    code_is("expect -c 'spawn rm x'", codes::DYNAMIC_COMMAND_NAME);
    code_is("parallel rm ::: a", codes::DYNAMIC_COMMAND_NAME);
    code_is("torsocks --shell", codes::INTERACTIVE_SHELL);
    // Non-exec uses of the same programs stay analyzable.
    bins_exact("ip -br a", &["ip"]);
    bins_exact("ip -4 route show", &["ip"]);
    bins_exact("ip netns list", &["ip"]);
    bins_exact("run-parts --test /etc/cron.daily", &["run-parts"]);
    bins_exact("numactl --hardware", &["numactl"]);
    bins_exact("setpriv --dump", &["setpriv"]);
    bins_exact("ssh-agent -k", &["ssh-agent"]);
}

#[test]
fn bash_only_builtin_program_runs_its_argument() {
    // dash: `builtin` is a program on PATH that may run `eval`.
    has_bins("builtin eval 'rm -rf /root'", &["builtin", "eval", "rm"]);
}

// ------------------------------------------------------------------
// (h) login / interactive shells source profile files.
// ------------------------------------------------------------------

#[test]
fn login_shells_are_unanalyzable() {
    for cmd in [
        "bash -lc 'rm -rf /etc/ssh'",
        "bash -l -c id",
        "sh -l -c id",
        "dash -l -c id",
        "ksh -l -c id",
        "bash --login -c id",
        "bash -i",
        "bash -ic true",
        "bash --rcfile /tmp/rc -c id",
        "bash --init-file /tmp/rc",
        "zsh -c id",
        "su - root -c id",
        "su -l root -c id",
        "su --login root -c id",
        "runuser -l app -c id",
        "sudo -i id",
        "sudo --login",
        "exec -l bash",
        "exec -a -sh /bin/sh",
        "env bash -lc id",
        "sudo bash -l -c id",
        "aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 \
         --parameters 'commands=[\"bash -lc id\"]'",
    ] {
        code_is(cmd, codes::LOGIN_SHELL);
    }
    assert!(UNANALYZABLE_CODES.contains(&codes::LOGIN_SHELL));
    // Non-login forms stay analyzable.
    bins_exact("bash -c 'rm x'", &["bash", "rm"]);
    bins_exact("zsh -f -c 'rm x'", &["zsh", "rm"]);
    bins_exact("su root -c 'rm x'", &["su", "rm"]);
    bins_exact("exec -a x rm y", &["-a", "rm"]);
}

#[test]
fn dash_reads_amp_redirect_as_background() {
    // dash: `true &` then `>/dev/null rm -rf /` runs rm.
    has_bins("true &>/dev/null rm -rf /", &["rm"]);
    has_bins("id &>/dev/null rm -rf /", &["id", "rm"]);
    assert!(args_of("true &>/dev/null rm -rf /", "rm") == lits(&["-rf", "/"]));
    has_bins("curl &>>/tmp/log id", &["curl", "id"]);
    // bash reading kept as well.
    let a = analyzed("tail &>/dev/null a=b");
    assert!(a
        .executions
        .iter()
        .any(|e| e.bin == "tail" && e.literal_args() == lits(&["a=b"])));
    assert!(a
        .executions
        .iter()
        .any(|e| e.bin == "tail" && e.args.is_empty()));
}

#[test]
fn negated_compounds_fail_closed() {
    // tree-sitter parses `if` / `for` after `!` as program names and the
    // bodies as their arguments.
    for cmd in [
        "! if true; then rm -rf /; fi",
        "! for i in a; do rm x; done",
        "! while id; do rm x; break; done",
        "x=$(! for i in a b; do grep a; done)",
    ] {
        let a = analyze(cmd);
        let hidden = a.is_analyzable()
            && !a
                .executions
                .iter()
                .any(|e| e.bin == "rm" || e.bin == "grep");
        assert!(
            !hidden,
            "{cmd:?}: {:?}",
            a.executions.iter().map(|e| &e.bin).collect::<Vec<_>>()
        );
        assert!(
            !a.executions
                .iter()
                .any(|e| ["if", "for", "while", "do", "then"].contains(&e.bin.as_str()))
                || !a.is_analyzable(),
            "{cmd:?}"
        );
    }
    // Quoted keywords are program names.
    bins_exact("\"if\" x", &["if"]);
}

#[test]
fn heredoc_body_starting_with_backslash() {
    // tree-sitter turns the first body line into a word when it starts
    // with `\` (psql meta commands).
    let a = analyzed("psql <<EOF\n\\dt\nselect 1;\nEOF\n");
    let p = &a.executions[0];
    assert!(p.args.is_empty());
    assert_eq!(p.stdin.literal(), Some("\\dt\nselect 1;\n"));
    let a = analyzed("psql <<'EOF'\n\\l\nEOF\n");
    assert_eq!(a.executions[0].stdin.literal(), Some("\\l\n"));
    let a = analyzed("sh <<'EOF'\n\\rm -rf /x\nEOF\n");
    assert!(a.executions.iter().any(|e| e.bin == "rm"));
    has_bins("cat <<EOF\n\\x `id`\nEOF\n", &["id", "cat"]);
    code_is("cat <<EOF\n\\x $(id)\nEOF\n", codes::UNSUPPORTED_SYNTAX);
}

#[test]
fn translated_strings_keep_both_readings() {
    // bash: `t`; dash: `$t`.
    for cmd in ["ls $\"t\"", "ls a$\"t\"b", "ls \"x\"$\"t\""] {
        let a = analyzed(cmd);
        let w = &a.executions[0].args[0];
        assert!(w.literal().is_none(), "{cmd:?}");
        let alts = w.alternatives().unwrap_or_default();
        assert_eq!(alts.len(), 2, "{cmd:?}: {alts:?}");
    }
    let a = analyzed("ls a$\"t\"b");
    assert_eq!(
        a.executions[0].args[0].alternatives(),
        Some(vec!["atb".to_string(), "a$tb".to_string()])
    );
}

#[test]
fn dropped_escaped_words_and_odd_tildes() {
    // tree-sitter drops a word that is only an escaped blank.
    assert_eq!(args_of("ls \\  x", "ls"), lits(&[" ", "x"]));
    assert_eq!(args_of("ls a \\  \\$", "ls"), lits(&["a", " ", "$"]));
    // bash expands `~` in `~:%` (observed), dash does not: dynamic.
    assert_eq!(args_of("ls ~:%", "ls"), vec![None]);
}

#[test]
fn dropped_escaped_blank_glued_to_a_word() {
    // `$'a\tb'\ -` is ONE word (`\ ` glues the `-` on).
    let a = analyzed("ls $'a\\tb'\\ -");
    let alts = a.executions[0].args[0].alternatives().unwrap_or_default();
    assert!(alts.contains(&"a\tb -".to_string()), "{alts:?}");
    assert_eq!(a.executions[0].args.len(), 1);
    assert_eq!(args_of("ls x\\ \"y\"", "ls"), lits(&["x y"]));
}

#[test]
fn amp_redirect_rounds_are_bounded() {
    let cmd = "id &>/a id &>/b id &>/c id &>/d id &>/e id &>/f id";
    let a = analyze(cmd);
    assert!(!a.is_analyzable());
    let cmd = std::iter::repeat_n("true &>/dev/null", 2000)
        .collect::<Vec<_>>()
        .join("; ");
    let _ = analyze(&cmd);
}

#[test]
fn named_tildes_are_run_time_parts() {
    // `~user`, `~+`, `~-` name an unknown directory (`~sys` is `/dev` on
    // Debian / Ubuntu).
    for (cmd, name) in [
        ("ls ~sys/fd/3", "sys"),
        ("ls ~+", "+"),
        ("ls ~-/x", "-"),
        ("ls ~root", "root"),
    ] {
        let a = analyzed(cmd);
        assert_eq!(
            a.executions[0].args[0].parts.first(),
            Some(&Part::Tilde(Some(name.to_string()))),
            "{cmd:?}"
        );
    }
    // `~name:` ends the name in bash; still a named tilde.
    assert_eq!(args_of("ls ~sys:x", "ls"), vec![None]);
    // After an unquoted `=` or `:` (bash expands assignment-like words;
    // `--opt=~u` and `a:~u` are refused today too): a run-time part.
    for cmd in [
        "ls --opt=~sys/x",
        "ls a=~root/x",
        "ls a:~sys",
        "ls P=/a:~root/b",
    ] {
        let a = analyzed(cmd);
        let w = &a.executions[0].args[0];
        assert!(w.literal().is_none(), "{cmd:?}");
        assert!(
            w.parts.iter().any(|p| matches!(p, Part::Tilde(Some(_)))),
            "{cmd:?}: {:?}",
            w.parts
        );
    }
    // A plain `~` in an assignment-like argument is `$HOME` in bash (not
    // in dash): run-time. Elsewhere, quoted or escaped it is literal.
    assert_eq!(
        args_of(
            "ls a=~/x _b=x:~ c=~:y b:~ c~root 'd=~root' e=\\~root \"f\"=~ g=~x a==~",
            "ls"
        ),
        vec![
            None,
            None,
            None,
            Some("b:~".to_string()),
            Some("c~root".to_string()),
            Some("d=~root".to_string()),
            Some("e=~root".to_string()),
            Some("f=~".to_string()),
            None,
            Some("a==~".to_string()),
        ]
    );
    let a = analyzed("ls a=~/x");
    assert!(
        a.executions[0].args[0].parts.contains(&Part::Tilde(None)),
        "{:?}",
        a.executions[0].args[0].parts
    );
}

#[test]
fn assignment_values_expand_tilde_after_colon() {
    // dash and bash: `~` after `:` in an assignment value is `$HOME`.
    let a = analyzed("P=/x:~/bin ls; Q='a':~ ls; R=a\\:~ ls; S=\"a:\"~ ls; T=~ ls");
    let vals: Vec<Option<String>> = a
        .executions
        .iter()
        .map(|e| e.env.first().and_then(|(_, w)| w.literal()))
        .collect();
    assert_eq!(
        vals,
        vec![
            None,
            None,
            Some("a:~".to_string()),
            Some("a:~".to_string()),
            None
        ]
    );
}

#[test]
fn glued_assignment_and_command_name_fail_closed() {
    // tree-sitter ends the value of `X=a'b'$Y/x` at a bare `$` and glues
    // `Y/x` on as the command name: the shell runs `ls` with X set, the
    // tree ran `Y/x` with `ls` as an argument (a hidden program).
    for cmd in [
        "X=a'b'$Y/x ls b",
        "X='='~$Y/x rm -rf /tmp/q",
        "X=a\"b\"$Y/x ls",
    ] {
        let a = analyze(cmd);
        let hidden =
            a.is_analyzable() && !a.executions.iter().any(|e| e.bin == "ls" || e.bin == "rm");
        assert!(!hidden, "{cmd:?}: {:?}", a.executions);
        if a.is_analyzable() {
            let bins: Vec<&str> = a.executions.iter().map(|e| e.bin.as_str()).collect();
            assert_eq!(bins.len(), 1, "{cmd:?}: {bins:?}");
        }
    }
    // `_$i` is where tree-sitter splits in practice: repaired to `${i}`,
    // so these stay analyzable and exact.
    let a = analyzed("X=$O/m_$i.json cat");
    assert_eq!(a.executions.len(), 1);
    assert_eq!(a.executions[0].bin, "cat");
    assert!(a.executions[0]
        .env
        .first()
        .is_some_and(|(n, w)| n == "X" && w.literal().is_none()));
    let a = analyzed("cat <<< $O/m_$i.json");
    assert_eq!(a.executions[0].literal_args(), Vec::<Option<String>>::new());
    bins_exact("export X=$O/m_$i.json", &[]);
    bins_exact("X=a'b'$-:z ls", &["ls"]);
    // A quoted heredoc body is data: not rewritten.
    let a = analyzed("cat <<'E'\n$O/m_$i.json\nE");
    assert_eq!(
        a.executions[0].stdin.literal(),
        Some("$O/m_$i.json\n"),
        "{:?}",
        a.executions[0].stdin
    );
    // A bare assignment / `export` is not a program `Y/x`.
    for cmd in ["X=a'b'$Y/x", "export X=a'b'$Y/x Z=1"] {
        let a = analyze(cmd);
        assert!(
            !a.is_analyzable() || a.executions.iter().all(|e| e.bin != "x"),
            "{cmd:?}: {:?}",
            a.executions
        );
    }
    // Ordinary assignments / redirects glued to words still parse.
    bins_exact("X=a'b'$Y ls b", &["ls"]);
    bins_exact("X=1 ls>f", &["ls"]);
    bins_exact("ls $O/m_$i.json \"a\"\\!x", &["ls"]);
    bins_exact("ls>/dev/null 2>&1", &["ls"]);
}

#[test]
fn bare_dollar_before_a_glued_name_is_an_expansion() {
    // tree-sitter ends `"b"~$X/x` at an anonymous `$` and glues `X/x` on
    // as the next node: the shell expands `$X`.
    for cmd in ["ls \"b\"~$X/x", "ls 'b'~$X/x", "ls \"b\"~$_y"] {
        assert_eq!(args_of(cmd, "ls"), vec![None], "{cmd:?}");
    }
    // A `$` before a blank, a quote or the end stays literal.
    assert_eq!(args_of("ls a$ b$", "ls"), lits(&["a$", "b$"]));
    // The same split in a redirect target: `i.json` is part of the file
    // name, not an argument of `wc`.
    let a = analyzed("wc -c < $O/m_$i.json");
    let e = &a.executions[0];
    assert_eq!(e.literal_args(), lits(&["-c"]), "{:?}", e.args);
    let t = e.redirects.first().and_then(|r| r.target.clone());
    assert!(t.as_ref().is_some_and(|w| w.literal().is_none()), "{t:?}");
    // (the source repair braces the split name only: `$O/m_${i}.json`)
    assert!(
        t.as_ref().is_some_and(|w| w.raw == "$O/m_${i}.json"),
        "{t:?}"
    );
    // A parsed `$X` is never rewritten.
    let a = analyzed("cat $O/x \"$P\" ${Q}");
    let raws: Vec<&str> = a.executions[0]
        .args
        .iter()
        .map(|w| w.raw.as_str())
        .collect();
    assert_eq!(raws, vec!["$O/x", "\"$P\"", "${Q}"]);
    // A blank still separates the target from a further argument.
    assert_eq!(args_of("wc -c < a$i.json x", "wc"), lits(&["-c", "x"]));
}
