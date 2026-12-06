use super::*;

const R: &[&str] = &["read"];
const W: &[&str] = &["write"];
const A: &[&str] = &["admin"];
const U: &[&str] = &["unknown"];

fn meta(c: &str) -> DbFacts {
    run("psql", &["-c", c])
}

/// (command, classes, client_escape)
#[test]
fn meta_table() {
    let cases: &[(&str, &[&str], bool)] = &[
        // --- read ---
        ("\\l", R, false),
        ("\\l+", R, false),
        ("\\list", R, false),
        ("\\d", R, false),
        ("\\d+ users", R, false),
        ("\\dt", R, false),
        ("\\dt+", R, false),
        ("\\dt public.*", R, false),
        ("\\di", R, false),
        ("\\dv", R, false),
        ("\\dm", R, false),
        ("\\ds", R, false),
        ("\\df", R, false),
        ("\\dn", R, false),
        ("\\du", R, false),
        ("\\dg", R, false),
        ("\\dp", R, false),
        ("\\dx", R, false),
        ("\\dE", R, false),
        ("\\db", R, false),
        ("\\dT", R, false),
        ("\\dtS+", R, false),
        ("\\conninfo", R, false),
        ("\\timing", R, false),
        ("\\timing on", R, false),
        ("\\x", R, false),
        ("\\x auto", R, false),
        ("\\encoding", R, false),
        ("\\pset format csv", R, false),
        ("\\pset border 2", R, false),
        ("\\echo hello", R, false),
        ("\\q", R, false),
        ("\\?", R, false),
        ("\\set ON_ERROR_STOP 1", R, false),
        ("\\watch", R, false),
        ("\\gset", R, false),
        ("\\o", R, false),
        ("\\g", R, false),
        ("\\s", R, false),
        ("\\lo_list", R, false),
        ("\\r", R, false),
        ("\\p", R, false),
        ("\\;", R, false),
        // --- escapes ---
        ("\\! ls -la", U, true),
        ("\\!ls", U, true),
        ("\\gexec", U, true),
        ("\\setenv A b", U, true),
        ("\\cd /tmp", U, true),
        ("\\e", U, true),
        ("\\edit f.sql", U, true),
        ("\\ef myfunc", U, true),
        ("\\c otherdb", U, true),
        ("\\connect otherdb", U, true),
        ("\\i f.sql", U, true),
        ("\\ir f.sql", U, true),
        ("\\include f.sql", U, true),
        ("\\g |cat", U, true),
        ("\\g (format=csv) out.csv", U, true),
        ("\\o |cat", U, true),
        ("\\set x :y", U, true),
        ("\\set x `id`", U, true),
        ("\\echo `id`", U, true),
        ("\\pset foo bar", U, false),
        ("\\frobnicate", U, false),
        ("\\lo_frob", U, true),
        ("\\copy t to program 'cat'", &["write", "unknown"], true),
        (
            "\\copy t from program 'curl x'",
            &["write", "unknown"],
            true,
        ),
        ("\\copy t from 'f.csv'", W, true),
        ("\\copy t to '/tmp/x'", W, true),
        ("\\copy (select 1 from u) to '/tmp/y' csv", W, true),
        ("\\copy t from stdin", W, true),
        ("\\copy t to stdout", R, true),
        ("\\o /tmp/out", W, true),
        ("\\out /tmp/out", W, true),
        ("\\g /tmp/out", W, true),
        ("\\s /tmp/hist", W, true),
        ("\\w /tmp/buf", W, true),
        ("\\lo_import '/etc/passwd'", W, true),
        ("\\lo_export 1234 '/tmp/x'", W, true),
        ("\\lo_unlink 1234", W, true),
        ("\\password", A, true),
        ("\\password bob", A, true),
    ];
    assert!(cases.len() >= 20);
    let mut fails = Vec::new();
    for (c, want, esc) in cases {
        let f = meta(c);
        assert_vocab(&f);
        expect(&f, want, c, &mut fails);
        if f.client_escape != *esc {
            fails.push(format!(
                "{c}: client_escape want {esc} got {}",
                f.client_escape
            ));
        }
    }
    done(fails);
}

#[test]
fn meta_files() {
    let f = meta("\\i /tmp/f.sql");
    assert!(f.files_exec.contains("/tmp/f.sql"));
    let f = meta("\\copy t from 'in.csv'");
    assert!(f.files_read.contains("in.csv"));
    let f = meta("\\copy t to 'out.csv'");
    assert!(f.files_write.contains("out.csv"));
    let f = meta("\\o /tmp/out");
    assert!(f.files_write.contains("/tmp/out"));
    let f = meta("\\lo_import '/etc/passwd'");
    assert!(f.files_read.contains("/etc/passwd"));
}

#[test]
fn meta_ops_normalised() {
    let f = meta("\\dt+");
    assert!(f.ops.contains("\\dt"), "{:?}", f.ops);
    let f = meta("\\l");
    assert!(f.ops.contains("\\l"));
}

#[test]
fn meta_connect_records_target_without_credentials() {
    let f = meta("\\c postgres://u:pw@h2/db2");
    assert!(f.hosts.contains("h2"));
    assert!(f.databases.contains("db2"));
    assert!(!json(&f).contains("pw"));
    assert!(f.client_escape);
}

#[test]
fn meta_mixed_with_sql() {
    let f = meta("select 1 \\g");
    assert_classes(&f, &["read"], "select + \\g");
    let f = meta("\\dt \\\\ select 1");
    assert_classes(&f, &["read"], "separator");
    let f = meta("\\dt \\\\ drop table t");
    assert_classes(&f, &["read", "write", "admin"], "separator then drop");
    let f = meta("select 1;\n\\! id");
    assert!(f.client_escape);
    let f = meta("\\dt\\x");
    assert_classes(&f, &["read"], "adjacent metas");
    let f = meta("\\dt\\! id");
    assert!(f.client_escape, "adjacent bang");
}

#[test]
fn meta_in_heredoc_stdin() {
    let f = run_stdin("psql", &["db"], "\\dt\n\\l\nselect 1;\n");
    assert_classes(&f, &["read"], "reads");
    assert!(!f.client_escape);
    let f = run_stdin("psql", &["db"], "\\dt\n\\! id\n");
    assert!(f.client_escape);
    let f = run_stdin("psql", &["db"], "\\copy t to program 'nc h 1'\n");
    assert!(f.client_escape);
}

#[test]
fn quoted_args_do_not_split_meta() {
    // A backslash inside a quoted meta argument does not start a new command.
    let f = meta("\\echo 'a\\!b'");
    assert_classes(&f, &["read"], "quoted backslash");
    assert!(!f.client_escape);
    // The shell command of `\!` is verbatim to end of line.
    let f = meta("\\! echo a\\nb");
    assert!(f.client_escape);
}
