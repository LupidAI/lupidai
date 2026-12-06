use super::*;

const R: &[&str] = &["read"];
const W: &[&str] = &["write"];
const WA: &[&str] = &["write", "admin"];
const A: &[&str] = &["admin"];
const U: &[&str] = &["unknown"];

fn s(code: &str) -> DbFacts {
    run("sqlite3", &["x.db", code])
}

#[test]
fn table() {
    let cases: &[(&str, &[&str], bool)] = &[
        ("select 1", R, false),
        ("select * from t", R, false),
        ("SELECT count(*) FROM t", R, false),
        ("select datetime('now')", R, false),
        ("select sqlite_version()", R, false),
        ("select json_extract(a, '$.x') from t", R, false),
        ("select 1; select 2", R, false),
        ("select 1 -- c", R, false),
        ("/* c */ select 1", R, false),
        ("select 'a;b'", R, false),
        ("explain select 1", R, false),
        ("explain query plan select 1", R, false),
        (".tables", R, false),
        (".schema", R, false),
        (".schema t", R, false),
        (".dump", R, false),
        (".databases", R, false),
        (".headers on", R, false),
        (".mode csv", R, false),
        (".indexes", R, false),
        ("pragma table_info(t)", R, false),
        ("pragma user_version", R, false),
        ("pragma journal_mode", R, false),
        ("pragma foreign_key_list(t)", R, false),
        ("pragma integrity_check", R, false),
        (".shell ls", U, true),
        (".system ls", U, true),
        (".cd /tmp", U, true),
        (".output out.txt", W, true),
        (".once out.txt", W, true),
        (".output", R, false),
        (".import f.csv t", W, true),
        (".import --csv f.csv t", W, true),
        (".load ./ext.so", U, true),
        (".save out.db", W, true),
        (".backup out.db", W, true),
        (".restore in.db", W, true),
        (".read x.sql", U, true),
        (".read |cat x", U, true),
        (".frob", U, false),
        ("drop table t", WA, false),
        ("delete from t", W, false),
        ("update t set a = 1", W, false),
        ("insert into t values (1)", W, false),
        ("create table t (a)", WA, false),
        ("alter table t add column b", WA, false),
        ("vacuum", WA, false),
        ("reindex", WA, false),
        ("pragma journal_mode=wal", A, false),
        ("pragma user_version = 5", A, false),
        ("pragma wal_checkpoint", A, false),
        ("pragma frob", U, false),
        ("attach database 'o.db' as o", WA, true),
        ("vacuum into 'out.db'", WA, true),
        ("select load_extension('x')", U, false),
        ("select readfile('/etc/passwd')", U, false),
        ("select 1; drop table t", &["read", "write", "admin"], false),
        ("select 1;\n.shell id", &["read", "unknown"], true),
        ("garbage here", U, false),
    ];
    assert!(cases.len() >= 15);
    let mut fails = Vec::new();
    for (code, want, esc) in cases {
        let f = s(code);
        assert_vocab(&f);
        expect(&f, want, code, &mut fails);
        if f.client_escape != *esc {
            fails.push(format!(
                "{code}: client_escape want {esc} got {}",
                f.client_escape
            ));
        }
    }
    done(fails);
}

#[test]
fn files_and_db() {
    let f = s(".import f.csv t");
    assert!(f.files_read.contains("f.csv"));
    let f = s(".output out.txt");
    assert!(f.files_write.contains("out.txt"));
    let f = s(".read x.sql");
    assert!(f.files_exec.contains("x.sql"));
    let f = s("vacuum into 'out.db'");
    assert!(f.files_write.contains("out.db"));
    let f = s(".load ./ext.so");
    assert!(f.files_exec.contains("./ext.so"));
    let f = s("select 1");
    assert!(f.databases.contains("x.db"));
    let f = run("sqlite3", &[":memory:", "select 1"]);
    assert!(f.databases.contains(":memory:"));
}

#[test]
fn options() {
    let f = run("sqlite3", &["-readonly", "-json", "x.db", "select 1"]);
    assert_classes(&f, &["read"], "flags");
    let f = run("sqlite3", &["-cmd", ".mode csv", "x.db", "select 1"]);
    assert_classes(&f, &["read"], "-cmd");
    let f = run("sqlite3", &["-cmd", ".shell id", "x.db", "select 1"]);
    assert!(f.client_escape);
    let f = run("sqlite3", &["-init", "init.sql", "x.db", "select 1"]);
    assert!(f.files_exec.contains("init.sql"));
    assert!(f.classes.contains("unknown"));
    let f = run("sqlite3", &["x.db", "select 1", "select 2"]);
    assert_classes(&f, &["read"], "multiple sql args");
    let f = run("sqlite3", &["x.db", ".tables", "drop table t"]);
    assert_classes(&f, &["read", "write", "admin"], "mixed args");
}

#[test]
fn stdin_forms() {
    let f = run_stdin("sqlite3", &["x.db"], ".tables\nselect 1;\n");
    assert_classes(&f, &["read"], "reads");
    let f = run_stdin("sqlite3", &["x.db"], ".shell id\n");
    assert!(f.client_escape);
    let f = run_stdin(
        "sqlite3",
        &["x.db"],
        "select 1;\n.output /tmp/x\nselect 2;\n",
    );
    assert_classes(&f, &["read", "write"], "output redirect");
    // SQL on the command line wins over stdin.
    let f = run_stdin("sqlite3", &["x.db", "select 1"], "drop table t;");
    assert_classes(&f, &["read"], "arg beats stdin");
}
