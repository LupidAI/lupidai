use super::*;

const R: &[&str] = &["read"];
const W: &[&str] = &["write"];
const WA: &[&str] = &["write", "admin"];
const A: &[&str] = &["admin"];
const U: &[&str] = &["unknown"];

fn sql(q: &str) -> DbFacts {
    run("psql", &["-c", q])
}

#[test]
fn sql_table() {
    let cases: &[(&str, &[&str])] = &[
        // --- infra must-haves: reads ---
        ("select * from pg_stat_replication", R),
        ("show max_connections", R),
        // --- reads ---
        ("select 1", R),
        ("SELECT 1;", R),
        ("SeLeCt 1", R),
        ("select count(*) from users", R),
        ("select now()", R),
        ("select version()", R),
        ("select current_setting('max_connections')", R),
        ("select pg_is_in_recovery()", R),
        ("select pg_size_pretty(pg_database_size(current_database()))", R),
        ("select pg_last_wal_replay_lsn()", R),
        (
            "select pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) from pg_stat_replication",
            R,
        ),
        ("select * from generate_series(1,10)", R),
        ("select a, b from t where c > 1 order by a limit 10", R),
        ("select a, count(*) from t group by a having count(*) > 1", R),
        ("select coalesce(a, 0), greatest(a, b) from t", R),
        ("select extract(epoch from now())", R),
        ("select date_trunc('day', created_at) from t", R),
        ("select to_char(now(), 'YYYY')", R),
        ("select a::int, cast(b as text) from t", R),
        ("select case when a > 1 then 'x' else 'y' end from t", R),
        ("select a from t where b in (select b from u)", R),
        ("select exists(select 1 from t)", R),
        ("select * from a join b on a.id = b.id", R),
        ("select unnest(array[1,2,3])", R),
        ("select json_build_object('a', 1)", R),
        ("select data->>'k' from t", R),
        ("select substring('abc' from 1 for 2)", R),
        ("select lower(a), upper(b) from t", R),
        ("table users", R),
        ("values (1),(2)", R),
        ("(select 1) union (select 2)", R),
        ("select 1 union select 2", R),
        ("with x as (select 1 as a) select * from x", R),
        ("with recursive r(n) as (select 1 union all select n+1 from r where n < 5) select * from r", R),
        ("select 1 -- trailing comment", R),
        ("/* leading */ select 1", R),
        ("select /* inline */ 1", R),
        ("-- only a comment\nselect 1", R),
        ("select 'drop table x'", R),
        ("select 'a;b'", R),
        ("select $$drop table x; delete from y$$", R),
        ("select $tag$ ; drop table x $tag$", R),
        ("select \"drop\" from t", R),
        ("select 1; select 2", R),
        ("select 1;\nselect 2;\n", R),
        ("explain select 1", R),
        ("explain select * from t", R),
        ("explain analyze select 1", R),
        ("explain (analyze, buffers) select * from t", R),
        ("explain insert into t values (1)", R),
        ("begin", R),
        ("commit", R),
        ("rollback", R),
        ("start transaction read only", R),
        ("show all", R),
        ("show server_version", R),
        ("select * from pg_authid", &["read", "sensitive"]),
        ("select usename, passwd from pg_shadow", &["read", "sensitive"]),
        // --- writes / admin ---
        ("DROP TABLE x", WA),
        ("drop table if exists x cascade", WA),
        ("drop database d", WA),
        ("DELETE FROM t", W),
        ("delete from t where a = 1", W),
        ("UPDATE t SET a = 1", W),
        ("insert into t values (1)", W),
        ("insert into t select * from u", W),
        ("truncate t", W),
        ("truncate table t restart identity", W),
        ("merge into t using s on t.id = s.id when matched then delete", W),
        ("create table t(a int)", WA),
        ("create index i on t(a)", WA),
        ("create or replace view v as select 1", WA),
        ("alter table t add column b int", WA),
        ("alter system set work_mem = '1MB'", WA),
        ("comment on table t is 'x'", WA),
        ("refresh materialized view m", WA),
        ("grant all on t to u", A),
        ("revoke all on t from u", A),
        ("vacuum", A),
        ("vacuum full t", A),
        ("analyze t", A),
        ("reindex table t", A),
        ("cluster t", A),
        ("lock table t", A),
        ("set role x", A),
        ("set session authorization x", A),
        ("set statement_timeout = 0", A),
        ("reset all", A),
        ("listen c", A),
        ("notify c", A),
        ("prepare p as select 1", A),
        ("deallocate p", A),
        ("do $$ begin delete from t; end $$", &["write", "unknown"]),
        ("call p()", &["write", "unknown"]),
        ("execute p", &["write", "unknown"]),
        ("copy t from stdin", W),
        ("copy t to stdout", W),
        ("copy (select 1) to stdout", W),
        ("copy t to program 'gzip > /tmp/x'", &["write", "admin", "unknown"]),
        ("copy t from program 'curl x'", &["write", "admin", "unknown"]),
        (
            "with d as (delete from t returning *) select * from d",
            W,
        ),
        ("with i as (insert into t values (1) returning *) select * from i", W),
        ("select * into new_t from old_t", W),
        ("select * from t for update", W),
        ("select * from t for share", W),
        ("explain analyze delete from t", W),
        ("explain (analyze) update t set a = 1", W),
        ("select 1; drop table t", &["read", "write", "admin"]),
        ("select 1; delete from t; select 2", &["read", "write"]),
        ("begin; drop table t; commit", &["read", "write", "admin"]),
        ("/* hide */ drop /* x */ table t", WA),
        ("-- c\ndrop table t", WA),
        // --- unknown ---
        ("select pg_terminate_backend(1)", U),
        ("select pg_cancel_backend(1)", U),
        ("select pg_sleep(1)", U),
        ("select nextval('s')", U),
        ("select setval('s', 1)", U),
        ("select set_config('a', 'b', false)", U),
        ("select * from dblink('x', 'y') as t(a int)", U),
        ("select pg_read_file('/etc/passwd')", U),
        ("select lo_import('/etc/passwd')", U),
        ("select pg_ls_dir('.')", U),
        ("select my_udf(1)", U),
        ("select public.my_udf(1)", U),
        ("select pg_catalog.pg_terminate_backend(1)", U),
        ("select * from my_srf(1)", U),
        ("select 1; select pg_terminate_backend(1)", &["read", "unknown"]),
        ("select * from", U),
        ("selec 1", U),
        ("gibberish here", U),
        ("select 'unterminated", U),
        ("frobnicate x", U),
        ("select * from t where a = (select pg_sleep(1))", U),
        ("select a from t order by pg_sleep(1)", U),
    ];
    assert!(cases.len() >= 60);
    let mut fails = Vec::new();
    for (q, want) in cases {
        let f = sql(q);
        assert_vocab(&f);
        expect(&f, want, q, &mut fails);
    }
    done(fails);
}

#[test]
fn statement_kinds_functions_and_tables() {
    let f = sql("select pg_terminate_backend(pid) from pg_stat_activity");
    assert!(f.functions.contains("pg_terminate_backend"));
    assert!(f.statements.contains("select"));
    assert!(f.collections.contains("pg_stat_activity"));
    let f = sql("select pg_catalog.pg_terminate_backend(1)");
    assert!(f.functions.contains("pg_terminate_backend"));
    let f = sql("drop table public.users");
    assert!(f.statements.contains("drop"));
    assert!(f.collections.contains("public.users"));
    let f = sql("insert into t values (nextval('s'))");
    assert!(f.functions.contains("nextval"));
    let f = sql("select pg_read_file('/etc/passwd')");
    assert!(f.files_read.contains("/etc/passwd"));
}

#[test]
fn copy_program_sets_client_escape() {
    let f = sql("copy t to program 'x'");
    assert!(f.client_escape);
    let f = sql("copy t to stdout");
    assert!(!f.client_escape);
    let f = sql("select 'program'");
    assert!(!f.client_escape);
}

#[test]
fn dynamic_c_is_unknown() {
    let f = run_dyn("psql", &[Some("-c"), None]);
    assert_classes(&f, &["unknown"], "dyn -c");
}

#[test]
fn multiple_c_options_union() {
    let f = run("psql", &["-c", "select 1", "-c", "drop table t"]);
    assert_classes(&f, &["read", "write", "admin"], "two -c");
}

#[test]
fn option_forms() {
    for args in [
        vec!["-c", "select 1"],
        vec!["-csELECT 1"],
        vec!["--command", "select 1"],
        vec!["--command=select 1"],
        vec!["-tAc", "select 1"],
        vec!["-XtAqc", "select 1"],
        vec![
            "-h", "h", "-p", "5432", "-U", "u", "-d", "db", "-c", "select 1",
        ],
        vec!["-hh", "-p5432", "-Uu", "-ddb", "-c", "select 1"],
        vec!["-w", "-c", "select 1", "db"],
        vec!["db", "-c", "select 1"],
        vec!["db", "u", "-c", "select 1"],
        vec!["-c", "select 1", "--", "db"],
    ] {
        let f = run("psql", &args);
        assert_classes(&f, &["read"], &format!("{args:?}"));
        assert!(!f.interactive, "{args:?}");
    }
}

#[test]
fn connection_strings() {
    let f = run(
        "psql",
        &[
            "postgresql://u:pw@H1:5432,h2/app?sslmode=require",
            "-c",
            "select 1",
        ],
    );
    assert!(
        f.hosts.contains("h1:5432") && f.hosts.contains("h2"),
        "{f:?}"
    );
    assert!(f.databases.contains("app"));
    let j = json(&f);
    assert!(!j.contains("pw") && !j.contains("sslmode"), "{j}");

    let f = run(
        "psql",
        &[
            "host=h port=5433 dbname=d user=u password=pw",
            "-c",
            "select 1",
        ],
    );
    assert!(f.hosts.contains("h:5433"));
    assert!(f.databases.contains("d"));
    assert!(!json(&f).contains("pw"));

    let f = run(
        "psql",
        &[
            "-h", "db1", "-p", "5433", "-U", "u", "appdb", "-c", "select 1",
        ],
    );
    assert!(f.hosts.contains("db1:5433"));
    assert!(f.databases.contains("appdb"));

    let f = run("psql", &["--host=db2,db3", "-c", "select 1"]);
    assert!(f.hosts.contains("db2") && f.hosts.contains("db3"));

    let f = run("psql", &["-d", "postgres://u:pw@h/db", "-c", "select 1"]);
    assert!(f.hosts.contains("h"));
    assert!(f.databases.contains("db"));

    let f = run("psql", &["-h", "/var/run/postgresql", "-c", "select 1"]);
    assert!(f.hosts.contains("/var/run/postgresql"));
}

#[test]
fn list_option_is_read() {
    let f = run("psql", &["-l"]);
    assert_classes(&f, &["read"], "-l");
    assert!(f.ops.contains("\\l"));
    assert!(!f.interactive);
    let f = run("psql", &["--list", "-h", "h"]);
    assert_classes(&f, &["read"], "--list");
}

#[test]
fn script_files() {
    let f = run("psql", &["-f", "x.sql"]);
    assert_classes(&f, &["unknown"], "-f");
    assert!(f.files_exec.contains("x.sql"));
    assert!(f.interactive);
    let f = run("psql", &["--file=y.sql", "db"]);
    assert!(f.files_exec.contains("y.sql"));
    let f = run("psql", &["-c", "select 1", "-f", "x.sql"]);
    assert_classes(&f, &["read", "unknown"], "-c and -f");
    assert!(!f.interactive);
}

#[test]
fn output_files() {
    let f = run(
        "psql",
        &["-o", "/tmp/out.txt", "-L", "/tmp/log.txt", "-c", "select 1"],
    );
    assert!(f.files_write.contains("/tmp/out.txt"));
    assert!(f.files_write.contains("/tmp/log.txt"));
    assert_classes(&f, &["read"], "output files only");
    let f = run(
        "psql",
        &["--output=/tmp/o", "--log-file=/tmp/l", "-c", "select 1"],
    );
    assert!(f.files_write.contains("/tmp/o") && f.files_write.contains("/tmp/l"));
}

#[test]
fn stdin_heredoc() {
    let f = run_stdin("psql", &["db"], "select 1;\nselect * from t;\n");
    assert_classes(&f, &["read"], "reads");
    let f = run_stdin("psql", &["db"], "select 1;\ndelete from t;\n");
    assert_classes(&f, &["read", "write"], "mixed");
    let f = run_stdin("psql", &["db"], "\\! id\n");
    assert!(f.client_escape);
    let f = run_stdin("psql", &["-f", "-"], "select 1;");
    assert_classes(&f, &["read"], "-f -");
    let f = run_opaque("psql", &["-f", "-"]);
    assert_classes(&f, &["unknown"], "-f - opaque");
    // -c wins over stdin.
    let f = run_stdin("psql", &["-c", "select 1"], "drop table t;");
    assert_classes(&f, &["read"], "-c beats stdin");
}

#[test]
fn multi_statement_with_comments_and_quotes() {
    let f = sql("select 1; -- c1\n/* c2 */ drop table t; select 'x;y'");
    assert_classes(&f, &["read", "write", "admin"], "mixed");
    let f = sql("select 'a;drop table t'");
    assert_classes(&f, &["read"], "semicolon in string");
    let f = sql("select \"a;b\" from t");
    assert_classes(&f, &["read"], "semicolon in ident");
    let f = sql("do $f$ begin perform 1; perform 2; end $f$; select 1");
    assert_classes(&f, &["read", "write", "unknown"], "dollar body");
}

#[test]
fn backslash_string_modes_cannot_hide_a_statement() {
    // With standard_conforming_strings = off the first string ends later.
    let f = sql("select 'a\\'; drop table t; --'");
    assert!(f.classes.contains("write"), "{f:#?}");
    let f = sql("select E'\\'' ; drop table t");
    assert!(f.classes.contains("write"), "{f:#?}");
}

#[test]
fn case_insensitive_everything() {
    for (q, want) in [
        ("DrOp TaBlE x", WA),
        ("SELECT PG_TERMINATE_BACKEND(1)", U),
        ("select NOW()", R),
        ("sElEcT pg_IS_in_recovery()", R),
        ("ExPlAiN aNaLyZe DeLeTe FrOm t", W),
    ] {
        let f = sql(q);
        assert_classes(&f, want, q);
    }
}

#[test]
fn schemeless_userinfo_never_kept() {
    let f = run("psql", &["u:SeCrEt@h/db", "-c", "select 1"]);
    assert!(!json(&f).to_lowercase().contains("secret"), "{f:#?}");
}

#[test]
fn table_command_forms() {
    let f = sql("table users");
    assert_classes(&f, &["read"], "table");
    assert!(f.collections.contains("users"));
    let f = sql("table public.users");
    assert_classes(&f, &["read"], "table qualified");
}

#[test]
fn sensitive_catalogs() {
    for q in [
        "select * from pg_authid",
        "select rolpassword from pg_catalog.pg_authid",
        "select * from pg_shadow",
    ] {
        let f = sql(q);
        assert_classes(&f, &["read", "sensitive"], q);
    }
}
