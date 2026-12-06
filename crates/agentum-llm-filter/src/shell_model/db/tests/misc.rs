use super::*;

#[test]
fn is_db_client_list() {
    for b in [
        "mongosh",
        "mongo",
        "redis-cli",
        "valkey-cli",
        "keydb-cli",
        "psql",
        "mysql",
        "mariadb",
        "sqlite3",
        "/usr/bin/psql",
        "/opt/x/bin/mongosh",
        "PSQL",
        "psql.exe",
    ] {
        assert!(is_db_client(b), "{b}");
    }
    for b in ["cat", "mysqldump", "pg_dump", "redis-server", "mongod", ""] {
        assert!(!is_db_client(b), "{b}");
    }
}

#[test]
fn bin_path_is_stripped() {
    let f = run("/usr/local/bin/psql", &["-c", "select 1"]);
    assert_eq!(f.engine, "postgres");
    assert_classes(&f, &["read"], "path bin");
}

#[test]
fn non_client_is_unknown() {
    let f = run("cat", &["x"]);
    assert_classes(&f, &["unknown"], "non client");
    assert!(f.engine.is_empty());
}

#[test]
fn engine_names() {
    assert_eq!(run("mongosh", &["--eval", "db.stats()"]).engine, "mongodb");
    assert_eq!(run("mongo", &["--eval", "db.stats()"]).engine, "mongodb");
    assert_eq!(run("redis-cli", &["ping"]).engine, "redis");
    assert_eq!(run("valkey-cli", &["ping"]).engine, "redis");
    assert_eq!(run("keydb-cli", &["ping"]).engine, "redis");
    assert_eq!(run("psql", &["-c", "select 1"]).engine, "postgres");
    assert_eq!(run("mysql", &["-e", "select 1"]).engine, "mysql");
    assert_eq!(run("mariadb", &["-e", "select 1"]).engine, "mysql");
    assert_eq!(run("sqlite3", &["x.db", "select 1"]).engine, "sqlite");
}

#[test]
fn no_code_is_interactive() {
    for (bin, args) in [
        ("mongosh", vec![]),
        ("mongosh", vec!["mongodb://h/db"]),
        ("redis-cli", vec![]),
        ("redis-cli", vec!["-h", "h"]),
        ("psql", vec![]),
        ("psql", vec!["-h", "h", "-U", "u", "db"]),
        ("mysql", vec![]),
        ("mysql", vec!["-h", "h", "-u", "root", "db"]),
        ("sqlite3", vec![]),
        ("sqlite3", vec!["x.db"]),
    ] {
        let f = run(bin, &args);
        assert!(f.interactive, "{bin} {args:?}");
        assert_classes(&f, &["unknown"], bin);
    }
}

#[test]
fn opaque_stdin_is_interactive_unknown() {
    for (bin, args) in [
        ("mongosh", vec!["mongodb://h/db"]),
        ("redis-cli", vec!["-h", "h"]),
        ("psql", vec!["db"]),
        ("mysql", vec!["db"]),
        ("sqlite3", vec!["x.db"]),
    ] {
        let f = run_opaque(bin, &args);
        assert!(f.interactive, "{bin}");
        assert_classes(&f, &["unknown"], bin);
    }
}

#[test]
fn literal_stdin_is_classified_not_interactive() {
    let f = run_stdin("psql", &["db"], "select 1;\n");
    assert!(!f.interactive);
    assert_classes(&f, &["read"], "psql stdin");
    let f = run_stdin("mysql", &["db"], "show databases;\n");
    assert!(!f.interactive);
    assert_classes(&f, &["read"], "mysql stdin");
    let f = run_stdin("sqlite3", &["x.db"], ".tables\nselect 1;\n");
    assert!(!f.interactive);
    assert_classes(&f, &["read"], "sqlite stdin");
    let f = run_stdin("redis-cli", &[], "INFO\nPING\n");
    assert!(!f.interactive);
    assert_classes(&f, &["read"], "redis stdin");
    let f = run_stdin("mongosh", &["mongodb://h/db"], "db.stats()\n");
    assert!(!f.interactive);
    assert_classes(&f, &["read"], "mongo stdin");
}

#[test]
fn dynamic_code_is_unknown() {
    let cases: Vec<(&str, Vec<Option<&str>>)> = vec![
        ("psql", vec![Some("-c"), None]),
        ("psql", vec![Some("-c")]),
        ("mysql", vec![Some("-e"), None]),
        ("mongosh", vec![Some("--eval"), None]),
        ("sqlite3", vec![Some("x.db"), None]),
        ("redis-cli", vec![None]),
        ("redis-cli", vec![Some("config"), None]),
        ("redis-cli", vec![Some("-h"), Some("h"), None, Some("x")]),
    ];
    for (bin, args) in cases {
        let f = run_dyn(bin, &args);
        assert!(f.classes.contains("unknown"), "{bin} {args:?}: {f:#?}");
    }
}

#[test]
fn dynamic_host_and_target_do_not_poison_code() {
    let f = run_dyn("psql", &[Some("-h"), None, Some("-c"), Some("select 1")]);
    assert_classes(&f, &["read"], "dyn host");
    // A target with a literal start cannot be an option.
    let f = run_words("psql", &[Err("postgresql://"), Ok("-c"), Ok("select 1")]);
    assert_classes(&f, &["read"], "dyn dsn");
    let f = run_words(
        "mongosh",
        &[Err("mongodb://"), Ok("--eval"), Ok("db.serverStatus()")],
    );
    assert_classes(&f, &["read"], "dyn mongo uri");
    // Nor can a run-time word after `--`.
    let f = run_dyn("psql", &[Some("-c"), Some("select 1"), Some("--"), None]);
    assert_classes(&f, &["read"], "dyn dsn after --");
    let f = run_dyn("mysql", &[Some("-h"), None, Some("-e"), Some("select 1")]);
    assert_classes(&f, &["read"], "dyn mysql host");
    let f = run_dyn("redis-cli", &[Some("-h"), None, Some("ping")]);
    assert_classes(&f, &["read"], "dyn redis host");
}

/// R21: an option word that is not fully literal is still an option to
/// the program; a word that starts at run time where options are read may
/// be one.
#[test]
fn run_time_option_words_are_not_read_only() {
    let read = [Ok("-h"), Ok("db1"), Ok("-c"), Ok("select 1")];
    let with = |extra: &[Result<&'static str, &'static str>]| {
        let mut v = read.to_vec();
        v.extend_from_slice(extra);
        v
    };
    assert_classes(&run_words("psql", &read), &["read"], "baseline");
    for extra in [
        // `"--command=DROP TABLE users$Z"`, `"-cDROP TABLE users$Z"`.
        vec![Err("--command=DROP TABLE users")],
        vec![Err("-cDROP TABLE users")],
        vec![Err("--file=/tmp/x")],
        // `"$X"` may be `-cDROP …`.
        vec![Err("")],
    ] {
        let f = run_words("psql", &with(&extra));
        assert!(f.classes.contains("unknown"), "psql {extra:?}: {f:#?}");
        assert!(f.ambiguous_options.is_empty(), "psql {extra:?}");
    }
    // The option name itself ends at run time.
    for (extra, name) in [
        (Err("--comm"), "--comm"),
        (Err("-"), "-"),
        (Err("-q"), "-q"),
    ] {
        let f = run_words("psql", &with(&[extra]));
        assert!(f.classes.contains("unknown"), "psql {extra:?}");
        assert!(f.ambiguous_options.contains(name), "psql {extra:?}: {f:#?}");
    }
    // `"-h$H"` is the host option with a run-time value, nothing more.
    let f = run_words("psql", &[Err("-h"), Ok("-c"), Ok("select 1")]);
    assert_classes(&f, &["read"], "psql -h$H");
    assert!(f.hosts.contains("*"));
    for (bin, args) in [
        (
            "mysql",
            vec![Ok("-e"), Ok("select 1"), Err("--execute=DROP TABLE users")],
        ),
        (
            "mysql",
            vec![Ok("-e"), Ok("select 1"), Err("--init_command=DROP")],
        ),
        ("mysql", vec![Ok("-e"), Ok("select 1"), Err("-eDROP")]),
        ("mysql", vec![Ok("-e"), Ok("select 1"), Err("")]),
        (
            "mongosh",
            vec![
                Ok("--eval"),
                Ok("db.x.find()"),
                Err("--eval=db.dropDatabase()"),
            ],
        ),
        (
            "mongosh",
            vec![Ok("--eval"), Ok("db.x.find()"), Err("--ev")],
        ),
        ("mongosh", vec![Ok("--eval"), Ok("db.x.find()"), Err("-f")]),
        ("mongosh", vec![Ok("--eval"), Ok("db.x.find()"), Err("")]),
        // yargs: `"$H"` after a value option is an option when it starts
        // with `-`.
        (
            "mongosh",
            vec![Ok("--host"), Err(""), Ok("--eval"), Ok("db.x.find()")],
        ),
        ("sqlite3", vec![Ok("x.db"), Ok("select 1"), Err("-cmd")]),
        ("sqlite3", vec![Err(""), Ok("x.db"), Ok("select 1")]),
    ] {
        let f = run_words(bin, &args);
        assert!(f.classes.contains("unknown"), "{bin} {args:?}: {f:#?}");
    }
}

/// R21: a word taken as an option's value but spelled like an option —
/// a wrong arity in the tables would hide an option the model reads.
#[test]
fn option_spelled_values_are_ambiguous() {
    // getopt takes the next word whatever it is: reported, never trusted.
    let f = run("psql", &["-c", "select 1", "-U", "--command=DROP TABLE x"]);
    assert!(f.classes.contains("unknown"), "{f:#?}");
    assert!(f.ambiguous_options.contains("-U"), "{f:#?}");
    let f = run("mysql", &["-e", "select 1", "--user", "-eDROP TABLE x"]);
    assert!(f.ambiguous_options.contains("--user"), "{f:#?}");
    // SQL that merely starts with a dash is not an option spelling.
    let f = run("psql", &["-c", "-- a comment\nselect 1"]);
    assert!(f.ambiguous_options.is_empty(), "{f:#?}");
    assert_classes(&f, &["read"], "sql comment");
}

/// R21: mongosh (yargs) never takes a `-…` word as an option's value, and
/// its boolean switches take none at all.
#[test]
fn mongosh_option_arity() {
    // `--oidcTrustedEndpoint` is a switch: the second `--eval` is read.
    for switch in [
        "--oidcTrustedEndpoint",
        "--oidcNoNonce",
        "--redactInfo",
        "--quiet",
    ] {
        let f = run(
            "mongosh",
            &[
                "--eval",
                "db.x.find()",
                switch,
                "--eval",
                "db.dropDatabase()",
            ],
        );
        assert_ne!(cls(&f), ["read"], "{switch}: {f:#?}");
        assert!(f.classes.contains("write"), "{switch}: {f:#?}");
        // … and a word after it is the address or a script, never skipped.
        let f = run("mongosh", &["--eval", "db.x.find()", switch, "evil.js"]);
        assert!(f.files_exec.contains("evil.js"), "{switch}: {f:#?}");
        assert!(f.classes.contains("unknown"), "{switch}");
    }
    // A value option followed by an option has no value.
    let f = run(
        "mongosh",
        &[
            "--eval",
            "db.x.find()",
            "--host",
            "--eval",
            "db.dropDatabase()",
        ],
    );
    assert!(f.classes.contains("write"), "{f:#?}");
    let f = run(
        "mongosh",
        &["--host", "m1", "--port", "27018", "--eval", "db.x.find()"],
    );
    assert_classes(&f, &["read"], "plain");
    assert!(!f.hosts.is_empty(), "{:?}", f.hosts);
}

#[test]
fn classes_always_in_vocab() {
    let all: Vec<(&str, Vec<&str>)> = vec![
        ("mongosh", vec!["--eval", "var x = 1"]),
        ("mongosh", vec!["--eval", "db.a.drop()"]),
        ("redis-cli", vec!["acl", "list"]),
        ("redis-cli", vec!["monitor"]),
        ("psql", vec!["-c", "select * from pg_authid"]),
        ("psql", vec!["-c", "\\! id"]),
        ("mysql", vec!["-e", "system id"]),
        ("sqlite3", vec!["x", ".shell id"]),
    ];
    for (bin, args) in all {
        assert_vocab(&run(bin, &args));
    }
}

#[test]
fn credentials_never_in_facts() {
    let cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "mongosh",
            vec![
                "mongodb://admin:SeCrEt@h1:27017,h2/db?replicaSet=x",
                "--eval",
                "db.stats()",
            ],
        ),
        (
            "mongosh",
            vec![
                "--host",
                "h",
                "-u",
                "admin",
                "-p",
                "SeCrEt",
                "--eval",
                "db.stats()",
            ],
        ),
        (
            "mongosh",
            vec![
                "--username=admin",
                "--password=SeCrEt",
                "--eval",
                "db.stats()",
            ],
        ),
        (
            "mongosh",
            vec!["admin:SeCrEt@h1:27017/db", "--eval", "db.stats()"],
        ),
        (
            "mongosh",
            vec!["--eval", "db.getSiblingDB('x').auth('u','SeCrEt')", "h"],
        ),
        ("redis-cli", vec!["-a", "SeCrEt", "ping"]),
        ("redis-cli", vec!["--pass", "SeCrEt", "--user", "u", "ping"]),
        ("redis-cli", vec!["-u", "redis://u:SeCrEt@h:6380/2", "ping"]),
        ("redis-cli", vec!["-h", "h", "auth", "SeCrEt"]),
        (
            "psql",
            vec!["postgresql://u:SeCrEt@h:5432/db", "-c", "select 1"],
        ),
        (
            "psql",
            vec!["host=h dbname=d user=u password=SeCrEt", "-c", "select 1"],
        ),
        (
            "psql",
            vec![
                "-d",
                "postgres://u:SeCrEt@h/db?sslmode=require",
                "-c",
                "select 1",
            ],
        ),
        ("psql", vec!["-U", "SeCrEt", "-c", "select 1"]),
        ("mysql", vec!["-uroot", "-pSeCrEt", "-e", "select 1"]),
        ("mysql", vec!["--password=SeCrEt", "-e", "select 1"]),
        ("mysql", vec!["-u", "SeCrEt", "-e", "select 1"]),
        ("mariadb", vec!["-psecret", "-e", "select 1"]),
    ];
    for (bin, args) in cases {
        let f = run(bin, &args);
        let j = json(&f).to_lowercase();
        assert!(
            !j.contains("secret"),
            "{bin} {args:?} leaked a secret: {f:#?}"
        );
    }
}

#[test]
fn facts_serialise() {
    let f = run("psql", &["-c", "select 1"]);
    // Serialize derive must exist; only compile-time check of the bound.
    fn assert_ser<T: serde::Serialize>(_: &T) {}
    assert_ser(&f);
}

#[test]
fn never_panics_on_garbage() {
    let garbage = [
        "",
        "\\",
        "'",
        "\"",
        "`",
        "$$",
        "$a$",
        "/*",
        "--",
        "(((((",
        ")))))",
        "{",
        "[",
        "\u{0}",
        "é\u{301}",
        "\\\\\\\\",
        ";;;;",
        "/*!",
        "/*!50000",
        "DELIMITER",
        "DELIMITER //",
        ".",
        "\n\n\n",
        "select '",
        "select $x$",
        "\\copy",
        "\\c",
        "\\g (",
    ];
    for bin in [
        "mongosh",
        "redis-cli",
        "psql",
        "mysql",
        "sqlite3",
        "mongo",
        "mariadb",
    ] {
        for g in garbage {
            let _ = run_stdin(bin, &[], g);
            let _ = run(bin, &[g]);
            let _ = run(bin, &["-c", g]);
            let _ = run(bin, &["-e", g]);
            let _ = run(bin, &["--eval", g]);
        }
    }
}

#[test]
fn deep_nesting_does_not_overflow() {
    let deep = format!("db.a.find({}1{})", "[".repeat(5000), "]".repeat(5000));
    let f = run("mongosh", &["--eval", &deep]);
    assert!(f.classes.contains("unknown"));
    let deep_sql = format!("select {}1{}", "(".repeat(5000), ")".repeat(5000));
    let f = run("psql", &["-c", &deep_sql]);
    assert!(f.classes.contains("unknown"));
}

/// Deterministic pseudo-random token soup through every client: nothing may
/// panic or recurse without bound, and the invariants must hold.
#[test]
fn fuzz_token_soup_keeps_invariants() {
    const TOKENS: &[&str] = &[
        "select",
        "drop",
        "table",
        "from",
        "where",
        "(",
        ")",
        "'",
        "\"",
        "`",
        ";",
        "\\",
        "\\!",
        "\\g",
        "\\G",
        "/*",
        "*/",
        "--",
        "#",
        "$$",
        "$a$",
        ".",
        ".shell",
        "system",
        "delimiter",
        "//",
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        "db",
        "rs",
        "sh",
        "db.a.find()",
        "use",
        "show",
        "INTO",
        "OUTFILE",
        "pg_sleep(1)",
        "1",
        "x",
        " ",
        "\n",
        "e'",
        "E'",
        "/*!",
        "50000",
        "FLUSHALL",
        "config",
        "get",
        "\\copy",
        "to",
        "program",
        "-- c\n",
        "' ",
        "\u{e9}",
    ];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..400 {
        let n = (next() % 14) as usize + 1;
        let mut s = String::new();
        for _ in 0..n {
            s.push_str(TOKENS[(next() as usize) % TOKENS.len()]);
        }
        for (bin, flag) in [
            ("psql", "-c"),
            ("mysql", "-e"),
            ("sqlite3", ""),
            ("mongosh", "--eval"),
            ("redis-cli", ""),
        ] {
            let f = if flag.is_empty() {
                run_stdin(bin, &[], &s)
            } else {
                run(bin, &[flag, &s])
            };
            assert_vocab(&f);
        }
    }
}
