use super::*;

const R: &[&str] = &["read"];
const W: &[&str] = &["write"];
const WA: &[&str] = &["write", "admin"];
const A: &[&str] = &["admin"];
const U: &[&str] = &["unknown"];

fn q(s: &str) -> DbFacts {
    run("mysql", &["-e", s])
}

#[test]
fn sql_table() {
    let cases: &[(&str, &[&str], bool)] = &[
        // --- infra must-haves: reads ---
        ("SHOW SLAVE STATUS", R, false),
        ("show slave status\\G", R, false),
        ("SHOW REPLICA STATUS", R, false),
        ("SELECT 1", R, false),
        ("select * from t", R, false),
        ("SELECT * FROM information_schema.tables", R, false),
        ("SELECT @@version", R, false),
        ("SELECT VERSION()", R, false),
        ("SELECT NOW(), CURDATE()", R, false),
        ("select count(*) from t", R, false),
        ("select a, group_concat(b) from t group by a", R, false),
        ("select 1 /* c */", R, false),
        ("-- comment\nselect 1", R, false),
        ("# comment\nselect 1", R, false),
        ("select 'a;b'", R, false),
        ("select 'drop table x'", R, false),
        ("select `drop` from t", R, false),
        ("select 1; select 2", R, false),
        ("SHOW MASTER STATUS", R, false),
        ("SHOW PROCESSLIST", R, false),
        ("SHOW FULL PROCESSLIST", R, false),
        ("SHOW GLOBAL STATUS LIKE 'Threads%'", R, false),
        ("SHOW VARIABLES LIKE 'max%'", R, false),
        ("SHOW DATABASES", R, false),
        ("SHOW TABLES", R, false),
        ("SHOW ENGINE INNODB STATUS", R, false),
        ("SHOW CREATE TABLE t", R, false),
        ("SHOW BINARY LOGS", R, false),
        ("DESCRIBE users", R, false),
        ("DESC users", R, false),
        ("EXPLAIN SELECT 1", R, false),
        ("USE foo", R, false),
        ("select 1\\G", R, false),
        ("SELECT 1\\g", R, false),
        ("SHOW SLAVE STATUS; SELECT 1", R, false),
        ("explain analyze select * from t", R, false),
        ("select 1 -- trailing", R, false),
        ("begin", R, false),
        ("commit", R, false),
        ("start transaction", R, false),
        ("select * from mysql.user", &["read", "sensitive"], false),
        // --- writes / admin ---
        ("DROP DATABASE x", WA, false),
        ("DROP TABLE x", WA, false),
        ("DELETE FROM t", W, false),
        ("UPDATE t SET a = 1", W, false),
        ("INSERT INTO t VALUES (1)", W, false),
        ("REPLACE INTO t VALUES (1)", W, false),
        ("TRUNCATE TABLE t", W, false),
        ("CREATE TABLE t (a int)", WA, false),
        ("ALTER TABLE t ADD COLUMN b int", WA, false),
        ("RENAME TABLE a TO b", WA, false),
        ("GRANT ALL ON *.* TO u", A, false),
        ("SET GLOBAL max_connections = 10", A, false),
        ("SET @@global.x = 1", A, false),
        ("SET NAMES utf8", A, false),
        ("KILL 5", A, false),
        ("KILL QUERY 5", A, false),
        ("FLUSH TABLES", A, false),
        ("FLUSH PRIVILEGES", A, false),
        ("RESET MASTER", A, false),
        ("PURGE BINARY LOGS TO 'x'", A, false),
        ("CHANGE MASTER TO MASTER_HOST='h'", A, false),
        ("CHANGE REPLICATION SOURCE TO SOURCE_HOST='h'", A, false),
        ("STOP SLAVE", A, false),
        ("START SLAVE", A, false),
        ("START REPLICA", A, false),
        ("INSTALL PLUGIN x SONAME 'y.so'", A, false),
        ("UNINSTALL PLUGIN x", A, false),
        ("OPTIMIZE TABLE t", WA, false),
        ("ANALYZE TABLE t", A, false),
        ("LOCK TABLES t WRITE", A, false),
        ("CALL p()", &["write", "unknown"], false),
        ("SELECT 1; DROP TABLE x", &["read", "write", "admin"], false),
        ("/*!50000 DROP TABLE x */", WA, false),
        ("/*!DROP TABLE x*/", WA, false),
        ("/*M!100100 DROP TABLE x */", WA, false),
        ("/* ok */ DROP /* x */ TABLE t", WA, false),
        ("explain analyze delete from t", W, false),
        // --- file / client escapes ---
        ("SELECT * FROM t INTO OUTFILE '/tmp/x'", W, true),
        ("SELECT 1 INTO DUMPFILE '/tmp/x'", W, true),
        (
            "SELECT * FROM t into outfile '/tmp/x' FIELDS TERMINATED BY ','",
            W,
            true,
        ),
        ("system ls", U, true),
        ("system id; select 1", U, true),
        ("\\! ls", U, true),
        ("source /tmp/f.sql", U, true),
        ("\\. /tmp/f.sql", U, true),
        ("tee /tmp/out", W, true),
        ("\\T /tmp/out", W, true),
        ("pager less", U, true),
        ("\\P less", U, true),
        ("edit", U, true),
        ("\\e", U, true),
        ("connect db2 host2", U, true),
        ("\\r db2", U, true),
        (
            "LOAD DATA INFILE '/tmp/x' INTO TABLE t",
            &["write", "unknown"],
            false,
        ),
        (
            "LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE t",
            &["write", "unknown"],
            true,
        ),
        // --- functions ---
        ("SELECT LOAD_FILE('/etc/passwd')", U, false),
        ("SELECT SLEEP(10)", U, false),
        ("SELECT BENCHMARK(1000000, MD5('x'))", U, false),
        ("SELECT GET_LOCK('a', 1)", U, false),
        ("SELECT my_udf(1)", U, false),
        ("select 1 into @x", U, false),
        // --- harmless client commands ---
        ("status", R, false),
        ("\\s", R, false),
        ("help", R, false),
        ("nopager", R, false),
        ("notee", R, false),
        ("charset utf8", R, false),
        ("prompt x> ", R, false),
        ("warnings", R, false),
        // --- unknown ---
        ("frobnicate", U, false),
        ("SELECT FROM", U, false),
        ("SHOW FROBS", U, false),
        ("select 'unterminated", U, false),
    ];
    assert!(cases.len() >= 40);
    let mut fails = Vec::new();
    for (s, want, esc) in cases {
        let f = q(s);
        assert_vocab(&f);
        expect(&f, want, s, &mut fails);
        if f.client_escape != *esc {
            fails.push(format!(
                "{s}: client_escape want {esc} got {}",
                f.client_escape
            ));
        }
    }
    done(fails);
}

#[test]
fn delimiter_handling() {
    let f = q("DELIMITER //\nSELECT 1//\nDELIMITER ;\nSELECT 2;");
    assert_classes(&f, &["read"], "delimiter reads");
    let f = q("DELIMITER //\nSELECT 1; DROP TABLE t//\nDELIMITER ;");
    assert_classes(
        &f,
        &["read", "write", "admin"],
        "drop inside custom delimiter",
    );
    let f = run(
        "mysql",
        &["--delimiter=//", "-e", "select 1// drop table t"],
    );
    assert!(f.classes.contains("write"));
}

#[test]
fn backslash_string_modes_cannot_hide_a_statement() {
    // With NO_BACKSLASH_ESCAPES the first string ends at the backslash.
    let f = q("select '\\'; drop table t; select '");
    assert!(f.classes.contains("write"), "{f:#?}");
}

#[test]
fn credentials_and_connection_options() {
    let f = run(
        "mysql",
        &[
            "-h", "db1", "-P", "3307", "-u", "root", "-pSeCrEt", "-D", "app", "-e", "select 1",
        ],
    );
    assert_classes(&f, &["read"], "conn opts");
    assert!(f.hosts.contains("db1:3307"));
    assert!(f.databases.contains("app"));
    assert!(!json(&f).to_lowercase().contains("secret"));

    let f = run(
        "mysql",
        &[
            "--host=db2",
            "--user=u",
            "--password=SeCrEt",
            "--database=d2",
            "--execute=select 1",
        ],
    );
    assert_classes(&f, &["read"], "long opts");
    assert!(f.hosts.contains("db2"));
    assert!(f.databases.contains("d2"));
    assert!(!json(&f).to_lowercase().contains("secret"));

    let f = run(
        "mysql",
        &["-uroot", "-pSeCrEt", "-hdb3", "-e", "select 1", "mydb"],
    );
    assert!(f.hosts.contains("db3"));
    assert!(f.databases.contains("mydb"));
    assert!(!json(&f).to_lowercase().contains("secret"));

    // -p is attached only: "-p x" leaves x as the database.
    let f = run("mysql", &["-p", "mydb", "-e", "select 1"]);
    assert!(f.databases.contains("mydb"));

    let f = run("mysql", &["-sNe", "select 1"]);
    assert_classes(&f, &["read"], "-sNe");
    let f = run("mysql", &["-S", "/var/run/mysqld.sock", "-e", "select 1"]);
    assert!(f.hosts.contains("unix:/var/run/mysqld.sock"));
    let f = run("mariadb", &["-e", "show databases"]);
    assert_classes(&f, &["read"], "mariadb");
}

#[test]
fn option_files_and_local_exec() {
    let f = run("mysql", &["--defaults-file=/etc/my.cnf", "-e", "select 1"]);
    assert!(f.files_read.contains("/etc/my.cnf"));
    assert_classes(&f, &["read"], "defaults-file");
    let f = run("mysql", &["--tee=/tmp/t", "-e", "select 1"]);
    assert!(f.files_write.contains("/tmp/t"));
    assert!(!f.client_escape);
    let f = run("mysql", &["--pager=less", "-e", "select 1"]);
    assert!(f.client_escape);
    assert!(f.classes.contains("unknown"));
    let f = run("mysql", &["--init-command=drop table t", "-e", "select 1"]);
    assert_classes(&f, &["read", "write", "admin"], "init-command");
}

#[test]
fn ops_statements_files() {
    let f = q("SELECT * FROM t INTO OUTFILE '/tmp/x'");
    assert!(f.files_write.contains("/tmp/x"));
    assert!(f.statements.contains("select"));
    let f = q("LOAD DATA INFILE '/tmp/in' INTO TABLE t");
    assert!(f.files_read.contains("/tmp/in"));
    let f = q("SELECT LOAD_FILE('/etc/passwd')");
    assert!(f.functions.contains("load_file"));
    assert!(f.files_read.contains("/etc/passwd"));
    let f = q("source /tmp/f.sql");
    assert!(f.files_exec.contains("/tmp/f.sql"));
    let f = q("use mydb");
    assert!(f.databases.contains("mydb"));
    let f = q("select sleep(1)");
    assert!(f.functions.contains("sleep"));
}

#[test]
fn stdin_forms() {
    let f = run_stdin("mysql", &["db"], "show databases;\nselect 1;\n");
    assert_classes(&f, &["read"], "reads");
    let f = run_stdin("mysql", &["db"], "select 1;\nsystem id\n");
    assert!(f.client_escape);
    // -e wins over stdin.
    let f = run_stdin("mysql", &["-e", "select 1"], "drop table t;");
    assert_classes(&f, &["read"], "-e beats stdin");
}

#[test]
fn client_command_after_statement_is_flagged() {
    let f = q("SELECT 1; SYSTEM id");
    assert!(f.client_escape, "{f:#?}");
    let f = q("SELECT 1;\nsource /tmp/x.sql");
    assert!(f.client_escape);
    assert!(f.files_exec.contains("/tmp/x.sql"));
}
