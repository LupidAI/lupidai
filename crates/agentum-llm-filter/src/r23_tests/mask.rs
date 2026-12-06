//! `mask::*`: per-program secret masking (R23 §5.2).

use serde_json::{json, Value};

use super::{bash, program};

/// Everything Cedar and the audit trail see of a request that is not the
/// raw command text: the context without `command`, `segment`,
/// `arguments` and `arguments_text`, and the audit projection.
fn visible(cmd: &str) -> String {
    let mut out = String::new();
    for r in &bash(cmd).requests {
        let mut c = r.context.value.clone();
        if let Some(m) = c.as_object_mut() {
            for raw in ["command", "segment", "arguments", "arguments_text"] {
                m.remove(raw);
            }
        }
        out.push_str(&c.to_string());
        out.push_str(&r.facts.facts.to_string());
    }
    out
}

#[test]
fn journalctl_unit_visible() {
    // Before R23 `-u` was in a global secret list and `nginx` was
    // `<redacted>`. journalctl's table says `-u` is the unit.
    let c = program("journalctl -u nginx", "tool:bash:journalctl");
    assert_eq!(c["flag_values"], json!({ "--unit": ["nginx"] }));
    assert_eq!(c["masked_flags"], json!([]));
    assert!(!c.to_string().contains("<redacted>"));
    // The same letter IS a credential for curl.
    let c = program("curl -u admin:hunter2 https://h/", "tool:bash:curl");
    assert_eq!(c["flag_values"]["--user"], json!(["<redacted>"]));
    assert_eq!(c["masked_flags"], json!(["--user"]));
    // psql has no secret option: `-U` and `-h` are visible.
    let c = program("psql -U app -h db1 -c 'select 1'", "tool:bash:psql");
    assert_eq!(c["flag_values"]["--username"], json!(["app"]));
    assert_eq!(c["flag_values"]["--host"], json!(["db1"]));
    assert_eq!(c["masked_flags"], json!([]));
}

#[test]
fn mysql_password_redacted_all_forms() {
    // Every form in which mysql takes a password from the command line:
    // attached to `-p`, or after `--password=`.
    for cmd in [
        "mysql -pS3cr3tPw app",
        "mysql --password=S3cr3tPw app",
        "mysql -u root -pS3cr3tPw -h db1 app",
        "mysql -uroot -pS3cr3tPw",
        "mysql --user=root --password=S3cr3tPw --host db1",
        "mariadb --password=S3cr3tPw",
        "mariadb -pS3cr3tPw app",
    ] {
        let seen = visible(cmd);
        assert!(!seen.contains("S3cr3tPw"), "{cmd}: {seen}");
        let action = if cmd.starts_with("mariadb") {
            "tool:bash:mariadb"
        } else {
            "tool:bash:mysql"
        };
        let c = program(cmd, action);
        assert_eq!(
            c["flag_values"]["--password"],
            json!(["<redacted>"]),
            "{cmd}"
        );
        assert_eq!(c["masked_flags"], json!(["--password"]), "{cmd}");
    }
    // What is not a secret stays visible.
    let c = program("mysql -u root -pS3cr3tPw -h db1 app", "tool:bash:mysql");
    assert_eq!(c["flag_values"]["--user"], json!(["root"]));
    assert_eq!(c["flag_values"]["--host"], json!(["db1"]));
    // `-p` / `--password` WITHOUT an attached value make mysql prompt: the
    // next word is the database, and is recorded as one (the mysql model,
    // R21). Nothing is bound to the option.
    let c = program("mysql -p app", "tool:bash:mysql");
    assert_eq!(c["flag_values"], json!({}));
    assert_eq!(c["args"], json!(["app"]));
    assert_eq!(c["db"]["databases"], json!(["app"]));
    // redis-cli `-a`, and a password inside a URL value.
    for cmd in [
        "redis-cli -a S3cr3tPw ping",
        "redis-cli --pass S3cr3tPw ping",
        "redis-cli -u redis://default:S3cr3tPw@cache:6379/0 ping",
    ] {
        let seen = visible(cmd);
        assert!(!seen.contains("S3cr3tPw"), "{cmd}: {seen}");
    }
}

#[test]
fn curl_header_authorization_only() {
    let cmd = "curl -H 'Authorization: Bearer tok_abcDEF123' -H 'Accept: application/json' \
               --header 'X-Api-Key: k_987' -H 'Cookie: sid=cookie55' https://api.example.com/v1";
    let c = program(cmd, "tool:bash:curl");
    assert_eq!(
        c["flag_values"]["--header"],
        json!([
            "Authorization: <redacted>",
            "Accept: application/json",
            "X-Api-Key: <redacted>",
            "Cookie: <redacted>"
        ])
    );
    assert_eq!(c["masked_flags"], json!(["--header"]));
    let seen = visible(cmd);
    for secret in ["tok_abcDEF123", "k_987", "cookie55"] {
        assert!(!seen.contains(secret), "{secret}: {seen}");
    }
    // A header that carries no credential is not masked.
    let c = program(
        "curl -H 'Accept: application/json' https://api.example.com/v1",
        "tool:bash:curl",
    );
    assert_eq!(
        c["flag_values"]["--header"],
        json!(["Accept: application/json"])
    );
    assert_eq!(c["masked_flags"], json!([]));
}

/// Regression: a program WITHOUT an option table keeps the conservative
/// generic list. The secret never shows in `args`, in `flag_values`, or in
/// the audit projection.
#[test]
fn unknown_program_keeps_generic_list() {
    for cmd in [
        "someclient -p hunter2",
        "someclient -phunter2",
        "someclient --password hunter2",
        "someclient --password=hunter2",
        "someclient --token hunter2 --verbose",
        "someclient --api-key=hunter2",
        "someclient --db-pass=hunter2",
        "someclient -u admin -a hunter2",
        "someclient -H 'Authorization: hunter2'",
        "someclient --header 'X-Token: hunter2'",
        "someclient https://admin:hunter2@host/path",
        "someclient DB_PASSWORD=hunter2",
        "someclient --dsn=postgres://app:hunter2@db/app",
    ] {
        let seen = visible(cmd);
        assert!(!seen.contains("hunter2"), "{cmd}: {seen}");
    }
    let c = program("someclient -p hunter2 x", "tool:bash:someclient");
    assert_eq!(c["args"], json!(["<redacted>", "x"]));
    assert_eq!(c["flag_values"], json!({}));
    assert_eq!(c["masked_flags"], json!(["-p"]));
    let c = program("someclient --password=hunter2", "tool:bash:someclient");
    assert_eq!(c["flag_values"], json!({ "--password": ["<redacted>"] }));
    assert_eq!(c["masked_flags"], json!(["--password"]));
    // An option the table of a KNOWN program does not list falls back to
    // the same list.
    let seen = visible("journalctl --token hunter2 -u nginx");
    assert!(!seen.contains("hunter2"), "{seen}");
    let c: Value = program(
        "journalctl --token hunter2 -u nginx",
        "tool:bash:journalctl",
    );
    assert_eq!(c["args"], json!(["<redacted>"]));
    assert_eq!(c["flag_values"], json!({ "--unit": ["nginx"] }));
}

/// Regression (R23 review): the value of `--k=v` is recorded for an
/// option no table lists, so an unlisted option whose NAME reads as a
/// credential is masked in both forms, as `NAME=value` scrubbing masks
/// `AUTH_KEY=x`; and an abbreviation of a listed credential option
/// (getopt_long / my_getopt accept `--passw`) is masked.
#[test]
fn unlisted_credential_options_masked_both_forms() {
    for cmd in [
        "tailscale up --authkey=tskey-auth-kQ7xyzCNTRL-hunter2",
        "someclient --auth-key=hunter2",
        "someclient --auth-key hunter2",
        "someclient --client-key=hunter2",
        "someclient --pw=hunter2",
        "someclient --pin hunter2",
        "someclient --key=hunter2",
        "someclient --license-key=hunter2",
        "someclient --basic-auth=admin:hunter2",
        "someclient --docker-password hunter2",
        "someclient --docker-password=hunter2",
        "mysql --passw=hunter2 app",
        "mariadb --passwor=hunter2 app",
        "journalctl --auth-key=hunter2 -u nginx",
    ] {
        let seen = visible(cmd);
        assert!(!seen.contains("hunter2"), "{cmd}: {seen}");
    }
    let c = program("someclient --auth-key=hunter2", "tool:bash:someclient");
    assert_eq!(c["flag_values"], json!({ "--auth-key": ["<redacted>"] }));
    assert_eq!(c["masked_flags"], json!(["--auth-key"]));
    let c = program("mysql --passw=hunter2 app", "tool:bash:mysql");
    assert_eq!(c["flag_values"]["--passw"], json!(["<redacted>"]));
    // A harmless unlisted option stays visible; the separate word after
    // an option that only names a key stays in `args`, as before R23.
    let c = program("someclient --namespace=prod", "tool:bash:someclient");
    assert_eq!(c["flag_values"], json!({ "--namespace": ["prod"] }));
    assert_eq!(c["masked_flags"], json!([]));
    let c = program(
        "aws kms generate-data-key --key-id k",
        "tool:bash:aws:kms:generate-data-key",
    );
    assert_eq!(c["masked_flags"], json!([]));
    assert!(c.to_string().contains("\"k\""), "{c}");
}
