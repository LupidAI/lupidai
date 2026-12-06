//! `secrets::*`: no secret in the facts (R01 §1.4, R23 §5.2).

use serde_json::json;

use super::{bash, call};

/// A deterministic stream of secrets that look like nothing else in a
/// command: `Zq` + 14 letters and digits.
struct Secrets(u64);

impl Secrets {
    fn next(&mut self) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let mut s = String::from("Zq");
        for _ in 0..14 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let i = usize::try_from((self.0 >> 33) % ALPHABET.len() as u64).unwrap_or(0);
            s.push(char::from(ALPHABET[i]));
        }
        s
    }
}

/// Every position a secret is masked in: an option its program's table
/// marks secret, a generic secret option of an unknown program, URI
/// userinfo and query, `NAME=value` with a secret-looking name, a
/// credential header, an env prefix.
const MASKED_POSITIONS: &[&str] = &[
    // programs with an option table
    "mysql -p{S} app",
    "mysql --password={S} app",
    "mysql -u root -p{S} -h db1 app",
    "redis-cli -a {S} ping",
    "redis-cli --pass {S} ping",
    "redis-cli -u redis://default:{S}@cache:6379/0 ping",
    "curl -u admin:{S} https://h.example/",
    "curl --user admin:{S} https://h.example/",
    "curl --oauth2-bearer {S} https://h.example/",
    "curl -H 'Authorization: Bearer {S}' https://h.example/",
    "curl --header 'Cookie: sid={S}' https://h.example/",
    "curl -H 'X-Api-Key: {S}' https://h.example/",
    "curl -b sid={S} https://h.example/",
    "curl --proxy-user p:{S} https://h.example/",
    "curl https://admin:{S}@h.example/path",
    "curl 'https://h.example/path?token={S}'",
    "wget --password={S} https://h.example/f",
    "wget --header='Authorization: Basic {S}' https://h.example/f",
    "http -a admin:{S} GET https://h.example/",
    "docker login -u ci -p {S} registry.example",
    "docker login --password {S} registry.example",
    "helm registry login -u ci --password {S} registry.example",
    "kubectl --token {S} get pods",
    "kubectl --token={S} get pods",
    "kubectl create secret generic s --from-literal=key={S}",
    "aws secretsmanager put-secret-value --secret-id x --secret-string {S}",
    "aws rds modify-db-instance --db-instance-identifier d --master-user-password {S}",
    "psql postgresql://app:{S}@db1/app -c 'select 1'",
    "mongosh mongodb://app:{S}@db1/app --eval 'db.x.find()'",
    "mongosh --password {S} --eval 'db.x.find()'",
    "journalctl --verify-key {S}",
    "git -c http.extraheader='Authorization: Basic {S}' fetch",
    // a program without an option table
    "someclient -p {S}",
    "someclient -a {S} run",
    "someclient --password {S}",
    "someclient --password={S}",
    "someclient --token={S}",
    "someclient --api-key {S}",
    "someclient --client-secret={S}",
    "someclient -H 'Authorization: {S}'",
    "someclient https://user:{S}@host.example/path?sig={S}",
    "someclient PASSWORD={S}",
    "someclient API_KEY={S} run",
    // unlisted options named like a credential, both forms; abbreviations
    // of a listed credential option
    "someclient --auth-key={S}",
    "someclient --client-key {S}",
    "someclient --pw={S}",
    "someclient --license-key={S}",
    "someclient --docker-password {S}",
    "tailscale up --authkey={S}",
    "mysql --passw={S} app",
    "mariadb --passwor={S} app",
    // env prefixes: names only
    "DB_PASSWORD={S} someclient run",
    "PGPASSWORD={S} psql -h db1 -c 'select 1'",
    // remote: the SSM parameters carry the command, and are never recorded
    "aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-0aaa --parameters 'commands=[\"mysql -p{S} app\"]'",
];

#[test]
fn property_no_secret_in_facts() {
    let mut secrets = Secrets(0x5eed_0023);
    let mut checked = 0usize;
    for _round in 0..12 {
        for position in MASKED_POSITIONS {
            let secret = secrets.next();
            let cmd = position.replace("{S}", &secret);
            let described = bash(&cmd);
            assert!(described.requests.len() >= 2, "{position}");
            for r in &described.requests {
                // The audit projection.
                let facts = r.facts.facts.to_string();
                assert!(
                    !facts.contains(&secret),
                    "{position}: {} audit projection has the secret: {facts}",
                    r.action
                );
                // Every Cedar fact that is not the raw text itself.
                let mut c = r.context.value.clone();
                if let Some(m) = c.as_object_mut() {
                    for raw in ["command", "segment", "arguments", "arguments_text"] {
                        m.remove(raw);
                    }
                }
                let c = c.to_string();
                assert!(
                    !c.contains(&secret),
                    "{position}: {} facts have the secret: {c}",
                    r.action
                );
                assert!(!r.action.contains(&secret), "{position}");
                checked += 1;
            }
        }
    }
    assert!(checked > 1000);
}

/// Tool arguments: a secret by name, by descriptor role or by value never
/// reaches `arguments`, `arguments_text` or the audit projection.
#[test]
fn property_no_secret_in_projected_arguments() {
    let mut secrets = Secrets(0x0a11_ce55);
    for _round in 0..40 {
        let secret = secrets.next();
        let token = format!("ghp_{secret}{secret}");
        let arguments = json!({
            "password": secret,
            "apiKey": secret,
            "auth": { "client_secret": secret, "access_token": secret },
            "note": token,
            "name": "report"
        });
        let d = call("some_tool", &arguments);
        let r = &d.requests[0];
        let seen = format!("{}{}", r.context.value, r.facts.facts);
        assert!(!seen.contains(&secret), "{seen}");
        assert_eq!(r.context.value["arguments"]["name"], "report");
        // The hash is over the RAW arguments (HITL grants are bound to it).
        assert_eq!(
            r.context.arguments_hash,
            agentum_policy_model::args::hash_args(&arguments)
        );
    }
}

/// The command arguments of a shell tool never reach the audit
/// projection, also when no single command was accepted: two command
/// arguments, a command that is not a string, an argv array.
#[test]
fn property_no_secret_in_ambiguous_command_arguments() {
    let mut secrets = Secrets(0x00c0_ffee);
    for _round in 0..20 {
        let secret = secrets.next();
        let cmd = format!("mysql -p{secret} app");
        for (tool, arguments) in [
            ("bash", json!({ "command": cmd, "cmd": "ls" })),
            ("bash", json!({ "command": 5, "cmd": cmd })),
            ("bash", json!({ "command": [cmd] })),
            ("bash", json!({ "command": { "text": cmd } })),
            ("Bash", json!({ "command": cmd, "cmd": cmd })),
            (
                "local_shell",
                json!({ "command": ["mysql", format!("-p{secret}"), "app"] }),
            ),
        ] {
            let d = call(tool, &arguments);
            assert!(d.requests.len() >= 2, "{tool} {arguments}");
            for r in &d.requests {
                let facts = r.facts.facts.to_string();
                assert!(
                    !facts.contains(&secret),
                    "{tool} {arguments}: {} audit projection has the secret: {facts}",
                    r.action
                );
            }
        }
    }
}
