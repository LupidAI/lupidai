use serde_json::{json, Value};

use crate::args::*;
use crate::descriptor::{ArgSpec, ArgType, DescriptorSet, Role, RoleSpec, ToolDescriptor};
use crate::mask::{NoSecretDetector, PrefixSecretDetector, SecretDetector, REDACTED};

fn plain(raw: Value) -> Projection {
    project(&raw, None, &NoSecretDetector)
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

#[test]
fn projection_table() {
    // Not a JSON object.
    for raw in [json!("text"), json!([1, 2]), json!(7), json!(true)] {
        let p = plain(raw.clone());
        assert_eq!(p.arguments, json!({}), "{raw}");
        assert!(p.meta.present && p.meta.unparsed, "{raw}");
        assert_eq!(p.text, "");
    }
    // No arguments.
    let p = plain(Value::Null);
    assert_eq!(p.arguments, json!({}));
    assert!(!p.meta.present && !p.meta.unparsed);
    assert_eq!(p.meta.bytes, 0);

    let long = "é".repeat(300); // 600 bytes
    let many: Vec<String> = (0..70).map(|i| format!("v{i:02}")).collect();
    let raw = json!({
        "s": "hello",
        "long": long,
        "i": 42,
        "neg": -7,
        "big": 18446744073709551615u64,
        "f": 1.5,
        "b": true,
        "nil": null,
        "strs": ["b", "a", "b"],
        "ints": [3, 1, 3],
        "mixed": ["x", 2, true, null],
        "empty": [],
        "many": many,
        "objs": [{"a": 1}],
        "nested": [[1]],
        "rec": {"k": "v", "n": 1, "nil": null}
    });
    let p = plain(raw.clone());
    let a = &p.arguments;
    assert_eq!(a["s"], "hello");
    assert_eq!(
        a["long"].as_str().map(str::len),
        Some(512),
        "cut on a char boundary"
    );
    assert_eq!(a["i"], 42);
    assert_eq!(a["neg"], -7);
    assert_eq!(
        a["big"], "18446744073709551615",
        "does not fit i64: a string"
    );
    assert_eq!(a["f"], "1.5", "a float is a string");
    assert_eq!(a["b"], true);
    assert!(a.get("nil").is_none(), "null is left out");
    assert_eq!(a["strs"], json!(["a", "b"]));
    assert_eq!(a["ints"], json!([1, 3]));
    assert_eq!(a["mixed"], json!(["2", "true", "x"]));
    assert_eq!(a["empty"], json!([]));
    let kept = a["many"].as_array().expect("set");
    assert_eq!(kept.len(), 64);
    assert_eq!(kept[0], "v00");
    assert_eq!(kept[63], "v63", "the first 64 in sorted order");
    assert!(a.get("objs").is_none() && a.get("nested").is_none());
    assert_eq!(a["rec"], json!({"k": "v", "n": 1}));

    assert!(p.meta.present && !p.meta.unparsed);
    assert_eq!(strs(&p.meta.truncated), vec!["/long", "/many"]);
    assert_eq!(strs(&p.meta.dropped), vec!["/nested", "/objs"]);
    assert!(p.meta.masked.is_empty() && p.meta.type_mismatch.is_empty());
    // Top-level names, without the null one.
    assert!(p.meta.keys.contains(&"s".to_string()) && p.meta.keys.contains(&"objs".to_string()));
    assert!(!p.meta.keys.contains(&"nil".to_string()));
    assert_eq!(
        p.meta.bytes,
        i64::try_from(serde_json::to_vec(&raw).expect("json").len()).expect("fits")
    );
    // The text is the canonical JSON of the projection, capped.
    assert!(p
        .text
        .starts_with("{\"b\":true,\"big\":\"18446744073709551615\","));
    assert!(p.text.len() <= 4096);
    let small = plain(json!({"z": 1, "a": "x"}));
    assert_eq!(small.text, "{\"a\":\"x\",\"z\":1}");

    // JSON text entry point.
    let (call, parsed) = project_json("{\"a\": 1}", None, &NoSecretDetector);
    assert_eq!(call.projection.arguments, json!({"a": 1}));
    assert_eq!(call.projection.meta.bytes, 8);
    assert_eq!(parsed, Some(json!({"a": 1})));
    assert_eq!(call.hash, hash_args(&json!({"a": 1})));
    let (call, parsed) = project_json("{not json", None, &NoSecretDetector);
    assert!(call.projection.meta.present && call.projection.meta.unparsed && parsed.is_none());
    assert_eq!(call.projection.arguments, json!({}));
    assert!(!call.hash.is_empty());
    let (call, parsed) = project_json("  ", None, &NoSecretDetector);
    assert!(!call.projection.meta.present && call.hash.is_empty() && parsed.is_none());
}

#[test]
fn depth_keys_caps() {
    // The arguments object is level 1; a record at level 5 is left out.
    let p = plain(json!({"a": {"b": {"c": {"d": 1, "e": {"f": 1}}}}}));
    assert_eq!(p.arguments, json!({"a": {"b": {"c": {"d": 1}}}}));
    assert_eq!(strs(&p.meta.dropped), vec!["/a/b/c/e"]);

    // More than 64 keys at one level: the first 64 in byte order.
    let mut obj = serde_json::Map::new();
    for i in 0..70 {
        obj.insert(format!("k{i:02}"), json!(i));
    }
    let p = plain(Value::Object(obj));
    let kept = p.arguments.as_object().expect("object");
    assert_eq!(kept.len(), 64);
    assert!(kept.contains_key("k00") && kept.contains_key("k63") && !kept.contains_key("k64"));
    assert_eq!(p.meta.dropped.len(), 6);
    assert_eq!(p.meta.dropped[0], "/k64");

    // A key that is too long or has a control character.
    let long_key = "k".repeat(129);
    let mut obj = serde_json::Map::new();
    obj.insert(long_key.clone(), json!(1));
    obj.insert("a\u{7}b".to_string(), json!(2));
    obj.insert("ok".to_string(), json!(3));
    obj.insert("sl/ash~".to_string(), json!(4));
    let p = plain(Value::Object(obj));
    assert_eq!(p.arguments, json!({"ok": 3, "sl/ash~": 4}));
    assert_eq!(p.meta.dropped.len(), 2);
    assert!(!p.meta.keys.contains(&long_key));
    // Pointers are RFC 6901.
    let p = plain(json!({"sl/ash~": [[1]]}));
    assert_eq!(strs(&p.meta.dropped), vec!["/sl~1ash~0"]);
}

fn descriptor(args: &[(&str, ArgSpec)], roles: Vec<RoleSpec>) -> ToolDescriptor {
    let mut d = ToolDescriptor::env_shell("t");
    d.id = "test:t".to_string();
    d.args = args
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    d.roles = roles;
    d
}

#[test]
fn mask_by_descriptor_key_and_detector() {
    let mut secret = ArgSpec::of(ArgType::String);
    secret.secret = Some(true);
    let mut not_secret = ArgSpec::of(ArgType::Long);
    not_secret.secret = Some(false);
    let d = descriptor(
        &[
            ("pin", secret),
            ("max_tokens", not_secret),
            ("body", ArgSpec::of(ArgType::String)),
            ("auth", ArgSpec::of(ArgType::Record)),
        ],
        vec![RoleSpec::on("/auth/value", Role::Secret)],
    );
    let raw = json!({
        "pin": "1234",
        "max_tokens": 100,
        "password": "hunter2",
        "api_key": {"id": "x"},
        "body": "Authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz012345",
        "note": "nothing secret",
        "list": ["ok", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
        "auth": {"value": "s3cr3t", "user": "bob"},
        "pem": "-----BEGIN PRIVATE KEY-----\nabc",
        "aws": "AKIAIOSFODNN7EXAMPLE"
    });
    let p = project(&raw, Some(&d), &PrefixSecretDetector);
    let a = &p.arguments;
    assert_eq!(a["pin"], REDACTED, "descriptor: secret = true");
    assert_eq!(
        a["max_tokens"], 100,
        "descriptor: secret = false beats the name"
    );
    assert_eq!(a["password"], REDACTED, "name");
    assert_eq!(
        a["api_key"], REDACTED,
        "name; a record under a secret name is masked whole"
    );
    assert_eq!(a["body"], REDACTED, "detector");
    assert_eq!(a["note"], "nothing secret");
    assert_eq!(a["list"], json!([REDACTED, "ok"]));
    assert_eq!(
        a["auth"],
        json!({"value": REDACTED, "user": "bob"}),
        "secret role"
    );
    assert_eq!(a["pem"], REDACTED);
    assert_eq!(a["aws"], REDACTED);
    let mut masked = p.meta.masked.clone();
    masked.sort();
    assert_eq!(
        strs(&masked),
        vec![
            "/api_key",
            "/auth/value",
            "/aws",
            "/body",
            "/list/1",
            "/password",
            "/pem",
            "/pin"
        ]
    );
    // Nothing secret survives anywhere: not in the record, not in the text.
    let all = format!("{} {}", p.arguments, p.text);
    for secret in [
        "1234",
        "hunter2",
        "sk-abc",
        "ghp_",
        "s3cr3t",
        "PRIVATE KEY",
        "AKIAIOSFODNN7EXAMPLE",
    ] {
        assert!(!all.contains(secret), "{secret}");
    }
    // Without a descriptor a name that looks secret is masked whatever it
    // holds; a name ABOUT a credential (a count, a name) is not.
    let p = project(
        &json!({"access_token": 100, "Token": true, "max_tokens": 100}),
        None,
        &PrefixSecretDetector,
    );
    assert_eq!(
        p.arguments,
        json!({"access_token": REDACTED, "Token": REDACTED, "max_tokens": 100})
    );
    // The schema types an always-masked argument as String.
    let types = d.cedar_args();
    assert_eq!(types["pin"], crate::descriptor::CedarArgType::String);
    assert_eq!(types["max_tokens"], crate::descriptor::CedarArgType::Long);
    // The default detector: prefixes with a minimum length, no regex.
    let det = PrefixSecretDetector;
    for s in [
        "sk-learn",
        "skip",
        "AKIA",
        "ASIAN_MARKETS_AND_MORE_TEXT",
        "xoxb-1",
        "the task-force",
    ] {
        assert!(!det.is_secret(s), "{s}");
    }
    for s in [
        "token=xoxb-123456789012-abcdefghijkl",
        "github_pat_11ABCDEFG0abcdefghijklmnop",
        "key ASIAIOSFODNN7EXAMPLE end",
    ] {
        assert!(det.is_secret(s), "{s}");
    }
}

#[test]
fn type_mismatch_dropped() {
    let mut rec = ArgSpec::of(ArgType::Record);
    rec.properties
        .insert("n".to_string(), ArgSpec::of(ArgType::Long));
    let d = descriptor(
        &[
            ("path", ArgSpec::of(ArgType::String)),
            ("count", ArgSpec::of(ArgType::Long)),
            ("flag", ArgSpec::of(ArgType::Bool)),
            ("tags", ArgSpec::of(ArgType::SetString)),
            ("ids", ArgSpec::of(ArgType::SetLong)),
            ("opts", rec),
            ("temp", ArgSpec::of(ArgType::String)),
            ("labels", ArgSpec::of(ArgType::SetString)),
        ],
        Vec::new(),
    );
    let raw = json!({
        "path": ["not", "a", "string"],
        "count": "7",
        "flag": "yes",
        "tags": "one",
        "ids": ["a"],
        "opts": {"n": "x", "extra": 1},
        "temp": 0.7,
        "labels": [1, 2],
        "undeclared": 5
    });
    let p = project(&raw, Some(&d), &NoSecretDetector);
    // Lossless renderings are kept: a number for a string, scalars for a string set.
    assert_eq!(
        p.arguments,
        json!({"opts": {"extra": 1}, "temp": "0.7", "labels": ["1", "2"], "undeclared": 5})
    );
    let mut mm = p.meta.type_mismatch.clone();
    mm.sort();
    assert_eq!(
        strs(&mm),
        vec!["/count", "/flag", "/ids", "/opts/n", "/path", "/tags"]
    );
    // Well-typed arguments pass untouched.
    let ok = json!({"path": "/x", "count": 7, "flag": false, "tags": ["a"], "ids": [1], "opts": {"n": 2}});
    let p = project(&ok, Some(&d), &NoSecretDetector);
    assert_eq!(p.arguments, ok);
    assert!(p.meta.type_mismatch.is_empty());
    // A built-in descriptor types a real call.
    let write = DescriptorSet::builtin()
        .resolve("Write", None)
        .expect("built-in");
    let p = project(
        &json!({"file_path": ["a"], "content": "x"}),
        Some(write),
        &NoSecretDetector,
    );
    assert_eq!(p.arguments, json!({"content": "x"}));
    assert_eq!(strs(&p.meta.type_mismatch), vec!["/file_path"]);
}

#[derive(serde::Deserialize)]
struct HashCase {
    raw: String,
    canonical: String,
    hash: String,
}

#[derive(serde::Deserialize)]
struct HashFixture {
    cases: Vec<HashCase>,
}

struct Always;
impl SecretDetector for Always {
    fn is_secret(&self, _: &str) -> bool {
        true
    }
}

#[test]
fn hash_is_over_raw() {
    // The fixture `fixtures/arguments_hash.json` is shared with
    // agentum-pdp: `hash_args` there must give the same values.
    let fixture: HashFixture =
        serde_json::from_str(include_str!("../../fixtures/arguments_hash.json")).expect("fixture");
    assert!(fixture.cases.len() >= 5);
    for case in &fixture.cases {
        let raw: Value = serde_json::from_str(&case.raw).expect("raw json");
        assert_eq!(
            crate::hash::canonical_json_string(&raw),
            case.canonical,
            "{}",
            case.raw
        );
        assert_eq!(hash_args(&raw), case.hash, "{}", case.raw);
        // The projection never changes the hash, whatever it cuts or masks.
        let call = project_call(Some(&raw), None, &Always);
        assert_eq!(call.hash, case.hash, "{}", case.raw);
    }
    // null, {} and "absent" are three different things.
    assert_eq!(
        hash_args(&Value::Null),
        "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b"
    );
    assert_eq!(
        hash_args(&json!({})),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    assert_eq!(project_call(None, None, &NoSecretDetector).hash, "");
    // Key order does not matter; values do.
    assert_eq!(
        hash_args(&json!({"a": 1, "b": 2})),
        hash_args(&json!({"b": 2, "a": 1}))
    );
    assert_ne!(hash_args(&json!({"a": 1})), hash_args(&json!({"a": 2})));
    // A long string is cut in the projection but the hash still sees all of it.
    let a = json!({"text": "x".repeat(600)});
    let b = json!({"text": format!("{}y", "x".repeat(599))});
    let (pa, pb) = (
        project_call(Some(&a), None, &NoSecretDetector),
        project_call(Some(&b), None, &NoSecretDetector),
    );
    assert_eq!(pa.projection.arguments, pb.projection.arguments);
    assert_ne!(pa.hash, pb.hash);
}
