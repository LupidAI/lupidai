use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::action::Family;
use crate::context::*;
use crate::descriptor::DescriptorSet;
use crate::facet::{conformance_errors, Ty};
use crate::hash::digest64;

fn has_null(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.iter().any(has_null),
        Value::Object(m) => m.values().any(has_null),
        _ => false,
    }
}

#[test]
fn defaults_are_complete() {
    let meta = CallMeta::default();
    for plane in Plane::ALL {
        for family in Family::ALL {
            let built = Ctx::new(*plane, *family, &meta).finish();
            let errors = conformance_errors(&built.value, CONTEXT_FIELDS);
            assert!(errors.is_empty(), "{plane:?}/{family:?}: {errors:?}");
            assert!(!has_null(&built.value), "{plane:?}/{family:?}");
            let obj = built.value.as_object().expect("an object");
            for field in CONTEXT_FIELDS.iter().filter(|f| f.required) {
                assert!(obj.contains_key(field.name), "{}", field.name);
                // Every record carries every one of its facts too.
                if let Ty::Record(inner) = &field.ty {
                    for f in inner.iter().filter(|f| f.required) {
                        assert!(
                            obj[field.name].get(f.name).is_some(),
                            "{}.{}",
                            field.name,
                            f.name
                        );
                    }
                }
            }
            assert!(!obj.contains_key("user"), "user is optional");
            assert_eq!(obj["v"], 3);
            assert_eq!(obj["plane"], plane.as_str());
            assert_eq!(obj["family"], family.context_name());
        }
    }
    // An MCP tool call is a tool call to the context.
    let v = Ctx::new(Plane::Endpoint, Family::McpTool, &meta)
        .finish()
        .value;
    assert_eq!(v["family"], "tool");
    assert_eq!(v["kind"], "base");
    // No key is declared twice, and no declared key is a reserved name.
    for (i, f) in CONTEXT_FIELDS.iter().enumerate() {
        assert!(
            !CONTEXT_FIELDS[..i].iter().any(|g| g.name == f.name),
            "{}",
            f.name
        );
        assert!(!RESERVED_NAMES.contains(&f.name), "{}", f.name);
    }
}

/// The complete v2 skeleton (`shell_model/context.rs` before R23), for a
/// tool `""` and a command `""`.
fn v2_skeleton(kind: &str) -> Value {
    json!({
        "tool": "",
        "kind": kind,
        "bin": "",
        "verb": "",
        "subverb": "",
        "origin": "top",
        "depth": 0,
        "cwd": "",
        "via": [],
        "remote": {
            "via": "", "targets": [], "document": "", "user": "", "interactive": false,
            "parameters": []
        },
        "flags": [],
        "args": [],
        "dynamic_args": false,
        "env": [],
        "stdin": "inherit",
        "files": {
            "read": [], "write": [], "delete": [], "exec": [],
            "touched": [], "ancestors": [], "basenames": [], "exts": [],
            "recursive_roots": [], "sensitive": [], "dynamic": false,
            "dynamic_roots": [], "write_count": 0, "write_ancestors": [],
            "joined": "", "write_joined": ""
        },
        "net": {
            "hosts": [], "schemes": [], "methods": [], "ports": [],
            "paths": [], "headers": [], "sends_data": false, "uploads": false,
            "insecure": false, "redirected": false, "dynamic_host": false, "auth": false,
            "config_file": false, "query_data": false, "sends_file": false,
            "read_query": false, "api": "", "dynamic_path": false
        },
        "kube": {
            "context": "", "namespace": "", "all_namespaces": false, "resources": [],
            "names": [], "subverb": "", "output": "", "credential_override": false,
            "file_input": false, "raw": false, "writes_local": false, "kubeconfig": ""
        },
        "aws": {
            "service": "", "operation": "", "profile": "", "region": "", "endpoint_override": false,
            "read_only": false, "input_file": false, "secret_access": false
        },
        "db": {
            "engine": "", "ops": [], "classes": [], "databases": [],
            "collections": [], "hosts": [], "statements": [],
            "functions": [], "interactive": false
        },
        "code": {"lang": "", "inline": false, "script": "", "module": "", "features": []},
        "mcp": {"server": "", "tool": "", "transport": "", "host": "", "path": ""},
        "opts": {},
        "floor": [],
        "reasons": [],
        "segment": "",
        "command": ""
    })
}

/// Is every key of `sub` in `sup` with an equal value (records compared
/// key by key, so `sup` may have more)?
fn sub_object(sub: &Value, sup: &Value, path: &str, out: &mut Vec<String>) {
    match (sub, sup) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                match b.get(k) {
                    Some(w) => sub_object(v, w, &format!("{path}.{k}"), out),
                    None => out.push(format!("{path}.{k}: missing")),
                }
            }
        }
        _ => {
            if sub != sup {
                out.push(format!("{path}: {sub} != {sup}"));
            }
        }
    }
}

#[test]
fn v2_keys_byte_identical() {
    let meta = CallMeta::default();
    for (family, kind) in [
        (Family::Tool, "base"),
        (Family::Program, "exec"),
        (Family::Unanalyzable, "unanalyzable"),
    ] {
        let v3 = Ctx::new(Plane::Endpoint, family, &meta).finish().value;
        let mut diffs = Vec::new();
        sub_object(&v2_skeleton(kind), &v3, "context", &mut diffs);
        assert!(diffs.is_empty(), "{family:?}: {diffs:?}");
        // The serialised form of each shared key is the same bytes.
        for (k, v) in v2_skeleton(kind).as_object().expect("object") {
            if !v.is_object() {
                assert_eq!(v.to_string(), v3[k].to_string(), "{k}");
            }
        }
    }
    // Only these keys are new at the top level in v3.
    let v3 = Ctx::new(Plane::Endpoint, Family::Tool, &meta)
        .finish()
        .value;
    let v2 = v2_skeleton("base");
    let mut new_keys: Vec<&str> = v3
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .filter(|k| *k != "v" && v2.get(*k).is_none())
        .collect();
    new_keys.sort_unstable();
    assert_eq!(
        new_keys,
        vec![
            "arguments",
            "arguments_hash",
            "arguments_meta",
            "arguments_text",
            "descriptor",
            "family",
            "flag_values",
            "http",
            "masked_flags",
            "mcp_method",
            "mcp_server_name",
            "mcp_server_url",
            "path",
            "plane",
            "session_active",
            "session_id",
            "truncated",
            "trust_level",
            "upstream_url",
            "user_id"
        ]
    );
}

#[test]
fn digest_stable_and_segment_independent() {
    // SHA-256("abc") starts ba7816bf 8f01cfea: the digest is its first
    // eight bytes, on every platform and in every release.
    assert_eq!(digest64(b"abc"), 0xba78_16bf_8f01_cfea);

    let meta = CallMeta::default();
    let build = |segment: &str, arg: &str| {
        let mut c = Ctx::new(Plane::Endpoint, Family::Program, &meta);
        c.bin = "kubectl".to_string();
        c.args = vec![arg.to_string()];
        c.segment = segment.to_string();
        c.finish()
    };
    let a = build("kubectl get pods", "pods");
    let b = build("kubectl   get   pods  # same", "pods");
    let c = build("kubectl get pods", "secrets");
    assert_eq!(a.digest, build("kubectl get pods", "pods").digest, "stable");
    assert_eq!(a.digest, b.digest, "segment is not part of the digest");
    assert_ne!(a.value["segment"], b.value["segment"]);
    assert_ne!(a.digest, c.digest, "facts are part of the digest");

    // Arguments are part of the digest: two calls of one tool with
    // different arguments must never share a cached decision.
    let ds = DescriptorSet::builtin();
    let dir = McpDirectory::empty();
    let call = |url: &str| {
        from_untrusted(
            Plane::Sdk,
            "tool:WebFetch",
            json!({"arguments": {"url": url}}),
            ds,
            dir,
        )
    };
    assert_ne!(
        call("https://a.example").digest,
        call("https://evil.example").digest
    );
    assert_eq!(
        call("https://a.example").digest,
        call("https://a.example").digest
    );
    // The plane and the family are part of it too.
    let d = |p: Plane, f: Family| Ctx::new(p, f, &meta).finish().digest;
    assert_ne!(d(Plane::Gateway, Family::Http), d(Plane::Sdk, Family::Http));
    assert_ne!(
        d(Plane::Gateway, Family::Http),
        d(Plane::Gateway, Family::Ws)
    );
}

#[test]
fn digest_is_independent_of_key_order() {
    // serde_json maps are key-sorted only while no dependency turns on
    // `preserve_order` (cedar-policy does), so the digest sorts for itself.
    let built = Ctx::new(Plane::Gateway, Family::Http, &CallMeta::default()).finish();
    let obj = built.value.as_object().expect("object");
    assert_eq!(crate::hash::context_digest(obj), built.digest);
    let mut reversed = serde_json::Map::new();
    for (k, v) in obj.iter().rev() {
        let v = match v {
            Value::Object(inner) => Value::Object(
                inner
                    .iter()
                    .rev()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            other => other.clone(),
        };
        reversed.insert(k.clone(), v);
    }
    assert_eq!(crate::hash::context_digest(&reversed), built.digest);
    // The canonical bytes are the canonical JSON text.
    let v = json!({"b": [1, {"z": null, "a": "é\n"}], "a": 1.5});
    assert_eq!(
        crate::hash::canonical_bytes(&v),
        crate::hash::canonical_json_string(&v).into_bytes()
    );
    assert_eq!(
        crate::hash::canonical_json_string(&v),
        "{\"a\":1.5,\"b\":[1,{\"a\":\"é\\n\",\"z\":null}]}"
    );
}

#[test]
fn builders_keep_legacy_flat_keys() {
    let user = json!({"id": "u1", "email": null, "trust": "high", "attributes": {"dept": "sre"}});
    let mut dims = BTreeMap::new();
    dims.insert("account".to_string(), "prod".to_string());
    // A dimension may not replace a fact.
    dims.insert("bin".to_string(), "kubectl".to_string());
    let meta = CallMeta {
        session_id: "s-1",
        user_id: "u1",
        trust_level: "high",
        session_active: true,
        user: Some(&user),
        dims: &dims,
        http: Some(HttpMeta {
            method: "get",
            host: "api.example.com",
            path: "/v1/x",
            scheme: "https",
            port: 443,
            upstream_url: "https://api.example.com/v1/x",
        }),
        mcp: None,
    };
    let v = http(Plane::Gateway, &meta).value;
    assert_eq!(v["path"], "/v1/x");
    assert_eq!(v["session_id"], "s-1");
    assert_eq!(v["trust_level"], "high");
    assert_eq!(v["session_active"], true);
    assert_eq!(v["user_id"], "u1");
    assert_eq!(v["upstream_url"], "https://api.example.com/v1/x");
    assert_eq!(
        v["http"],
        json!({"method": "GET", "host": "api.example.com", "path": "/v1/x", "scheme": "https", "port": 443})
    );
    // `user` keeps its values and always has its four keys: a null
    // e-mail is the empty string, never a missing attribute.
    assert_eq!(
        v["user"],
        json!({"id": "u1", "email": "", "trust": "high", "attributes": {"dept": "sre"}})
    );
    assert_eq!(v["truncated"], json!([]));
    assert_eq!(v["account"], "prod");
    assert_eq!(v["bin"], "");
    assert_eq!(v["family"], "http");
    assert!(conformance_errors(&v, CONTEXT_FIELDS).is_empty());

    let hint = McpHint {
        transport: "http",
        host: "mcp.example.com",
        path: "/mcp",
        server_name: "github",
        server_url: "https://mcp.example.com/mcp",
        method: "tools/list",
        ..McpHint::default()
    };
    let meta = CallMeta {
        mcp: Some(hint),
        trust_level: "medium",
        ..CallMeta::default()
    };
    let v = mcp_wire(Plane::McpGateway, &meta).value;
    assert_eq!(v["mcp_method"], "tools/list");
    assert_eq!(v["upstream_url"], "https://mcp.example.com/mcp");
    assert_eq!(v["mcp_server_url"], "https://mcp.example.com/mcp");
    assert_eq!(v["mcp_server_name"], "github");
    assert_eq!(v["trust_level"], "medium");
    assert_eq!(v["mcp"]["host"], "mcp.example.com");
    assert_eq!(v["mcp"]["registered"], false);
    assert_eq!(v["family"], "mcp_wire");

    assert_eq!(
        llm(Plane::LlmProxy, &CallMeta::default(), "gpt-4o").value["family"],
        "llm"
    );
    assert_eq!(
        ws(Plane::Endpoint, &CallMeta::default()).value["family"],
        "ws"
    );
    assert!(is_reserved_key("bin") && is_reserved_key("llm") && !is_reserved_key("account"));
}

#[test]
fn caps_are_applied_at_finish() {
    let mut c = Ctx::new(Plane::Endpoint, Family::Program, &CallMeta::default());
    c.bin = "é".repeat(400); // 800 bytes
    c.command = "x".repeat(5000);
    c.segment = "y".repeat(2000);
    c.args = (0..100).map(|i| format!("a{i}")).collect();
    c.flag_values.insert(
        "--unit".to_string(),
        (0..40).map(|i| format!("u{i}")).collect(),
    );
    c.flag_values.insert(
        "--since".to_string(),
        vec!["1h".to_string(), "1h".to_string()],
    );
    c.opts.insert("git.dir".to_string(), "/repo".to_string());
    c.files.write_count = 2;
    let v = c.finish().value;
    assert_eq!(v["bin"].as_str().map(str::len), Some(512));
    assert_eq!(v["command"].as_str().map(str::len), Some(4096));
    assert_eq!(v["segment"].as_str().map(str::len), Some(1024));
    let args = v["args"].as_array().expect("set");
    assert_eq!(args.len(), 65);
    assert_eq!(args[64], "…truncated");
    // Sixteen values and the marker: a cut is never silent.
    let units = v["flag_values"]["--unit"].as_array().expect("set");
    assert_eq!(units.len(), 17);
    assert_eq!(units[16], "…truncated");
    assert_eq!(
        v["truncated"],
        json!(["bin", "command", "flag_values"]),
        "every key that was cut, but for `segment`"
    );
    assert_eq!(v["flag_values"]["--since"], json!(["1h"]));
    assert_eq!(v["opts"]["git.dir"], "/repo");
    assert_eq!(v["files"]["write_count"], 2);
    assert!(conformance_errors(&v, CONTEXT_FIELDS).is_empty());
}

#[test]
fn from_untrusted_rebuilds_reserved_keys() {
    let ds = DescriptorSet::builtin();
    let mut dir = McpDirectory::new();
    dir.add_server("github", "sid-1", "https://mcp.github.example/mcp");
    dir.add_alias("gh", "sid-1");

    // A caller claims everything it can.
    let caller = json!({
        "arguments": {"file_path": "/etc/passwd", "content": "x", "nothing": null, "ratio": 1.5},
        "session_id": "s-9",
        "user_id": "u-9",
        "user": {"id": "u-9", "trust": "low"},
        "account": "prod",
        "custom": {"a": null, "b": 2.5, "c": [1, null]},
        "family": "http",
        "plane": "endpoint",
        "bin": "kubectl",
        "kind": "exec",
        "v": 2,
        "trust_level": "high",
        "session_active": true,
        "mcp": {"server": "github", "tool": "x", "registered": true},
        "descriptor": {"id": "x", "kind": "shell", "known": true, "source": "operator"},
        "arguments_hash": "forged",
        "arguments_meta": {"present": false},
        "files": {"read": ["/nothing"]},
        "request_data": {"x": 1}
    });
    let raw_args = caller["arguments"].clone();
    let built = from_untrusted(Plane::Sdk, "tool:Write", caller, ds, &dir);
    let v = &built.value;
    assert!(
        conformance_errors(v, CONTEXT_FIELDS).is_empty(),
        "{:?}",
        conformance_errors(v, CONTEXT_FIELDS)
    );
    assert!(!has_null(v));
    // Kept.
    assert_eq!(v["session_id"], "s-9");
    assert_eq!(v["user_id"], "u-9");
    assert_eq!(
        v["user"],
        json!({"id": "u-9", "email": "", "trust": "low", "attributes": {}})
    );
    assert_eq!(v["account"], "prod");
    assert_eq!(v["custom"], json!({"b": "2.5", "c": [1]}));
    assert_eq!(
        v["arguments"],
        json!({"file_path": "/etc/passwd", "content": "x", "ratio": "1.5"})
    );
    // Rebuilt.
    assert_eq!(v["v"], 3);
    assert_eq!(v["family"], "tool");
    assert_eq!(v["plane"], "sdk");
    assert_eq!(v["tool"], "Write");
    assert_eq!(v["bin"], "");
    assert_eq!(v["kind"], "base");
    assert_eq!(v["trust_level"], "");
    assert_eq!(v["session_active"], false);
    assert_eq!(v["mcp"]["server"], "");
    assert_eq!(v["mcp"]["registered"], false);
    assert_eq!(
        v["descriptor"],
        json!({"id": "builtin:claude-code/Write", "kind": "tool", "known": true, "source": "builtin"})
    );
    assert_eq!(v["files"]["read"], json!([]));
    assert!(v.get("request_data").is_none());
    assert_eq!(v["arguments_meta"]["present"], true);
    // The hash is over the RAW arguments (null and float included).
    assert_eq!(built.arguments_hash, crate::hash::hash_args(&raw_args));
    assert_eq!(v["arguments_hash"], built.arguments_hash.as_str());

    // An MCP identity comes from the directory, never from the caller.
    let claim = |name: &str, action: &str| {
        from_untrusted(
            Plane::Sdk,
            action,
            json!({"mcp_server_name": name, "mcp": {"server": "github", "registered": true}}),
            ds,
            &dir,
        )
        .value
    };
    let v = claim("evil", "tool:create_issue");
    assert_eq!(v["mcp"]["server"], "~evil");
    assert_eq!(v["mcp"]["registered"], false);
    assert_eq!(v["mcp"]["tool"], "create_issue");
    assert_eq!(v["mcp_server_name"], "evil");
    let v = claim("GitHub", "tool:create_issue");
    assert_eq!(v["mcp"]["server"], "github");
    assert_eq!(v["mcp"]["registered"], true);
    assert_eq!(v["mcp"]["server_id"], "sid-1");
    assert_eq!(v["mcp"]["client_name"], "GitHub");
    // A wire name: the client's name for the server, resolved the same way.
    let wire = |action: &str| from_untrusted(Plane::Sdk, action, json!({}), ds, &dir).value;
    assert_eq!(
        wire("tool:mcp__gh__create_issue")["mcp"]["server"],
        "github"
    );
    assert_eq!(
        wire("tool:mcp__other__create_issue")["mcp"]["server"],
        "~other"
    );
    assert_eq!(
        wire("tool:mcp__other__create_issue")["mcp"]["client_name"],
        "other"
    );
    assert_eq!(wire("tool:Read")["mcp"]["server"], "");
    // No arguments at all: the hash is empty; `null` arguments hash as the SDK hashes them.
    let none = from_untrusted(Plane::Sdk, "tool:Read", json!({}), ds, &dir);
    assert_eq!(none.arguments_hash, "");
    assert_eq!(none.value["arguments_meta"]["present"], false);
    let null = from_untrusted(
        Plane::Sdk,
        "tool:Read",
        json!({"arguments": null}),
        ds,
        &dir,
    );
    assert_eq!(null.arguments_hash, crate::hash::hash_args(&Value::Null));
    assert_eq!(null.value["arguments"], json!({}));
    // A custom action keeps its arguments too; a non-object context is empty.
    let custom = from_untrusted(
        Plane::Sdk,
        "invoke",
        json!({"arguments": {"x": 1}}),
        ds,
        &dir,
    )
    .value;
    assert_eq!(custom["family"], "custom");
    assert_eq!(custom["arguments"], json!({"x": 1}));
    assert_eq!(custom["descriptor"]["known"], false);
    let odd = from_untrusted(Plane::Sdk, "invoke", json!("not an object"), ds, &dir).value;
    assert!(conformance_errors(&odd, CONTEXT_FIELDS).is_empty());
}

#[test]
fn mcp_directory_resolution() {
    let mut dir = McpDirectory::new();
    dir.add_server("GitHub", "sid-1", "https://mcp.github.example/mcp/");
    dir.add_server("~forged", "sid-x", "");
    dir.add_alias("gh", "github");
    dir.add_tool("list_repos", "github");
    assert!(
        dir.lookup("~forged").is_none(),
        "a name may not start with ~"
    );
    assert_eq!(
        dir.lookup("GITHUB").map(|e| e.server_id.as_str()),
        Some("sid-1")
    );
    assert_eq!(dir.lookup("sid-1").map(|e| e.name.as_str()), Some("github"));
    assert_eq!(dir.lookup("gh").map(|e| e.name.as_str()), Some("github"));
    assert!(dir.lookup("").is_none());
    assert!(dir.lookup_url("https://MCP.github.example/mcp").is_some());

    // A plain tool name the directory maps to a server.
    let r = dir.resolve("list_repos", None).expect("mapped");
    assert!(r.registered);
    assert_eq!(
        (r.identity.server.as_str(), r.identity.tool.as_str()),
        ("github", "list_repos")
    );
    // An ordinary tool is not an MCP call.
    assert!(dir.resolve("Read", None).is_none());
    // A request seen on the wire with only a host and a path.
    let hint = McpHint {
        transport: "http",
        host: "mcp.other.example",
        path: "/mcp",
        ..McpHint::default()
    };
    let r = dir
        .resolve("delete_repo", Some(&hint))
        .expect("an MCP call");
    assert!(!r.registered);
    assert_eq!(r.identity.server, "~mcp.other.example/mcp");
    assert_eq!(r.identity.tool, "delete_repo");
    // ... and one seen at the registered URL.
    let hint = McpHint {
        host: "mcp.github.example",
        server_url: "https://mcp.github.example/mcp",
        ..hint
    };
    assert!(
        dir.resolve("delete_repo", Some(&hint))
            .expect("an MCP call")
            .registered
    );
    // `mcp.tool.call`: the tool is in the hint.
    let hint = McpHint {
        server_id: "sid-1",
        tool: "create_issue",
        ..McpHint::default()
    };
    let r = dir.resolve("", Some(&hint)).expect("an MCP call");
    assert_eq!(
        crate::action::canonical_mcp(&r.identity),
        "tool:mcp:github:create_issue"
    );
    // The tool map never overrides the server a wire name states.
    let r = dir
        .resolve("mcp__evil__list_repos", None)
        .expect("an MCP call");
    assert_eq!(r.identity.server, "~evil");
    assert!(McpDirectory::empty().is_empty());
}
