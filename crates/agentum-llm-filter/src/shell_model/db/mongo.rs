//! mongosh / mongo model (spec R01 section 2.6).

use super::args::{self, Spec};
use super::conn;
use super::js::{self, Arg, Chain, Link, Stmt, Val};
use super::{DbFacts, DbInput, ADMIN, READ, UNKNOWN, WRITE};

// mongosh parses with yargs-parser, the legacy `mongo` shell with boost
// program_options: for both, the word after a value option is its value
// only when it does not start with `-` (`--host --eval X` leaves the host
// empty and reads `--eval`). So every value option is a `maybe_val`.
// Booleans (`--quiet`, `--nodb`, `--tls`, `--oidcTrustedEndpoint`,
// `--oidcIdTokenAsAccessToken`, `--oidcNoNonce`, `--redactInfo`, …) and
// options the model is not sure of are NOT listed: a word after them is
// then read as the address or a script file, never skipped.
pub(super) const SPEC: Spec = Spec {
    short_val: "",
    short_attached: "",
    long_val: &[],
    maybe_val: &[
        "--host",
        "--port",
        "-u",
        "--username",
        "-p",
        "--password",
        "--authenticationDatabase",
        "--authenticationMechanism",
        "--eval",
        "--file",
        "-f",
        "--gssapiServiceName",
        "--gssapiHostName",
        "--sspiHostnameCanonicalization",
        "--sspiRealmOverride",
        "--tlsCAFile",
        "--tlsCertificateKeyFile",
        "--tlsCertificateKeyFilePassword",
        "--tlsCertificateSelector",
        "--tlsCRLFile",
        "--tlsDisabledProtocols",
        "--sslCAFile",
        "--sslPEMKeyFile",
        "--sslPEMKeyPassword",
        "--sslCRLFile",
        "--sslCertificateSelector",
        "--sslDisabledProtocols",
        "--apiVersion",
        "--awsIamSessionToken",
        "--keyVaultNamespace",
        "--kmsURL",
        "--awsAccessKeyId",
        "--awsSecretAccessKey",
        "--awsSessionToken",
        "--csfleLibraryPath",
        "--cryptSharedLibPath",
        "--oidcFlows",
        "--oidcRedirectUri",
    ],
    cluster: false,
    abbrev: &[],
    underscore: false,
    rewrites: &[],
};

/// Read-only methods directly on `db`.
const DB_READ: &[&str] = &[
    "serverStatus",
    "stats",
    "version",
    "hostInfo",
    "isMaster",
    "hello",
    "currentOp",
    "getCollectionNames",
    "getCollectionInfos",
    "getName",
    "getUsers",
    "getUser",
    "getRoles",
    "getRole",
    "getReplicationInfo",
    "printReplicationInfo",
    "printSecondaryReplicationInfo",
    "printSlaveReplicationInfo",
    "getProfilingStatus",
    "getProfilingLevel",
    "getLogComponents",
    "serverBuildInfo",
    "serverCmdLineOpts",
    "getFreeMonitoringStatus",
    "listCommands",
    "printCollectionStats",
    "printShardingStatus",
    "getLastError",
    "getLastErrorObj",
];

/// Schema-changing methods on `db` (write + admin).
const DB_DDL: &[&str] = &[
    "dropDatabase",
    "createCollection",
    "createView",
    "createEncryptedCollection",
];

/// Administrative methods on `db`.
const DB_ADMIN: &[&str] = &[
    "createUser",
    "dropUser",
    "updateUser",
    "dropAllUsers",
    "changeUserPassword",
    "grantRolesToUser",
    "revokeRolesFromUser",
    "createRole",
    "dropRole",
    "updateRole",
    "dropAllRoles",
    "grantRolesToRole",
    "revokeRolesFromRole",
    "grantPrivilegesToRole",
    "revokePrivilegesFromRole",
    "shutdownServer",
    "fsyncLock",
    "fsyncUnlock",
    "setProfilingLevel",
    "killOp",
    "setLogLevel",
    "enableFreeMonitoring",
    "disableFreeMonitoring",
    "cloneDatabase",
    "copyDatabase",
    "repairDatabase",
    "rotateCertificates",
];

const COLL_READ: &[&str] = &[
    "find",
    "findOne",
    "countDocuments",
    "estimatedDocumentCount",
    "count",
    "distinct",
    "stats",
    "getIndexes",
    "indexes",
    "getIndexKeys",
    "getIndexSpecs",
    "totalSize",
    "dataSize",
    "storageSize",
    "totalIndexSize",
    "latencyStats",
    "watch",
    "isCapped",
    "getShardDistribution",
    "getName",
    "getFullName",
];

const COLL_WRITE_PREFIX: &[&str] = &[
    "insert",
    "update",
    "replace",
    "delete",
    "remove",
    "save",
    "findOneAnd",
    "findAndModify",
    "bulk",
    "initialize",
];

const COLL_DDL_PREFIX: &[&str] = &[
    "create", "drop", "rename", "ensure", "reIndex", "convert", "hide", "unhide", "copyTo",
    "compact",
];

const RS_READ: &[&str] = &[
    "status",
    "conf",
    "config",
    "printReplicationInfo",
    "printSecondaryReplicationInfo",
    "printSlaveReplicationInfo",
    "isMaster",
    "hello",
    "getReplicationInfo",
    "secondaryOk",
    "slaveOk",
    "setSecondaryOk",
];

const RS_ADMIN: &[&str] = &[
    "reconfig",
    "reconfigForPSASet",
    "add",
    "addArb",
    "remove",
    "stepDown",
    "freeze",
    "syncFrom",
    "initiate",
];

const SH_READ: &[&str] = &[
    "status",
    "printShardingStatus",
    "getBalancerState",
    "isBalancerRunning",
];

/// Cursor / result modifiers that cannot change data.
const MODIFIERS: &[&str] = &[
    "toArray",
    "pretty",
    "count",
    "limit",
    "skip",
    "sort",
    "itcount",
    "explain",
    "hint",
    "batchSize",
    "maxTimeMS",
    "maxAwaitTimeMS",
    "allowDiskUse",
    "collation",
    "comment",
    "min",
    "max",
    "returnKey",
    "showRecordId",
    "readPref",
    "readConcern",
    "projection",
    "next",
    "hasNext",
    "tryNext",
    "close",
    "isClosed",
    "isExhausted",
    "size",
    "objsLeftInBatch",
    "tailable",
    "allowPartialResults",
    "noCursorTimeout",
    "toString",
];

/// `runCommand` / `adminCommand` first keys that only read (lower case).
const CMD_READ: &[&str] = &[
    "find",
    "count",
    "distinct",
    "listcollections",
    "listdatabases",
    "listindexes",
    "listcommands",
    "serverstatus",
    "replsetgetstatus",
    "replsetgetconfig",
    "dbstats",
    "collstats",
    "ping",
    "hello",
    "ismaster",
    "buildinfo",
    "getcmdlineopts",
    "hostinfo",
    "connectionstatus",
    "getlog",
    "top",
    "currentop",
    "getparameter",
    "usersinfo",
    "rolesinfo",
    "getdefaultrwconcern",
    "whatsmyuri",
    "connpoolstats",
    "dbhash",
    "listshards",
    "getfreemonitoringstatus",
    "features",
];

const CMD_WRITE: &[&str] = &["insert", "update", "delete", "findandmodify"];

const CMD_DDL: &[&str] = &[
    "dropdatabase",
    "drop",
    "create",
    "createindexes",
    "dropindexes",
    "renamecollection",
    "collmod",
    "compact",
    "converttocapped",
    "createsearchindexes",
    "dropsearchindex",
    "updatesearchindex",
];

const CMD_ADMIN: &[&str] = &[
    "shutdown",
    "setparameter",
    "fsync",
    "replsetreconfig",
    "replsetstepdown",
    "replsetinitiate",
    "replsetfreeze",
    "replsetmaintenance",
    "replsetsyncfrom",
    "killop",
    "killcursors",
    "createuser",
    "updateuser",
    "dropuser",
    "dropallusersfromdatabase",
    "grantrolestouser",
    "revokerolesfromuser",
    "createrole",
    "updaterole",
    "droprole",
    "dropallrolesfromdatabase",
    "grantprivilegestorole",
    "revokeprivilegesfromrole",
    "grantrolestorole",
    "revokerolesfromrole",
    "logrotate",
    "setfeaturecompatibilityversion",
    "setdefaultrwconcern",
    "profile",
    "enablesharding",
    "shardcollection",
    "addshard",
    "removeshard",
    "movechunk",
    "splitchunk",
    "moveprimary",
    "balancerstart",
    "balancerstop",
    "clearlog",
    "connpoolsync",
    "killallsessions",
    "killsessions",
];

pub(super) fn classify(input: &DbInput<'_>) -> DbFacts {
    let mut f = DbFacts::new("mongodb");
    let parsed = args::parse(input, &SPEC);
    f.option_findings(&parsed);
    let mut scope = super::ScopeOptions::default();

    let mut inline = false;
    let mut script = false;
    let mut shell = false;
    let mut host_conns: Vec<String> = Vec::new();
    // A host / address only known at run time.
    let mut dynamic_target = false;
    let mut port: Option<String> = None;

    for o in &parsed.opts {
        match o.name.as_str() {
            "--eval" => {
                inline = true;
                match o.lit() {
                    Some(code) => analyze_js(code, &mut f),
                    None => f.unknown(),
                }
            }
            "--file" | "-f" => {
                script = true;
                if let Some(p) = o.lit() {
                    f.file_exec(p);
                }
                f.unknown();
            }
            "--host" => {
                scope.note(&mut f, "--host", o.lit());
                match o.lit() {
                    Some(h) => {
                        let c = conn::parse_mongo_host_opt(h);
                        host_conns.extend(c.hosts);
                        if let Some(db) = c.database {
                            f.database(&db);
                        }
                    }
                    None => dynamic_target = true,
                }
            }
            "--port" => {
                scope.note(&mut f, "--port", o.lit());
                port = o.lit().map(str::to_string);
            }
            "--shell" => shell = true,
            _ => {}
        }
    }

    // Positionals: first non-script one is the address, the rest are files.
    let mut have_target = false;
    for p in &parsed.positionals {
        match p {
            Some(s) if s.to_ascii_lowercase().ends_with(".js") => {
                script = true;
                f.file_exec(s);
                f.unknown();
            }
            Some(s) if !have_target => {
                have_target = true;
                let c = conn::parse_mongo_target(s);
                host_conns.extend(c.hosts);
                if let Some(db) = c.database {
                    f.database(&db);
                }
            }
            Some(s) => {
                // Further positionals are script file names.
                script = true;
                f.file_exec(s);
                f.unknown();
            }
            None if !have_target => {
                // The address (host, URI or database) is run-time.
                have_target = true;
                dynamic_target = true;
                f.database(super::DYNAMIC);
            }
            None => {
                script = true;
                f.unknown();
            }
        }
    }
    for h in conn::apply_port(host_conns, port.as_deref()) {
        f.host(&h);
    }
    if dynamic_target {
        f.host(super::DYNAMIC);
    }

    if inline || script {
        if !inline {
            // Script file(s) only: nothing inline to classify.
            f.interactive = true;
        }
        if shell {
            f.interactive = true;
        }
        return f;
    }
    match input.stdin_code {
        Some(code) => analyze_js(code, &mut f),
        None => f.no_inline_code(),
    }
    if shell {
        f.interactive = true;
    }
    f
}

fn analyze_js(code: &str, f: &mut DbFacts) {
    let prog = js::parse(code);
    for stmt in &prog.stmts {
        match stmt {
            Stmt::Use(name) => {
                f.op("use");
                f.database(name);
                f.class(READ);
            }
            Stmt::Show(word) => {
                f.op(&format!("show {word}"));
                if matches!(
                    word.as_str(),
                    "dbs"
                        | "databases"
                        | "collections"
                        | "tables"
                        | "users"
                        | "roles"
                        | "profile"
                        | "log"
                        | "logs"
                ) {
                    f.class(READ);
                } else {
                    f.unknown();
                }
            }
            Stmt::Chain(c) => chain(c, f),
        }
    }
    if !prog.complete {
        f.unknown();
    }
}

/// Number of leading links that form a print-like wrapper call, if any.
fn wrapper_len(links: &[Link]) -> Option<usize> {
    let name = |i: usize| match links.get(i) {
        Some(Link::Name(n)) => Some(n.as_str()),
        _ => None,
    };
    let is_call = |i: usize| matches!(links.get(i), Some(Link::Call(_)));
    match name(0)? {
        "print" | "printjson" | "printjsononeline" | "tojson" | "tojsononeline" if is_call(1) => {
            Some(2)
        }
        "JSON" | "EJSON" if name(1) == Some("stringify") && is_call(2) => Some(3),
        "console"
            if matches!(name(1), Some("log" | "info" | "warn" | "error" | "debug"))
                && is_call(2) =>
        {
            Some(3)
        }
        _ => None,
    }
}

fn chain(c: &Chain, f: &mut DbFacts) {
    let links = &c.links;
    let Some(Link::Name(base)) = links.first() else {
        f.unknown();
        return;
    };
    if let Some(n) = wrapper_len(links) {
        f.op(base);
        f.class(READ);
        if n != links.len() {
            f.unknown();
        }
        if let Some(Link::Call(args)) = links.get(n - 1) {
            for a in args {
                if let Arg::Chain(inner) = a {
                    chain(inner, f);
                }
            }
        }
        return;
    }
    match base.as_str() {
        "db" => db_chain(&links[1..], f),
        "rs" => shell_ns_chain("rs", &links[1..], RS_READ, RS_ADMIN, false, f),
        "sh" => shell_ns_chain("sh", &links[1..], SH_READ, &[], true, f),
        "quit" | "exit" | "cls" | "help" | "version" | "hostname" => {
            f.op(base);
            f.class(READ);
            let ok = match links.len() {
                1 => true,
                2 => matches!(&links[1], Link::Call(a) if a.iter().all(|x| x.val().is_some())),
                _ => false,
            };
            if !ok {
                f.unknown();
            }
        }
        _ => f.unknown(),
    }
}

/// Link as a plain name (`.x` or `["x"]`).
fn link_name(l: &Link) -> Option<&str> {
    match l {
        Link::Name(n) => Some(n.as_str()),
        Link::Index(Val::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn single_str(args: &[Arg]) -> Option<&str> {
    match args {
        [a] => a.val().and_then(Val::as_str),
        _ => None,
    }
}

fn db_chain(rest: &[Link], f: &mut DbFacts) {
    let mut i = 0;
    let mut coll_parts: Vec<String> = Vec::new();
    loop {
        let Some(link) = rest.get(i) else {
            // Bare `db` or `db.coll`: prints a reference, nothing executes.
            f.op("db");
            f.class(READ);
            if !coll_parts.is_empty() {
                f.collection(&coll_parts.join("."));
            }
            return;
        };
        let Some(name) = link_name(link) else {
            f.unknown();
            return;
        };
        let call = match rest.get(i + 1) {
            Some(Link::Call(args)) => Some(args),
            _ => None,
        };
        let Some(args) = call else {
            // Property access: part of the collection path.
            coll_parts.push(name.to_string());
            i += 1;
            continue;
        };
        if coll_parts.is_empty() {
            match name {
                "getSiblingDB" => match single_str(args) {
                    Some(db) => {
                        f.database(db);
                        i += 2;
                        continue;
                    }
                    None => {
                        f.unknown();
                        return;
                    }
                },
                "getCollection" => match single_str(args) {
                    Some(c) => {
                        coll_parts.push(c.to_string());
                        i += 2;
                        continue;
                    }
                    None => {
                        f.unknown();
                        return;
                    }
                },
                "getMongo" if args.is_empty() => {
                    // db.getMongo().<method>(...)
                    let m = rest.get(i + 2).and_then(link_name);
                    let margs = match rest.get(i + 3) {
                        Some(Link::Call(a)) => Some(a),
                        _ => None,
                    };
                    match (m, margs) {
                        (Some("getDBNames" | "getDBs"), Some(_)) => {
                            f.op("db.getMongo().getDBNames");
                            f.class(READ);
                            trailing(rest, i + 4, f);
                        }
                        (Some("getDB"), Some(a)) => match single_str(a) {
                            Some(db) => {
                                f.database(db);
                                i += 4;
                                continue;
                            }
                            None => f.unknown(),
                        },
                        (
                            Some(
                                "setReadPref" | "setSecondaryOk" | "setSlaveOk" | "getReadPrefMode",
                            ),
                            Some(_),
                        ) => {
                            f.op("db.getMongo().readPref");
                            f.class(READ);
                            trailing(rest, i + 4, f);
                        }
                        _ => f.unknown(),
                    }
                    return;
                }
                _ => {
                    db_method(name, args, f);
                    trailing(rest, i + 2, f);
                    return;
                }
            }
        }
        if name == "explain" {
            // db.coll.explain(...).<method>(...): the method still decides.
            i += 2;
            continue;
        }
        let coll = coll_parts.join(".");
        coll_method(&coll, name, args, f);
        trailing(rest, i + 2, f);
        return;
    }
}

/// Links after the main call: property reads and read-only cursor modifiers.
fn trailing(rest: &[Link], from: usize, f: &mut DbFacts) {
    let mut j = from;
    while j < rest.len() {
        match &rest[j] {
            Link::Name(n) => {
                if matches!(rest.get(j + 1), Some(Link::Call(_))) {
                    if !MODIFIERS.contains(&n.as_str()) {
                        f.unknown();
                        return;
                    }
                    j += 2;
                } else {
                    j += 1;
                }
            }
            Link::Index(_) => j += 1,
            Link::Call(_) => {
                f.unknown();
                return;
            }
        }
    }
}

/// Record server-side JS operators (`$where`, ...) found in literal arguments.
fn note_js_ops(args: &[Arg], f: &mut DbFacts) {
    for a in args {
        if let Arg::Val(v) = a {
            let mut ignored = false;
            let mut tmp = DbFacts::default();
            scan_pipeline(v, &mut tmp, &mut ignored);
            f.functions.extend(tmp.functions);
        }
    }
}

fn coll_method(coll: &str, name: &str, args: &[Arg], f: &mut DbFacts) {
    note_js_ops(args, f);
    f.collection(coll);
    f.op(name);
    if name == "aggregate" {
        pipeline(args, f);
    } else if COLL_READ.contains(&name) {
        f.class(READ);
    } else if COLL_DDL_PREFIX.iter().any(|p| name.starts_with(p)) {
        f.add_classes(&[WRITE, ADMIN]);
    } else if COLL_WRITE_PREFIX.iter().any(|p| name.starts_with(p)) {
        f.class(WRITE);
    } else {
        f.unknown();
    }
}

fn db_method(name: &str, args: &[Arg], f: &mut DbFacts) {
    match name {
        "runCommand" | "adminCommand" => run_command(name, args, f),
        "aggregate" | "watch" => {
            f.op(&format!("db.{name}"));
            pipeline(args, f);
        }
        _ => {
            f.op(&format!("db.{name}"));
            if DB_READ.contains(&name) {
                f.class(READ);
            } else if DB_DDL.contains(&name) {
                f.add_classes(&[WRITE, ADMIN]);
            } else if DB_ADMIN.contains(&name) {
                f.class(ADMIN);
            } else {
                f.unknown();
            }
        }
    }
}

fn shell_ns_chain(
    ns: &str,
    rest: &[Link],
    read: &[&str],
    admin: &[&str],
    all_admin: bool,
    f: &mut DbFacts,
) {
    let (Some(Link::Name(m)), Some(Link::Call(_))) = (rest.first(), rest.get(1)) else {
        if rest.is_empty() || (rest.len() == 1 && matches!(rest[0], Link::Name(_))) {
            f.op(ns);
            f.class(READ);
        } else {
            f.unknown();
        }
        return;
    };
    f.op(&format!("{ns}.{m}"));
    if read.contains(&m.as_str()) {
        f.class(READ);
    } else if all_admin || admin.contains(&m.as_str()) {
        f.class(ADMIN);
    } else {
        f.unknown();
    }
    trailing(rest, 2, f);
}

/// Aggregation pipelines: `$out` / `$merge` write; `$where` / `$function` /
/// `$accumulator` run server-side JS and are recorded in `functions`.
fn pipeline(args: &[Arg], f: &mut DbFacts) {
    let mut wrote = false;
    for a in args {
        match a {
            Arg::Val(v) => scan_pipeline(v, f, &mut wrote),
            Arg::Chain(_) => f.unknown(),
        }
    }
    f.class(if wrote { WRITE } else { READ });
}

fn scan_pipeline(v: &Val, f: &mut DbFacts, wrote: &mut bool) {
    match v {
        Val::Obj(pairs) => {
            for (k, val) in pairs {
                match k.as_str() {
                    "$out" => {
                        *wrote = true;
                        match val {
                            Val::Str(c) => f.collection(c),
                            Val::Obj(o) => {
                                for (kk, vv) in o {
                                    match (kk.as_str(), vv) {
                                        ("coll", Val::Str(c)) => f.collection(c),
                                        ("db", Val::Str(d)) => f.database(d),
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    "$merge" => {
                        *wrote = true;
                        match val {
                            Val::Str(c) => f.collection(c),
                            Val::Obj(o) => {
                                for (kk, vv) in o {
                                    if kk == "into" {
                                        match vv {
                                            Val::Str(c) => f.collection(c),
                                            Val::Obj(io) => {
                                                for (k3, v3) in io {
                                                    match (k3.as_str(), v3) {
                                                        ("coll", Val::Str(c)) => f.collection(c),
                                                        ("db", Val::Str(d)) => f.database(d),
                                                        _ => {}
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    "$where" | "$function" | "$accumulator" => {
                        f.functions.insert(k.clone());
                    }
                    _ => {}
                }
                scan_pipeline(val, f, wrote);
            }
        }
        Val::Arr(items) => {
            for it in items {
                scan_pipeline(it, f, wrote);
            }
        }
        _ => {}
    }
}

fn run_command(kind: &str, args: &[Arg], f: &mut DbFacts) {
    let first = args.first().and_then(Arg::val);
    let key = match first {
        Some(Val::Obj(pairs)) => pairs.first().map(|(k, _)| k.clone()),
        Some(Val::Str(s)) => Some(s.clone()),
        _ => None,
    };
    let Some(key) = key else {
        f.op(kind);
        f.unknown();
        return;
    };
    f.op(&format!("{kind}:{key}"));
    let lower = key.to_ascii_lowercase();
    if lower == "aggregate" {
        if let Some(v) = first {
            let mut wrote = false;
            scan_pipeline(v, f, &mut wrote);
            f.class(if wrote { WRITE } else { READ });
        } else {
            f.unknown();
        }
        return;
    }
    if let Some(v) = first {
        // Record server-side JS operators in find filters etc.
        let mut ignored = false;
        let mut tmp = DbFacts::default();
        scan_pipeline(v, &mut tmp, &mut ignored);
        f.functions.extend(tmp.functions);
    }
    let l = lower.as_str();
    if CMD_READ.contains(&l) {
        f.class(READ);
    } else if CMD_WRITE.contains(&l) {
        f.class(WRITE);
    } else if CMD_DDL.contains(&l) {
        f.add_classes(&[WRITE, ADMIN]);
    } else if CMD_ADMIN.contains(&l) {
        f.class(ADMIN);
    } else {
        f.class(UNKNOWN);
    }
}
