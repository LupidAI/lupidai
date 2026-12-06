//! redis-cli / valkey-cli / keydb-cli model (spec R01 section 2.6).

use super::conn;
use super::{ArgLit, DbFacts, DbInput, ADMIN, READ, SENSITIVE, UNKNOWN, WRITE};

type Classes = &'static [&'static str];

const R: Classes = &[READ];
const W: Classes = &[WRITE];
const A: Classes = &[ADMIN];
const WA: Classes = &[WRITE, ADMIN];
const RS: Classes = &[READ, SENSITIVE];
const U: Classes = &[UNKNOWN];
const WU: Classes = &[WRITE, UNKNOWN];

/// redis-cli options that take a value.
pub(super) const VALUE_OPTS: &[&str] = &[
    "-h",
    "-p",
    "-s",
    "-a",
    "--user",
    "--pass",
    "-u",
    "-n",
    "-r",
    "-i",
    "-d",
    "-D",
    "-t",
    "--cacert",
    "--cacertdir",
    "--cert",
    "--key",
    "--sni",
    "--tls-ciphers",
    "--tls-ciphersuites",
    "--pattern",
    "--count",
    "--memkeys-samples",
    "--keystats-samples",
    "--top",
    "--rdb",
    "--functions-rdb",
    "--eval",
    "--intrinsic-latency",
    "--cluster",
    "--lru-test",
    "--pipe-timeout",
    "--cursor",
    "--show-pushes",
    "-X",
];

pub(super) fn classify(input: &DbInput<'_>) -> DbFacts {
    let mut f = DbFacts::new("redis");
    let a = input.args;
    let mut i = 0;
    let mut hosts: Vec<String> = Vec::new();
    // A host only known at run time.
    let mut dynamic_host = false;
    let mut scope = super::ScopeOptions::default();
    let mut port: Option<String> = None;
    let mut mode_seen = false;
    let mut x_stdin = false;
    let mut cluster: Option<ArgLit> = None;
    let mut eval: Option<ArgLit> = None;

    // redis-cli accepts options only before the command.
    while let Some(Some(s)) = a.get(i) {
        if !s.starts_with('-') || s == "-" {
            break;
        }
        i += 1;
        let val: Option<ArgLit> = if VALUE_OPTS.contains(&s.as_str()) {
            let v = a.get(i).cloned();
            i += 1;
            Some(v.unwrap_or(None))
        } else {
            None
        };
        let lit = match &val {
            Some(Some(v)) => Some(v.as_str()),
            _ => None,
        };
        if matches!(s.as_str(), "-h" | "-p" | "-s" | "-u" | "-n") {
            scope.note(&mut f, s, lit);
        }
        match s.as_str() {
            "-h" => match lit {
                Some(h) => hosts.extend(conn::host_list(h)),
                None => dynamic_host = true,
            },
            "-p" => port = lit.map(str::to_string),
            "-s" => match lit {
                Some(p) => hosts.push(format!("unix:{p}")),
                None => dynamic_host = true,
            },
            "-u" => match lit.and_then(conn::parse_uri) {
                Some(c) => {
                    hosts.extend(c.hosts);
                    if let Some(db) = c.database {
                        f.database(&db);
                    }
                }
                // A URI only known at run time (or not a URI).
                None => {
                    dynamic_host = true;
                    f.database(super::DYNAMIC);
                }
            },
            "-n" => f.database(lit.unwrap_or(super::DYNAMIC)),
            "-x" | "-X" => x_stdin = true,
            "--scan"
            | "--bigkeys"
            | "--memkeys"
            | "--keystats"
            | "--hotkeys"
            | "--stat"
            | "--latency"
            | "--latency-history"
            | "--latency-dist"
            | "--intrinsic-latency"
            | "--version"
            | "-v"
            | "--help" => {
                mode_seen = true;
                f.op(s.trim_start_matches('-'));
                f.class(READ);
            }
            "--pipe" => {
                mode_seen = true;
                f.op("pipe");
                f.class(WRITE);
            }
            "--lru-test" => {
                mode_seen = true;
                f.op("lru-test");
                f.class(WRITE);
            }
            "--rdb" | "--functions-rdb" => {
                mode_seen = true;
                f.op(s.trim_start_matches('-'));
                f.class(WRITE);
                if let Some(p) = lit {
                    f.file_write(p);
                }
            }
            "--eval" => eval = val,
            "--cluster" => cluster = val,
            _ => {}
        }
    }
    for h in conn::apply_port(hosts, port.as_deref()) {
        f.host(&h);
    }
    if dynamic_host {
        f.host(super::DYNAMIC);
    }
    let rest = &a[i..];

    if let Some(script) = eval {
        f.op("eval");
        f.add_classes(&[WRITE, UNKNOWN]);
        if let Some(p) = script {
            f.file_exec(&p);
        }
        return f;
    }
    if let Some(sub) = cluster {
        cluster_mode(sub, rest, &mut f);
        return f;
    }
    if mode_seen {
        return f;
    }
    if x_stdin {
        // The last argument comes from stdin: opaque.
        f.unknown();
    }
    if !rest.is_empty() {
        command(rest, &mut f);
        return f;
    }
    match input.stdin_code {
        Some(code) => stdin_commands(code, &mut f),
        None => f.no_inline_code(),
    }
    f
}

/// `redis-cli --cluster SUB host:port ...`.
fn cluster_mode(sub: ArgLit, rest: &[ArgLit], f: &mut DbFacts) {
    let Some(sub) = sub else {
        f.unknown();
        return;
    };
    let sub = sub.to_ascii_lowercase();
    f.op(&format!("cluster {sub}"));
    for r in rest.iter().flatten() {
        if r.contains(':') && !r.contains(' ') {
            f.host(r);
        }
    }
    match sub.as_str() {
        "info" | "check" | "help" => f.class(READ),
        "call" => {
            // call host:port COMMAND args...
            if rest.len() >= 2 {
                command(&rest[1..], f);
            } else {
                f.unknown();
            }
        }
        "create" | "add-node" | "del-node" | "reshard" | "rebalance" | "fix" | "import"
        | "backup" | "set-timeout" => f.class(ADMIN),
        _ => f.unknown(),
    }
}

/// Lines on stdin, one command per line (redis-cli reads stdin when it is not
/// a terminal and no command is given).
fn stdin_commands(code: &str, f: &mut DbFacts) {
    let mut any = false;
    for line in code.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        any = true;
        let Some(words) = split_line(line) else {
            f.unknown();
            continue;
        };
        let Some(first) = words.first() else {
            continue;
        };
        match first.to_ascii_lowercase().as_str() {
            "quit" | "exit" | "help" | "clear" => {
                f.op(&first.to_ascii_lowercase());
                f.class(READ);
            }
            "connect" => {
                f.op("connect");
                f.class(READ);
                if let Some(h) = words.get(1) {
                    match words.get(2) {
                        Some(p) => f.host(&format!("{h}:{p}")),
                        None => f.host(h),
                    }
                }
            }
            _ => {
                let lits: Vec<ArgLit> = words.into_iter().map(Some).collect();
                command(&lits, f);
            }
        }
    }
    if !any {
        f.unknown();
    }
}

/// redis-style argument splitting (`sdssplitargs`): double quotes with escapes,
/// single quotes, whitespace separated. `None` on unbalanced quotes.
fn split_line(line: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    loop {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            return Some(out);
        }
        let mut cur = String::new();
        match chars[i] {
            '"' => {
                i += 1;
                loop {
                    let c = *chars.get(i)?;
                    if c == '\\' {
                        let e = *chars.get(i + 1)?;
                        match e {
                            'n' => cur.push('\n'),
                            'r' => cur.push('\r'),
                            't' => cur.push('\t'),
                            'b' => cur.push('\u{8}'),
                            'a' => cur.push('\u{7}'),
                            'x' => {
                                let h1 = chars.get(i + 2).and_then(|c| c.to_digit(16));
                                let h2 = chars.get(i + 3).and_then(|c| c.to_digit(16));
                                if let (Some(a), Some(b)) = (h1, h2) {
                                    cur.push(char::from_u32(a * 16 + b).unwrap_or('\u{fffd}'));
                                    i += 2;
                                } else {
                                    cur.push('x');
                                }
                            }
                            other => cur.push(other),
                        }
                        i += 2;
                    } else if c == '"' {
                        i += 1;
                        if let Some(n) = chars.get(i) {
                            if !n.is_whitespace() {
                                return None;
                            }
                        }
                        break;
                    } else {
                        cur.push(c);
                        i += 1;
                    }
                }
            }
            '\'' => {
                i += 1;
                loop {
                    let c = *chars.get(i)?;
                    if c == '\\' && chars.get(i + 1) == Some(&'\'') {
                        cur.push('\'');
                        i += 2;
                    } else if c == '\'' {
                        i += 1;
                        if let Some(n) = chars.get(i) {
                            if !n.is_whitespace() {
                                return None;
                            }
                        }
                        break;
                    } else {
                        cur.push(c);
                        i += 1;
                    }
                }
            }
            _ => {
                while i < chars.len() && !chars[i].is_whitespace() {
                    cur.push(chars[i]);
                    i += 1;
                }
            }
        }
        out.push(cur);
    }
}

fn lower(a: Option<&ArgLit>) -> Option<Option<String>> {
    a.map(|x| x.as_ref().map(|s| s.to_ascii_lowercase()))
}

/// Classify one command: `words[0]` is the command name.
fn command(words: &[ArgLit], f: &mut DbFacts) {
    let Some(Some(name)) = words.first() else {
        f.unknown();
        return;
    };
    let name = name.to_ascii_lowercase();
    let sub = lower(words.get(1));
    let (op, classes) = if is_container(&name) {
        match sub {
            Some(None) => {
                // Dynamic sub-command.
                (name.clone(), U)
            }
            Some(Some(ref s)) => (format!("{name} {s}"), sub_classes(&name, s, words)),
            None => {
                if name == "command" {
                    (name.clone(), R)
                } else {
                    (name.clone(), U)
                }
            }
        }
    } else {
        (name.clone(), simple_classes(&name, words))
    };
    f.op(&op);
    f.add_classes(classes);
}

fn is_container(n: &str) -> bool {
    matches!(
        n,
        "config"
            | "client"
            | "acl"
            | "cluster"
            | "memory"
            | "object"
            | "xinfo"
            | "xgroup"
            | "script"
            | "function"
            | "latency"
            | "slowlog"
            | "command"
            | "module"
            | "pubsub"
            | "sentinel"
    )
}

fn sub_classes(cmd: &str, sub: &str, words: &[ArgLit]) -> Classes {
    match (cmd, sub) {
        ("config", "get" | "help") => R,
        ("config", "set" | "rewrite" | "resetstat") => A,
        ("client", "list" | "info" | "getname" | "id" | "trackinginfo" | "getredir" | "help")
        | ("client", "setname" | "setinfo") => R,
        ("client", "kill" | "pause" | "unpause" | "unblock" | "reply" | "tracking" | "caching")
        | ("client", "no-evict" | "no-touch") => A,
        ("acl", "whoami" | "cat" | "genpass" | "help") => R,
        ("acl", "log") => {
            let reset = matches!(lower(words.get(2)), Some(Some(ref s)) if s == "reset");
            if reset {
                A
            } else {
                RS
            }
        }
        ("acl", "list" | "users" | "getuser" | "dryrun") => RS,
        ("acl", "setuser" | "deluser" | "save" | "load") => A,
        ("slowlog", "get" | "len" | "help") => R,
        ("slowlog", "reset") => A,
        ("latency", "latest" | "history" | "doctor" | "graph" | "histogram" | "help") => R,
        ("latency", "reset") => A,
        ("memory", "usage" | "stats" | "doctor" | "malloc-stats" | "help") => R,
        ("memory", "purge") => A,
        (
            "command",
            "count" | "info" | "docs" | "list" | "getkeys" | "getkeysandflags" | "help",
        ) => R,
        (
            "cluster",
            "info"
            | "nodes"
            | "slots"
            | "shards"
            | "myid"
            | "myshardid"
            | "keyslot"
            | "countkeysinslot"
            | "getkeysinslot"
            | "links"
            | "countfailurereports"
            | "replicas"
            | "slaves"
            | "help",
        ) => R,
        (
            "cluster",
            "meet"
            | "forget"
            | "replicate"
            | "failover"
            | "reset"
            | "saveconfig"
            | "set-config-epoch"
            | "setslot"
            | "addslots"
            | "addslotsrange"
            | "delslots"
            | "delslotsrange"
            | "flushslots"
            | "bumpepoch"
            | "count-failure-reports",
        ) => A,
        ("object", "encoding" | "freq" | "idletime" | "refcount" | "help") => R,
        ("xinfo", "stream" | "groups" | "consumers" | "help") => R,
        ("xgroup", "create" | "createconsumer" | "delconsumer" | "destroy" | "setid") => W,
        ("script", "exists" | "help") => R,
        ("script", "load" | "flush" | "kill") => A,
        ("function", "list" | "stats" | "dump" | "help") => R,
        ("function", "load" | "delete" | "flush" | "restore" | "kill") => WA,
        ("module", "list") => R,
        ("module", "load" | "loadex" | "unload") => A,
        ("pubsub", "channels" | "numsub" | "numpat" | "shardchannels" | "shardnumsub" | "help") => {
            R
        }
        (
            "sentinel",
            "masters"
            | "master"
            | "replicas"
            | "slaves"
            | "sentinels"
            | "get-master-addr-by-name"
            | "ckquorum"
            | "is-master-down-by-addr"
            | "myid"
            | "info-cache"
            | "pending-scripts",
        ) => R,
        ("sentinel", "failover" | "reset" | "set" | "monitor" | "remove" | "flushconfig") => A,
        _ => U,
    }
}

fn simple_classes(cmd: &str, words: &[ArgLit]) -> Classes {
    match cmd {
        // Data reads.
        "get"
        | "mget"
        | "getrange"
        | "strlen"
        | "exists"
        | "type"
        | "ttl"
        | "pttl"
        | "expiretime"
        | "pexpiretime"
        | "hget"
        | "hgetall"
        | "hmget"
        | "hkeys"
        | "hvals"
        | "hlen"
        | "hexists"
        | "hscan"
        | "hrandfield"
        | "hstrlen"
        | "lrange"
        | "llen"
        | "lindex"
        | "lpos"
        | "scard"
        | "smembers"
        | "sismember"
        | "smismember"
        | "sscan"
        | "srandmember"
        | "sdiff"
        | "sinter"
        | "sunion"
        | "sintercard"
        | "zrange"
        | "zrangebyscore"
        | "zrangebylex"
        | "zrevrange"
        | "zrevrangebyscore"
        | "zrevrangebylex"
        | "zcard"
        | "zscore"
        | "zmscore"
        | "zrank"
        | "zrevrank"
        | "zcount"
        | "zlexcount"
        | "zscan"
        | "zrandmember"
        | "zdiff"
        | "zinter"
        | "zunion"
        | "zintercard"
        | "xrange"
        | "xrevrange"
        | "xlen"
        | "xpending"
        | "xread"
        | "scan"
        | "dbsize"
        | "randomkey"
        | "dump"
        | "getbit"
        | "bitcount"
        | "bitpos"
        | "bitfield_ro"
        | "pfcount"
        | "geopos"
        | "geodist"
        | "geohash"
        | "georadius_ro"
        | "georadiusbymember_ro"
        | "geosearch"
        | "lcs"
        | "substr"
        | "touch"
        | "sort_ro"
        | "keys" => R,
        // Server reads.
        "info" | "ping" | "echo" | "time" | "lastsave" | "role" | "lolwut" => R,
        // Connection-local state.
        "select" | "auth" | "hello" | "quit" | "reset" | "readonly" | "readwrite" | "asking" => R,
        // Pub/sub.
        "subscribe" | "psubscribe" | "ssubscribe" | "unsubscribe" | "punsubscribe"
        | "sunsubscribe" => R,
        "monitor" => RS,
        "publish" | "spublish" => W,
        "sort" => {
            let store = words.iter().skip(1).any(|w| match w {
                Some(s) => s.eq_ignore_ascii_case("store"),
                None => true,
            });
            if store {
                W
            } else {
                R
            }
        }
        // Data writes.
        "set" | "setnx" | "setex" | "psetex" | "mset" | "msetnx" | "append" | "incr" | "decr"
        | "incrby" | "decrby" | "incrbyfloat" | "setrange" | "getset" | "getdel" | "getex"
        | "del" | "unlink" | "expire" | "pexpire" | "expireat" | "pexpireat" | "persist"
        | "rename" | "renamenx" | "copy" | "move" | "hset" | "hsetnx" | "hmset" | "hdel"
        | "hincrby" | "hincrbyfloat" | "hgetdel" | "hgetex" | "hsetex" | "lpush" | "rpush"
        | "lpushx" | "rpushx" | "lpop" | "rpop" | "lset" | "linsert" | "lrem" | "ltrim"
        | "rpoplpush" | "lmove" | "blpop" | "brpop" | "brpoplpush" | "blmove" | "lmpop"
        | "blmpop" | "sadd" | "srem" | "spop" | "smove" | "sdiffstore" | "sinterstore"
        | "sunionstore" | "zadd" | "zrem" | "zincrby" | "zpopmin" | "zpopmax" | "bzpopmin"
        | "bzpopmax" | "zmpop" | "bzmpop" | "zremrangebyrank" | "zremrangebyscore"
        | "zremrangebylex" | "zrangestore" | "zunionstore" | "zinterstore" | "zdiffstore"
        | "xadd" | "xdel" | "xtrim" | "xack" | "xclaim" | "xautoclaim" | "xreadgroup"
        | "xsetid" | "setbit" | "bitop" | "bitfield" | "pfadd" | "pfmerge" | "geoadd"
        | "georadius" | "georadiusbymember" | "geosearchstore" | "restore" | "restore-asking"
        | "expiremember" => W,
        // Bulk destruction.
        "flushall" | "flushdb" | "swapdb" => WA,
        // Administration.
        "shutdown" | "save" | "bgsave" | "bgrewriteaof" | "debug" | "replicaof" | "slaveof"
        | "failover" | "sync" | "psync" | "wait" | "waitaof" | "migrate" => A,
        // Scripting: arbitrary Lua we cannot see.
        "eval" | "evalsha" | "fcall" => WU,
        "eval_ro" | "evalsha_ro" | "fcall_ro" => U,
        _ => U,
    }
}
