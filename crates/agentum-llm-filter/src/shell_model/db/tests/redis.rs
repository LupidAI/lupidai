use super::*;

const R: &[&str] = &["read"];
const W: &[&str] = &["write"];
const WA: &[&str] = &["write", "admin"];
const A: &[&str] = &["admin"];
const U: &[&str] = &["unknown"];
const RS: &[&str] = &["read", "sensitive"];
const WU: &[&str] = &["write", "unknown"];

#[test]
fn command_table() {
    let cases: &[(&[&str], &[&str])] = &[
        // --- infra must-haves: reads ---
        (&["INFO", "replication"], R),
        (&["CONFIG", "GET", "maxmemory"], R),
        (&["SLOWLOG", "GET", "10"], R),
        (&["SCAN", "0"], R),
        // --- more reads ---
        (&["INFO"], R),
        (&["info", "memory"], R),
        (&["PING"], R),
        (&["ECHO", "x"], R),
        (&["TIME"], R),
        (&["LASTSAVE"], R),
        (&["ROLE"], R),
        (&["DBSIZE"], R),
        (&["GET", "k"], R),
        (&["MGET", "a", "b"], R),
        (&["GETRANGE", "k", "0", "5"], R),
        (&["STRLEN", "k"], R),
        (&["EXISTS", "k"], R),
        (&["TYPE", "k"], R),
        (&["TTL", "k"], R),
        (&["PTTL", "k"], R),
        (&["HGET", "h", "f"], R),
        (&["HGETALL", "h"], R),
        (&["HKEYS", "h"], R),
        (&["HLEN", "h"], R),
        (&["LRANGE", "l", "0", "-1"], R),
        (&["LLEN", "l"], R),
        (&["LINDEX", "l", "0"], R),
        (&["SCARD", "s"], R),
        (&["SMEMBERS", "s"], R),
        (&["SISMEMBER", "s", "x"], R),
        (&["ZRANGE", "z", "0", "-1"], R),
        (&["ZCARD", "z"], R),
        (&["ZSCORE", "z", "m"], R),
        (&["XRANGE", "x", "-", "+"], R),
        (&["XLEN", "x"], R),
        (&["XINFO", "STREAM", "x"], R),
        (&["SSCAN", "s", "0"], R),
        (&["HSCAN", "h", "0"], R),
        (&["RANDOMKEY"], R),
        (&["DUMP", "k"], R),
        (&["KEYS", "*"], R),
        (&["CLIENT", "LIST"], R),
        (&["CLIENT", "INFO"], R),
        (&["CLIENT", "GETNAME"], R),
        (&["MEMORY", "USAGE", "k"], R),
        (&["MEMORY", "STATS"], R),
        (&["OBJECT", "ENCODING", "k"], R),
        (&["OBJECT", "FREQ", "k"], R),
        (&["CLUSTER", "INFO"], R),
        (&["CLUSTER", "NODES"], R),
        (&["CLUSTER", "SLOTS"], R),
        (&["ACL", "WHOAMI"], R),
        (&["ACL", "CAT"], R),
        (&["COMMAND", "COUNT"], R),
        (&["COMMAND", "INFO", "get"], R),
        (&["COMMAND"], R),
        (&["LATENCY", "LATEST"], R),
        (&["SLOWLOG", "LEN"], R),
        (&["MODULE", "LIST"], R),
        (&["SCRIPT", "EXISTS", "abc"], R),
        (&["PUBSUB", "CHANNELS"], R),
        (&["SUBSCRIBE", "c"], R),
        (&["SELECT", "2"], R),
        (&["sort", "l"], R),
        (&["SENTINEL", "masters"], R),
        (&["SENTINEL", "get-master-addr-by-name", "m"], R),
        (&["config", "get", "*"], R),
        (&["Config", "Get", "maxmemory"], R),
        // --- sensitive ---
        (&["ACL", "LIST"], RS),
        (&["ACL", "GETUSER", "default"], RS),
        (&["ACL", "LOG"], RS),
        (&["MONITOR"], RS),
        // --- writes / admin ---
        (&["FLUSHALL"], WA),
        (&["flushall"], WA),
        (&["FlushAll", "ASYNC"], WA),
        (&["FLUSHDB"], WA),
        (&["CONFIG", "SET", "maxmemory", "1"], A),
        (&["config", "set", "save", ""], A),
        (&["CONFIG", "REWRITE"], A),
        (&["CONFIG", "RESETSTAT"], A),
        (&["SHUTDOWN"], A),
        (&["SHUTDOWN", "NOSAVE"], A),
        (&["DEL", "k"], W),
        (&["UNLINK", "k"], W),
        (&["SET", "k", "v"], W),
        (&["SETEX", "k", "10", "v"], W),
        (&["MSET", "a", "1", "b", "2"], W),
        (&["INCR", "c"], W),
        (&["EXPIRE", "k", "10"], W),
        (&["RENAME", "a", "b"], W),
        (&["HSET", "h", "f", "v"], W),
        (&["HDEL", "h", "f"], W),
        (&["LPUSH", "l", "x"], W),
        (&["RPOP", "l"], W),
        (&["SADD", "s", "x"], W),
        (&["SREM", "s", "x"], W),
        (&["ZADD", "z", "1", "m"], W),
        (&["XADD", "x", "*", "a", "1"], W),
        (&["PUBLISH", "c", "m"], W),
        (&["RESTORE", "k", "0", "x"], W),
        (&["sort", "l", "STORE", "dst"], W),
        (&["EVAL", "return 1", "0"], WU),
        (&["EVALSHA", "abc", "0"], WU),
        (&["FCALL", "f", "0"], WU),
        (&["DEBUG", "SLEEP", "0"], A),
        (&["DEBUG", "SEGFAULT"], A),
        (&["REPLICAOF", "h", "6379"], A),
        (&["REPLICAOF", "NO", "ONE"], A),
        (&["SLAVEOF", "h", "6379"], A),
        (&["FAILOVER"], A),
        (&["BGSAVE"], A),
        (&["SAVE"], A),
        (&["BGREWRITEAOF"], A),
        (&["CLIENT", "KILL", "ID", "3"], A),
        (&["CLIENT", "PAUSE", "1000"], A),
        (&["ACL", "SETUSER", "u", "on"], A),
        (&["ACL", "DELUSER", "u"], A),
        (&["ACL", "LOG", "RESET"], A),
        (&["SLOWLOG", "RESET"], A),
        (&["LATENCY", "RESET"], A),
        (&["SCRIPT", "FLUSH"], A),
        (&["FUNCTION", "LOAD", "code"], WA),
        (&["FUNCTION", "FLUSH"], WA),
        (&["CLUSTER", "RESET"], A),
        (&["CLUSTER", "FAILOVER"], A),
        (&["MODULE", "LOAD", "/x.so"], A),
        (&["XGROUP", "CREATE", "x", "g", "$"], W),
        (&["SENTINEL", "failover", "m"], A),
        (&["SWAPDB", "0", "1"], WA),
        (&["MIGRATE", "h", "1", "k", "0", "10"], A),
        // --- unknown ---
        (&["FROBNICATE"], U),
        (&["CONFIG"], U),
        (&["CLIENT"], U),
        (&["CONFIG", "FROB"], U),
        (&["CLUSTER", "FROB"], U),
        (&["JSON.GET", "k"], U),
        (&["EVAL_RO", "return 1", "0"], U),
        (&["INFO replication"], U),
    ];
    assert!(cases.len() >= 60);
    let mut fails = Vec::new();
    for (args, want) in cases {
        let f = run("redis-cli", args);
        assert_vocab(&f);
        expect(&f, want, &args.join(" "), &mut fails);
    }
    done(fails);
}

#[test]
fn options_before_command() {
    let f = run(
        "redis-cli",
        &[
            "-h",
            "r1",
            "-p",
            "6380",
            "-n",
            "3",
            "-a",
            "SeCrEt",
            "INFO",
            "replication",
        ],
    );
    assert_classes(&f, &["read"], "opts");
    assert!(f.hosts.contains("r1:6380"));
    assert!(f.databases.contains("3"));
    assert!(!json(&f).to_lowercase().contains("secret"));

    let f = run(
        "redis-cli",
        &[
            "--user", "u", "--pass", "p", "--tls", "--cacert", "/c.pem", "ping",
        ],
    );
    assert_classes(&f, &["read"], "tls opts");

    let f = run("redis-cli", &["-r", "3", "-i", "1", "info"]);
    assert_classes(&f, &["read"], "-r -i");
    assert!(f.ops.contains("info"));

    let f = run("redis-cli", &["-u", "redis://user:pass@h:6380/2", "PING"]);
    assert!(f.hosts.contains("h:6380"));
    assert!(f.databases.contains("2"));
    let j = json(&f);
    assert!(!j.contains("user") && !j.contains("pass"));

    let f = run(
        "redis-cli",
        &["-u", "rediss://:p@Cache.Example/0", "get", "k"],
    );
    assert!(f.hosts.contains("cache.example"));

    let f = run("redis-cli", &["-s", "/var/run/redis.sock", "ping"]);
    assert!(f.hosts.contains("unix:/var/run/redis.sock"));

    // Arguments after the command are not options.
    let f = run("redis-cli", &["get", "-h"]);
    assert_classes(&f, &["read"], "dash arg after command");
    assert!(f.hosts.is_empty());
}

#[test]
fn ops_are_lowercase_with_subcommand() {
    let f = run("redis-cli", &["CONFIG", "GET", "maxmemory"]);
    assert!(f.ops.contains("config get"), "{:?}", f.ops);
    let f = run("redis-cli", &["Client", "List"]);
    assert!(f.ops.contains("client list"));
    let f = run("redis-cli", &["FLUSHALL"]);
    assert!(f.ops.contains("flushall"));
}

#[test]
fn modes() {
    let cases: &[(&[&str], &[&str])] = &[
        (&["--scan"], R),
        (&["--scan", "--pattern", "user:*", "--count", "100"], R),
        (&["--bigkeys"], R),
        (&["--memkeys"], R),
        (&["--hotkeys"], R),
        (&["--stat"], R),
        (&["--latency"], R),
        (&["--latency-history"], R),
        (&["--latency-dist"], R),
        (&["--intrinsic-latency", "5"], R),
        (&["--version"], R),
        (&["--pipe"], W),
        (&["--lru-test", "100"], W),
        (&["--eval", "script.lua"], WU),
        (&["--eval", "script.lua", "k1", ",", "a1"], WU),
        (&["--rdb", "dump.rdb"], W),
        (&["--functions-rdb", "f.rdb"], W),
        (&["--cluster", "info", "h:7000"], R),
        (&["--cluster", "check", "h:7000"], R),
        (&["--cluster", "create", "h1:7000", "h2:7000"], A),
        (&["--cluster", "reshard", "h:7000"], A),
        (&["--cluster", "frob", "h:7000"], U),
        (&["--cluster", "call", "h:7000", "flushall"], WA),
        (&["--cluster", "call", "h:7000", "info"], R),
    ];
    let mut fails = Vec::new();
    for (args, want) in cases {
        let f = run("redis-cli", args);
        assert!(!f.interactive, "{args:?}");
        expect(&f, want, &args.join(" "), &mut fails);
    }
    done(fails);
    let f = run("redis-cli", &["--rdb", "dump.rdb"]);
    assert!(f.files_write.contains("dump.rdb"));
    let f = run("redis-cli", &["--eval", "script.lua"]);
    assert!(f.files_exec.contains("script.lua"));
    let f = run("redis-cli", &["--cluster", "info", "h1:7000"]);
    assert!(f.hosts.contains("h1:7000"));
}

#[test]
fn dash_x_is_unknown() {
    let f = run("redis-cli", &["-x", "set", "k"]);
    assert_classes(&f, &["write", "unknown"], "-x");
}

#[test]
fn stdin_commands() {
    let f = run_stdin(
        "redis-cli",
        &["-h", "h"],
        "INFO replication\nCONFIG GET maxmemory\nPING\n",
    );
    assert_classes(&f, &["read"], "reads");
    let f = run_stdin("redis-cli", &["-h", "h"], "GET a\nFLUSHALL\n");
    assert_classes(&f, &["read", "write", "admin"], "mixed");
    let f = run_stdin("redis-cli", &[], "SET k \"a b\"\n");
    assert_classes(&f, &["write"], "quoted");
    let f = run_stdin("redis-cli", &[], "SET k \"unterminated\n");
    assert!(f.classes.contains("unknown"));
    let f = run_stdin("redis-cli", &[], "\n\n");
    assert_classes(&f, &["unknown"], "blank stdin");
    // A command on the command line wins over stdin.
    let f = run_stdin("redis-cli", &["ping"], "FLUSHALL\n");
    assert_classes(&f, &["read"], "argv beats stdin");
}
