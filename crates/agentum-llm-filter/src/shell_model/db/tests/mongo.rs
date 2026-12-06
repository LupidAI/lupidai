use super::*;

const R: &[&str] = &["read"];
const W: &[&str] = &["write"];
const WA: &[&str] = &["write", "admin"];
const A: &[&str] = &["admin"];
const U: &[&str] = &["unknown"];
const RU: &[&str] = &["read", "unknown"];

fn eval(code: &str) -> DbFacts {
    run("mongosh", &["--eval", code])
}

#[test]
fn eval_table() {
    let cases: &[(&str, &[&str])] = &[
        // --- infra must-haves: reads ---
        ("rs.conf()", R),
        ("rs.status()", R),
        ("db.adminCommand({replSetGetStatus:1})", R),
        ("db.adminCommand({ replSetGetStatus: 1 })", R),
        ("db.serverStatus()", R),
        // --- more reads ---
        ("db.stats()", R),
        ("db.version()", R),
        ("db.hostInfo()", R),
        ("db.isMaster()", R),
        ("db.hello()", R),
        ("db.currentOp()", R),
        ("db.getCollectionNames()", R),
        ("db.getCollectionInfos()", R),
        ("db.getName()", R),
        ("db.getUsers()", R),
        ("db.getRoles()", R),
        ("db.getReplicationInfo()", R),
        ("db.getProfilingStatus()", R),
        ("rs.printReplicationInfo()", R),
        ("rs.printSecondaryReplicationInfo()", R),
        ("rs.isMaster()", R),
        ("rs.hello()", R),
        ("sh.status()", R),
        ("db.users.find({a:1})", R),
        ("db.users.find({a:1}).limit(5).toArray()", R),
        ("db.users.find().sort({a:-1}).skip(2).limit(10).pretty()", R),
        ("db.users.findOne()", R),
        ("db.users.countDocuments({})", R),
        ("db.users.estimatedDocumentCount()", R),
        ("db.users.count()", R),
        ("db.users.distinct(\"a\")", R),
        ("db.users.getIndexes()", R),
        ("db.users.stats()", R),
        ("db.users.totalSize()", R),
        ("db.users.find().explain(\"executionStats\")", R),
        ("db.users.find().count()", R),
        ("db.users.find().itcount()", R),
        (
            "db.users.aggregate([{$match:{a:1}},{$group:{_id:\"$b\",n:{$sum:1}}}])",
            R,
        ),
        ("db.users.aggregate([{$match:{}}]).toArray()", R),
        ("db.getSiblingDB(\"admin\").runCommand({ping:1})", R),
        ("db.getSiblingDB('admin').getUsers()", R),
        ("db['my-coll'].findOne()", R),
        ("db.getCollection(\"x\").find()", R),
        ("db.fs.files.find()", R),
        ("printjson(db.serverStatus())", R),
        ("printjson(rs.status())", R),
        ("print(\"hello\")", R),
        ("JSON.stringify(db.stats())", R),
        ("EJSON.stringify(db.stats())", R),
        ("db.runCommand({listCollections:1})", R),
        ("db.adminCommand(\"listDatabases\")", R),
        ("db.adminCommand({serverStatus:1, repl:0})", R),
        ("db.adminCommand({listDatabases:1})", R),
        ("db.runCommand({ping:1})", R),
        ("db.runCommand({buildInfo:1})", R),
        ("db.getMongo().getDBNames()", R),
        ("db.serverStatus().connections", R),
        ("db.serverStatus().connections.current", R),
        ("db.users.getIndexes().length", R),
        (
            "db.users.find({_id: ObjectId(\"507f1f77bcf86cd799439011\")})",
            R,
        ),
        (
            "db.logs.find({ts: {$gt: ISODate(\"2020-01-01T00:00:00Z\")}})",
            R,
        ),
        ("db.logs.find({ts: {$gt: new Date(\"2020-01-01\")}})", R),
        ("db.users.find({name: /^a/i})", R),
        ("db.users.find({n: NumberLong(5)})", R),
        (
            "db.users.find({\"a.b\": {$in: [1,2,3]}, c: null, d: true})",
            R,
        ),
        ("db.users.find({a: -1.5e3})", R),
        ("db.users.find({a: 0x1F})", R),
        ("db.users.find({ a: 1, }) // trailing comma and comment", R),
        ("// leading comment\ndb.users.find()", R),
        ("/* block */ db.users.find()", R),
        ("db.a.find(); db.b.find()", R),
        ("db.a.find()\ndb.b.find()", R),
        ("db.users\n  .find({a:1})\n  .limit(1)", R),
        ("db", R),
        ("db.users", R),
        ("quit()", R),
        ("exit", R),
        ("use admin", R),
        ("show dbs", R),
        ("show collections", R),
        ("DB.users.find()", U),
        // --- writes / admin ---
        ("db.createUser({user:'u',pwd:'p',roles:[]})", A),
        ("db.dropUser('u')", A),
        ("db.grantRolesToUser('u',['root'])", A),
        ("db.users.drop()", WA),
        ("db.dropDatabase()", WA),
        ("db.getSiblingDB('x').dropDatabase()", WA),
        ("db.createCollection('c')", WA),
        ("db.users.createIndex({a:1})", WA),
        ("db.users.dropIndex('a_1')", WA),
        ("db.users.renameCollection('b')", WA),
        ("db.users.insertOne({a:1})", W),
        ("db.users.insertMany([{a:1},{a:2}])", W),
        ("db.users.insert({a:1})", W),
        ("db.users.updateOne({a:1},{$set:{b:2}})", W),
        ("db.users.updateMany({}, {$set:{a:1}})", W),
        ("db.users.replaceOne({a:1},{a:2})", W),
        ("db.users.update({a:1},{b:2})", W),
        ("db.users.deleteOne({a:1})", W),
        ("db.users.deleteMany({})", W),
        ("db.users.remove({})", W),
        ("db.users.save({a:1})", W),
        ("db.users.findOneAndUpdate({}, {$set:{a:1}})", W),
        ("db.users.findOneAndDelete({})", W),
        ("db.users.findAndModify({query:{},remove:true})", W),
        ("db.users.bulkWrite([])", W),
        ("rs.reconfig({})", A),
        ("rs.add('h:27017')", A),
        ("rs.remove('h:27017')", A),
        ("rs.stepDown()", A),
        ("rs.freeze(30)", A),
        ("rs.initiate()", A),
        ("db.users.aggregate([{$match:{}},{$out:'x'}])", W),
        ("db.users.aggregate([{$merge:{into:'y'}}])", W),
        ("db.users.aggregate([{$merge:{into:{db:'d',coll:'c'}}}])", W),
        ("db.adminCommand({shutdown:1})", A),
        ("db.shutdownServer()", A),
        ("db.adminCommand({setParameter:1, logLevel:1})", A),
        ("db.adminCommand({fsync:1})", A),
        ("db.adminCommand({replSetReconfig:{}})", A),
        ("db.adminCommand({replSetStepDown:60})", A),
        ("db.runCommand({dropDatabase:1})", WA),
        ("db.runCommand({drop:'c'})", WA),
        ("db.runCommand({createIndexes:'c', indexes:[]})", WA),
        ("db.runCommand({insert:'c', documents:[{a:1}]})", W),
        ("db.runCommand({delete:'c', deletes:[]})", W),
        ("db.runCommand({createUser:'u', pwd:'p', roles:[]})", A),
        (
            "db.runCommand({aggregate:'c', pipeline:[{$out:'x'}], cursor:{}})",
            W,
        ),
        (
            "db.runCommand({aggregate:'c', pipeline:[{$match:{}}], cursor:{}})",
            R,
        ),
        ("db.fsyncLock()", A),
        ("db.fsyncUnlock()", A),
        ("db.setProfilingLevel(2)", A),
        ("db.killOp(123)", A),
        ("sh.addShard('x/h:27017')", A),
        ("sh.enableSharding('d')", A),
        ("sh.shardCollection('d.c', {a:1})", A),
        // --- unknown / obfuscation ---
        ("var x = 1", U),
        ("let x = db.users.find()", U),
        ("const x = 1", U),
        ("x = 1", U),
        ("db['dr'+'op']()", U),
        ("db['drop']()", U),
        ("this.db.dropDatabase()", U),
        ("eval(\"db.dropDatabase()\")", U),
        ("load('x.js')", U),
        ("require('fs')", U),
        ("new Function('x')()", U),
        ("Function('return 1')()", U),
        ("Mongo('h')", U),
        ("connect('h/db')", U),
        ("new Mongo('h')", U),
        ("db.eval('x')", U),
        ("db.users.find().forEach(function(d){})", U),
        ("db.users.find().forEach(d => printjson(d))", U),
        ("db.users.find().map(x => x)", U),
        ("`db.users.find()`", U),
        ("for (;;) {}", U),
        ("if (true) db.users.find()", U),
        ("while(1) {}", U),
        ("(function(){ db.dropDatabase() })()", U),
        ("db.users.find()[0].drop()", RU),
        ("db.adminCommand({unknownCmd:1})", U),
        ("db.runCommand({})", U),
        ("db.runCommand(x)", U),
        ("db.getSiblingDB(x).dropDatabase()", U),
        ("db.users.frobnicate()", U),
        ("db.users.find().frobnicate()", RU),
        ("db.frobnicate()", U),
        ("rs.frobnicate()", U),
        ("db.users.find(", U),
        ("db.users.find({a:})", U),
        ("db.users.find({a})", U),
        ("db.users.find({...x})", U),
        ("db.users.find({[k]: 1})", U),
        ("db.users.find({a: x})", U),
        ("db.users.find({a: 1n})", U),
        ("db.users.find({a: Date.now()})", U),
        ("db.users?.find()", RU),
        ("db.users.find() && db.users.drop()", RU),
        ("db.users.find() || db.users.drop()", RU),
        ("db.users.find(), db.users.drop()", RU),
        ("db.a.find() db.b.drop()", RU),
        ("1 + 1", U),
        ("'x'", U),
        ("print(x)", U),
        ("sleep(1000)", U),
        ("show frobs", U),
        ("db.getSiblingDB()", U),
        ("db.getMongo().getDB(x)", U),
        ("db.getMongo().frob()", U),
        ("db.getMongo()", U),
    ];
    assert!(cases.len() >= 60);
    let mut fails = Vec::new();
    for (code, want) in cases {
        let f = eval(code);
        assert_vocab(&f);
        expect(&f, want, code, &mut fails);
    }
    done(fails);
}

#[test]
fn partial_parse_keeps_earlier_facts_and_adds_unknown() {
    let f = eval("db.users.insertOne({a:1}); var x = 1");
    assert_classes(&f, &["write", "unknown"], "partial");
    let f = eval("db.users.find(); db.users.drop()");
    assert_classes(&f, &["read", "write", "admin"], "union");
}

#[test]
fn eval_repeatable_and_unioned() {
    let f = run(
        "mongosh",
        &["--eval", "rs.status()", "--eval", "db.users.drop()"],
    );
    assert_classes(&f, &["read", "write", "admin"], "two evals");
}

#[test]
fn eval_equals_form() {
    let f = run("mongosh", &["--eval=rs.status()"]);
    assert_classes(&f, &["read"], "--eval=");
    assert!(!f.interactive);
}

#[test]
fn where_and_function_operators_recorded() {
    let f = eval("db.users.find({$where: \"this.a == 1\"})");
    assert_classes(&f, &["read"], "$where");
    assert!(f.functions.contains("$where"));
    let f = eval("db.c.aggregate([{$project:{x:{$function:{body:'x',args:[],lang:'js'}}}}])");
    assert!(f.functions.contains("$function"));
}

#[test]
fn ops_collections_databases() {
    let f = eval("db.getSiblingDB('app').users.insertOne({a:1})");
    assert!(f.ops.contains("insertOne"));
    assert!(f.collections.contains("users"));
    assert!(f.databases.contains("app"));
    let f = eval("db.serverStatus()");
    assert!(f.ops.contains("db.serverStatus"));
    let f = eval("rs.status()");
    assert!(f.ops.contains("rs.status"));
    let f = eval("db.adminCommand({replSetGetStatus:1})");
    assert!(f.ops.contains("adminCommand:replSetGetStatus"));
    let f = eval("db.c.aggregate([{$out:'target'}])");
    assert!(f.collections.contains("target"));
    assert!(f.collections.contains("c"));
    let f = eval("db['a-b'].find()");
    assert!(f.collections.contains("a-b"));
}

#[test]
fn connection_strings() {
    let f = run(
        "mongosh",
        &[
            "mongodb://user:pass@h1:27017,h2/db?replicaSet=x",
            "--eval",
            "rs.status()",
        ],
    );
    assert_eq!(
        f.hosts.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["h1:27017", "h2"]
    );
    assert!(f.databases.contains("db"));
    let j = json(&f);
    assert!(!j.contains("user") && !j.contains("pass"), "{j}");

    let f = run(
        "mongosh",
        &[
            "mongodb+srv://u:p@Cluster0.example.net/prod",
            "--eval",
            "db.stats()",
        ],
    );
    assert!(f.hosts.contains("cluster0.example.net"));
    assert!(f.databases.contains("prod"));

    let f = run(
        "mongosh",
        &["--host", "H1", "--port", "27018", "--eval", "db.stats()"],
    );
    assert!(f.hosts.contains("h1:27018"));

    let f = run(
        "mongosh",
        &["--host", "rs0/h1:27017,h2:27017", "--eval", "db.stats()"],
    );
    assert!(f.hosts.contains("h1:27017") && f.hosts.contains("h2:27017"));
    assert_eq!(f.hosts.len(), 2);

    let f = run("mongosh", &["h3:27017/app", "--eval", "db.stats()"]);
    assert!(f.hosts.contains("h3:27017"));
    assert!(f.databases.contains("app"));

    let f = run("mongosh", &["test", "--eval", "db.stats()"]);
    assert!(f.databases.contains("test"));
    assert!(f.hosts.is_empty());

    let f = run("mongosh", &["--port", "27019", "--eval", "db.stats()"]);
    assert!(f.hosts.contains("localhost:27019"));

    let f = run(
        "mongo",
        &[
            "--quiet",
            "--host",
            "h",
            "-u",
            "a",
            "-p",
            "b",
            "--authenticationDatabase",
            "admin",
            "--eval",
            "rs.status()",
        ],
    );
    assert_classes(&f, &["read"], "legacy mongo");
    assert!(f.hosts.contains("h"));
    assert!(!json(&f).contains("authenticationDatabase"));
}

#[test]
fn password_option_may_be_valueless() {
    let f = run(
        "mongosh",
        &["-u", "a", "-p", "--eval", "rs.status()", "h.example"],
    );
    assert_classes(&f, &["read"], "-p without value");
    assert!(f.hosts.contains("h.example"));
}

#[test]
fn script_files_are_unknown_and_exec() {
    let f = run("mongosh", &["--file", "x.js", "h"]);
    assert_classes(&f, &["unknown"], "--file");
    assert!(f.files_exec.contains("x.js"));
    assert!(f.interactive);
    let f = run("mongosh", &["mongodb://h/db", "script.js"]);
    assert_classes(&f, &["unknown"], "positional js");
    assert!(f.files_exec.contains("script.js"));
    assert!(f.hosts.contains("h"));
    let f = run("mongosh", &["--eval", "rs.status()", "--file", "x.js"]);
    assert_classes(&f, &["read", "unknown"], "eval + file");
    assert!(!f.interactive);
}

#[test]
fn shell_flag_is_interactive() {
    let f = run("mongosh", &["--shell", "--eval", "rs.status()"]);
    assert!(f.interactive);
    assert!(f.classes.contains("read"));
}

#[test]
fn heredoc_stdin() {
    let f = run_stdin(
        "mongosh",
        &["mongodb://h/db"],
        "use admin\ndb.serverStatus()\nshow dbs\nrs.status()\nexit\n",
    );
    assert_classes(&f, &["read"], "read heredoc");
    assert!(f.databases.contains("admin"));
    let f = run_stdin(
        "mongosh",
        &["mongodb://h/db"],
        "db.serverStatus()\ndb.users.drop()\n",
    );
    assert_classes(&f, &["read", "write", "admin"], "mixed heredoc");
    let f = run_stdin("mongosh", &[], "var x = db.users.find().toArray()\n");
    assert_classes(&f, &["unknown"], "js in heredoc");
    // stdin is ignored when --eval is present.
    let f = run_stdin("mongosh", &["--eval", "rs.status()"], "db.dropDatabase()");
    assert_classes(&f, &["read"], "eval wins over stdin");
}

#[test]
fn getsiblingdb_context() {
    let f = eval("db.getSiblingDB('a').getCollectionNames()");
    assert!(f.databases.contains("a"));
    assert_classes(&f, &["read"], "sibling");
    let f = eval("db.getMongo().getDB('b').stats()");
    assert!(f.databases.contains("b"));
    assert_classes(&f, &["read"], "getDB");
}

#[test]
fn explain_wrapper_does_not_hide_writes() {
    let f = eval("db.c.explain('executionStats').find({a:1})");
    assert_classes(&f, &["read"], "explain find");
    let f = eval("db.c.explain().remove({})");
    assert_classes(&f, &["write"], "explain remove still write");
}

#[test]
fn strings_with_keywords_are_just_strings() {
    let f = eval("db.users.find({note: \"db.dropDatabase()\"})");
    assert_classes(&f, &["read"], "keyword inside string");
    let f = eval("print('rs.reconfig({})')");
    assert_classes(&f, &["read"], "print string");
    let f = eval("db.users.find({a: 'it\\'s'})");
    assert_classes(&f, &["read"], "escaped quote");
}

#[test]
fn print_wrapper_does_not_hide_inner_writes() {
    let f = eval("printjson(db.users.drop())");
    assert_classes(&f, &["read", "write", "admin"], "printjson(drop)");
    let f = eval("print(db.users.find().toArray(), 1)");
    assert_classes(&f, &["read"], "print mixed");
}

#[test]
fn chain_forms_with_spacing_and_context() {
    let f = eval("db.getSiblingDB(\"a\").getCollection(\"b\").drop()");
    assert_classes(&f, &["write", "admin"], "sibling + getCollection");
    assert!(f.databases.contains("a"));
    assert!(f.collections.contains("b"));
    let f = eval("db . users . drop ( )");
    assert_classes(&f, &["write", "admin"], "spaced chain");
    let f = eval("db.users.find({a:1}).toArray().length");
    assert_classes(&f, &["read"], "toArray().length");
    let f = eval("db.users.find({\n  a: 1, // c\n  b: [1, 2, 3],\n}).limit(2)");
    assert_classes(&f, &["read"], "multi-line literal");
}
