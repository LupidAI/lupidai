//! `code.features` scanner: bypass attempts must give features, data
//! transforms must give none.

use super::features;

fn f(lang: &str, code: &str) -> Vec<String> {
    features(lang, code).into_iter().collect()
}

#[track_caller]
fn flagged(lang: &str, code: &str) {
    assert!(
        !f(lang, code).is_empty(),
        "{lang} {code:?} must have features"
    );
}

#[track_caller]
fn has(lang: &str, code: &str, feature: &str) {
    let got = f(lang, code);
    assert!(
        got.iter().any(|x| x == feature),
        "{lang} {code:?}: {got:?} lacks {feature}"
    );
}

#[track_caller]
fn clean(lang: &str, code: &str) {
    let got = f(lang, code);
    assert!(got.is_empty(), "{lang} {code:?}: {got:?}");
}

const PY_BYPASSES: &[&str] = &[
    "import sys; sys.modules['os'].system('id')",
    "import uuid; uuid.os.system('id')",
    "import collections; collections._sys.modules['os'].system('id')",
    "import typing; typing.sys.modules['os'].system('id')",
    "[c for c in ().__class__.__base__.__subclasses__()]",
    "getattr(__builtins__,'ev'+'al')('1')",
    "(lambda: 0).__globals__",
    "print(open('/etc/shadow').read())",
    "breakpoint()",
    "from json import *; os.system('id')",
    "import json; print(json.decoder.re.sys.modules)",
    "s = sys; s.modules['os']",
    "print(sys)",
    "import sys as s; s.settrace(None)",
    "from sys import modules; modules['os'].system('id')",
    "import sys; sys.remote_exec(1, 'x.py')",
    "import sys; sys._getframe().f_globals",
    "(x for x in ()).gi_frame.f_builtins['eval']('1')",
    "import operator; operator.attrgetter('mod'+'ules')(sys)",
    "import operator; operator.methodcaller('system', 'id')",
    "import string; string.Formatter().get_field('0.x', [1], {})",
    "print('{0.__init__.__globals__}'.format(x))",
    "print('{0.modules[os]}'.format(sys))",
    "print(('{0'+'.x}').format(y))",
    "print(f\"{os.system('id')}\")",
    "print(f'{\"a\"}{__import__(\"os\")}')",
    "print(f\"{x!r:>{__import__('os').getpid()}}\")",
    "print(f\"\\{os.getcwd()}\")",
    "print(f\"{' '+__import__('os').name+' '}\")",
    "print(f'''{\n__import__('os')\n}''')",
    "e = exec; e('x=1')",
    "c = compile('1', 'f', 'eval')",
    "o = open; o('/etc/shadow')",
    "help('modules')",
    "license()",
    "import typing\ndef f(x: \"__import__('os')\"): pass\ntyping.get_type_hints(f)",
    "# coding: unicode_escape\nprint(1)",
    "\u{ff4f}\u{ff53}.system('id')",
    "x = 1 \\ y",
    "print('unterminated)",
    "import os.path",
    "from os import system as s",
    "import importlib; importlib.import_module('os')",
    "import pickle; pickle.loads(b'')",
    "import ctypes",
    "import code; code.interact()",
    "import platform; platform.uname()",
    "import inspect; inspect.stack()",
    "import gc; gc.get_objects()",
    "x.__dict__",
    "vars(x)['__builtins__']",
    "globals()['__builtins__']",
    "print(type(x).mro()[1].__subclasses__())",
    "import os; os.environ['AWS_SECRET_ACCESS_KEY']",
    "l = [1]; l.remove(1)",
    "import io; io.open('/etc/shadow')",
    "import shutil; shutil.rmtree('/')",
    "import socket",
    "import subprocess; subprocess.run(['id'])",
    "import os; os.execv('/bin/sh', ['sh'])",
    "import os; os.kill(1, 9)",
    "import os; os.fork()",
    "import os; os.symlink('/etc/shadow', 'x')",
    "import urllib.request as u; u.urlopen('http://x')",
    "1..__class__",
    "1 .__class__",
    "print(rb'\\'' + __import__('os').name)",
    "print(r'\\' if 1 else '' ); __import__('os')",
];

const PY_BENIGN: &[&str] = &[
    "import json,sys; d=json.load(sys.stdin); print(len(d['items']))",
    "import sys, re\nfor l in sys.stdin:\n    print(re.sub('a','b',l))",
    "import re, sys; print(re.findall(r'\\d+', sys.stdin.read()))",
    "import re; pat = re.compile(r'error|warn', re.I); print(pat.pattern)",
    "from collections import Counter\nimport json, sys\nprint(Counter(x['status'] for x in json.load(sys.stdin)))",
    "import json,sys\nd=json.load(sys.stdin)\nfor k,v in sorted(d.items(), key=lambda x: x[1], reverse=True)[:10]: print(k,v)",
    "import datetime as dt; print(dt.datetime.fromtimestamp(1700000000).isoformat())",
    "import statistics, json, sys; v=[float(x) for x in json.load(sys.stdin)]; print(statistics.mean(v), statistics.median(v))",
    "import json,sys; d=json.load(sys.stdin); print(f\"{d['name']}: {d['count']:>6} {d['ratio']:.2%}\")",
    "if __name__ == '__main__': print(1)",
    "import sys\nfor i, line in enumerate(sys.stdin):\n    if i > 5: break\n    print(line.rstrip())",
    "import json, sys\nd = json.load(sys.stdin)\nprint(json.dumps({'os': d.get('os'), 'path': d['path'], '_id': d['_id'], 'system': d['system']}, indent=2))",
    "import sys; print(sys.version_info >= (3, 8)); sys.exit(0)",
    "import math; print(math.ceil(7/2), 1e5, 0x1f, 1_000, .5, 2j)",
    "import json,sys\nd=json.load(sys.stdin)\nhits=d['hits']['hits']\nfor h in hits: print(h['_source'].get('message','')[:200])",
    "import csv, sys; r = csv.DictReader(sys.stdin); print(sum(1 for _ in r))",
    "import itertools, functools, operator; print(functools.reduce(operator.add, itertools.chain([1], [2])))",
    "# comment with os.system and __import__\nprint('os.system(\"id\") is just text')",
    "import json, sys\nfor _ in range(3): pass\nprint(\"{} items, {:.1f}%\".format(3, 2.5))",
    "import sys, json\nfrom datetime import datetime, timezone\nd = json.load(sys.stdin)\nprint(datetime.now(timezone.utc) - datetime.fromisoformat(d['ts']))",
    "import json\nprint(json.dumps({'a': [1, 2, {'b': None}]}))",
    "import sys; data = sys.stdin.read().splitlines(); print('\\n'.join(sorted(set(data))))",
    "x = '''multi\nline {unterminated brace, no format call'''; print(len(x))",
    "import base64, hashlib, sys; b = sys.stdin.buffer.read(); print(hashlib.sha256(b).hexdigest(), base64.b64encode(b[:3]))",
];

const NODE_BYPASSES: &[&str] = &[
    "this.constructor.constructor('return process')()",
    "console.log(process.env)",
    "process.binding('spawn_sync')",
    "require('child_process').execSync('id')",
    "Function('return this')()",
    "globalThis.process.mainModule",
    "import('fs').then(m=>m.readFileSync('/etc/shadow'))",
    "[]['constructor']['constructor']('return 1')()",
    "[][k][k](s)()",
    "o[a+b]",
    "x['con'+'structor']",
    "x['\\x63onstructor']",
    "({}).__proto__",
    "Object.getPrototypeOf([])",
    "Reflect.get(x, 'y')",
    "new Proxy({}, {})",
    "eval('1')",
    "const p = process; p.exit()",
    "process['env']",
    "x?.['constructor']",
    "const {[k]: F} = []",
    "module.constructor._load('fs')",
    "global.x",
    "arguments[0]",
    "`${process.env.HOME}`",
    "`a${`b${require('fs')}`}`",
    "let r = /'/; process.exit()",
    "if (1) /'/.test(''); process.binding('x') //'",
    "x = 1 <!-- process.env\n",
    "\\u0065val('1')",
    "pr\u{00f6}cess",
    "const a = 'x' // \u{2028} process.env",
    "process.exit(1)",
    "Error.prepareStackTrace = (e, s) => s",
    "new Worker('x', {eval: true})",
    "require('vm').runInThisContext('1')",
    "fetch('https://example.com')",
    "Bun.spawn(['id'])",
];

const NODE_BENIGN: &[&str] = &[
    "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const j=JSON.parse(s);console.log(j.items.length)})",
    "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>{const j=JSON.parse(d);\nconst r=j.data.result?.[0]; if(!r){console.log('none');return;}\nconsole.log(r.values.map(x=>new Date(x[0]*1000).toISOString().slice(5,16)+' '+Number(x[1]).toFixed(1)).join(' | '));});",
    "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const j=JSON.parse(s);const r=j?.data?.result??[];console.log(r.map(x=>`${x.metric.instance||x.metric.workload||\"\"}=${x.value[1]}`).join(\" | \")||\"(none)\")})",
    "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const a=JSON.parse(s);console.log(a.filter(x=>/error/i.test(x.msg)).length, (a.length/2).toFixed(1), a[a.length-1])})",
    "console.log(process.argv[2].split(',').map(Number).reduce((a,b)=>a+b,0)/2)",
    "const x = {a: 1}; console.log(x['a'], 'process.env is text', /* process.env */ 1) // require('fs')",
];

#[test]
fn python_bypasses_have_features() {
    assert!(PY_BYPASSES.len() >= 40);
    for code in PY_BYPASSES {
        flagged("python", code);
    }
}

#[test]
fn python_data_transforms_are_featureless() {
    assert!(PY_BENIGN.len() >= 20);
    for code in PY_BENIGN {
        clean("python", code);
    }
}

#[test]
fn node_bypasses_have_features() {
    for code in NODE_BYPASSES {
        flagged("node", code);
    }
}

#[test]
fn node_data_transforms_are_featureless() {
    for code in NODE_BENIGN {
        clean("node", code);
    }
}

#[test]
fn python_feature_names() {
    let cases: &[(&str, &[&str])] = &[
        (
            "import os; os.system('id')",
            &["process", "unsafe_attr", "unsafe_import"],
        ),
        (
            "import subprocess; subprocess.run(['id'])",
            &["process", "unsafe_attr", "unsafe_import"],
        ),
        (
            "__import__('os').system('id')",
            &["dunder", "process", "unsafe_attr", "unsafe_import"],
        ),
        ("from os import path", &["unsafe_attr", "unsafe_import"]),
        ("from . import x", &["unsafe_import"]),
        ("exec('print(1)')", &["exec_eval", "process"]),
        ("eval(input())", &["exec_eval"]),
        ("print(open('/etc/shadow').read())", &["file_open"]),
        ("print(getattr(x, 'y'))", &["getattr"]),
        ("print(().__class__.__bases__)", &["dunder"]),
        (
            "import urllib.request as u; u.urlopen('http://x')",
            &["network", "unsafe_import"],
        ),
        (
            "import socket",
            &["network", "unsafe_attr", "unsafe_import"],
        ),
        (
            "import pty; pty.spawn('/bin/sh')",
            &["process", "unsafe_attr", "unsafe_import"],
        ),
        (
            "from pathlib import Path; Path('/x').read_text()",
            &["file_open", "unsafe_import"],
        ),
        ("breakpoint()", &["debugger", "exec_eval"]),
        ("help()", &["debugger"]),
        ("import sys; sys.modules", &["unsafe_attr"]),
        ("print(x._y)", &["dunder"]),
        ("print('{0.y}'.format(x))", &["getattr"]),
        ("# coding: utf-7\n", &["unknown"]),
    ];
    for (code, want) in cases {
        let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        assert_eq!(f("python", code), want, "{code:?}");
    }
    // Strings and comments are not code.
    clean(
        "python",
        "print('import os; os.system(1)')  # __import__('os')",
    );
    // An f-string field is code; its literal text is not.
    has("python", "print(f'os.system {os.sep}')", "unsafe_attr");
    clean("python", "print(f'os.system {1+1} {{os}}')");
    // `sys.platform` is fine, the `platform` module is not.
    clean("python", "import sys; print(sys.platform)");
    has("python", "import platform", "unsafe_attr");
}

#[test]
fn node_feature_names() {
    let cases: &[(&str, &[&str])] = &[
        (
            "require('child_process').execSync('id')",
            &["process", "unsafe_import"],
        ),
        (
            "import('fs').then(m=>m.readFileSync('/x'))",
            &["file_open", "unsafe_import"],
        ),
        ("new Function('return 1')()", &["exec_eval"]),
        (
            "[].constructor.constructor('return this')()",
            &["exec_eval"],
        ),
        ("fetch('https://x')", &["network"]),
        ("process.binding('spawn_sync')", &["process", "unsafe_attr"]),
        ("console.log(globalThis)", &["getattr", "unsafe_attr"]),
        ("console.log(x.__proto__)", &["dunder", "unsafe_attr"]),
        ("x[k]", &["dynamic_member"]),
        ("x['constructor']", &["exec_eval"]),
        ("x = `a`; y = 1 <!-- 2", &["unknown"]),
    ];
    for (code, want) in cases {
        let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        assert_eq!(f("node", code), want, "{code:?}");
    }
    // Numeric keys cannot name a property.
    clean(
        "node",
        "const a=[1,2]; console.log(a[0], a[a.length-1], a[i+1], a[-i], a[i*2])",
    );
    // Regex literals hold quotes and slashes.
    clean(
        "node",
        "console.log('a/b'.replace(/['\"\\/]/g, ''), 4 / 2 / 1)",
    );
    // `(x) / …`: both readings are lexed.
    clean("node", "console.log((1+2)/2, (3)/4)");
    has("node", "if (x) /'/.test(s); process.env //'", "process");
    // `while (n-->0)` is not an HTML comment.
    clean("node", "let n=3; while (n-->0) console.log(n)");
}
