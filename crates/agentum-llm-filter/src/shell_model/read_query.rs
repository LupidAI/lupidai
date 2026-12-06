//! `net.read_query` / `net.api` / `net.dynamic_path`: is every request of
//! one HTTP-client execution a known READ endpoint of an observability API
//! (Prometheus, Alertmanager, Elasticsearch / OpenSearch, Grafana) for its
//! method? Lets a policy allow read queries that use `POST`.
//!
//! Fail-closed: anything not recognised exactly (an unknown path, a
//! percent-encoded or dot segment, a URL glob, a non-HTTP scheme, a method
//! override header, a config file, `--next`, …) makes `read_query` false.
//!
//! Run-time URL parts: a run-time part in the scheme / authority makes the
//! path unknown (the value may carry `/…?`). In the path, only a segment in
//! an index position (`/<index>/_search`) may be run-time, and only when the
//! endpoint after it is literal; that sets `dynamic_path` too, because a
//! run-time value can contain `/`, `?` or `#` and so move the endpoint — a
//! strict policy also requires `!context.net.dynamic_path`.

use crate::shell_v2::{Part, Word};

use super::NetFacts;

/// Marker for a run-time part inside a URL rendering (a shell argument
/// cannot contain NUL).
const DYN: char = '\u{0}';

/// What the client does besides the plain requests.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ReadOpts {
    /// `curl -g` / `--globoff`: `{}` / `[]` are literal.
    pub globoff: bool,
    /// Something makes the request set unknowable (config file, `--next`,
    /// `--expand-*`, `--request-target`, `wget -i` / `-r`, …).
    pub blocked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Post,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    /// A segment with a run-time part.
    Dyn,
}

/// One endpoint pattern: methods, family, segments.
/// `{i}` index (literal not starting with `_`, or run-time), `{n}` any
/// literal segment, `**` one or more literal segments (last only).
struct Pat {
    get: bool,
    post: bool,
    api: &'static str,
    path: &'static str,
}

const fn gp(api: &'static str, path: &'static str) -> Pat {
    Pat {
        get: true,
        post: true,
        api,
        path,
    }
}
const fn g(api: &'static str, path: &'static str) -> Pat {
    Pat {
        get: true,
        post: false,
        api,
        path,
    }
}
const fn p(api: &'static str, path: &'static str) -> Pat {
    Pat {
        get: false,
        post: true,
        api,
        path,
    }
}

const PROM: &str = "prometheus";
const AM: &str = "alertmanager";
const ES: &str = "elasticsearch";
const GF: &str = "grafana";

const PATTERNS: &[Pat] = &[
    // Prometheus.
    gp(PROM, "/api/v1/query"),
    gp(PROM, "/api/v1/query_range"),
    gp(PROM, "/api/v1/query_exemplars"),
    gp(PROM, "/api/v1/series"),
    gp(PROM, "/api/v1/labels"),
    gp(PROM, "/api/v1/label/{n}/values"),
    gp(PROM, "/api/v1/format_query"),
    gp(PROM, "/api/v1/parse_query"),
    g(PROM, "/api/v1/metadata"),
    g(PROM, "/api/v1/targets"),
    g(PROM, "/api/v1/targets/metadata"),
    g(PROM, "/api/v1/rules"),
    g(PROM, "/api/v1/alerts"),
    g(PROM, "/api/v1/status/**"),
    // Alertmanager (POST is a write).
    g(AM, "/api/v2/alerts"),
    g(AM, "/api/v2/alerts/groups"),
    g(AM, "/api/v2/silences"),
    g(AM, "/api/v2/silence/{n}"),
    g(AM, "/api/v2/status"),
    g(AM, "/api/v2/receivers"),
    // Elasticsearch / OpenSearch.
    gp(ES, "/_search"),
    gp(ES, "/{i}/_search"),
    gp(ES, "/_msearch"),
    gp(ES, "/{i}/_msearch"),
    gp(ES, "/_count"),
    gp(ES, "/{i}/_count"),
    gp(ES, "/_field_caps"),
    gp(ES, "/{i}/_field_caps"),
    gp(ES, "/_search/scroll"),
    gp(ES, "/_sql"),
    gp(ES, "/_plugins/_sql"),
    gp(ES, "/_opendistro/_sql"),
    gp(ES, "/_validate/query"),
    gp(ES, "/{i}/_validate/query"),
    gp(ES, "/{i}/_explain/{n}"),
    gp(ES, "/_cluster/allocation/explain"),
    g(ES, "/_cat"),
    g(ES, "/_cat/**"),
    g(ES, "/_cluster/health"),
    g(ES, "/_cluster/health/**"),
    g(ES, "/_cluster/stats"),
    g(ES, "/_cluster/state"),
    g(ES, "/_cluster/state/**"),
    g(ES, "/_cluster/pending_tasks"),
    g(ES, "/_cluster/settings"),
    g(ES, "/_nodes"),
    g(ES, "/_nodes/**"),
    g(ES, "/_mapping"),
    g(ES, "/{i}/_mapping"),
    g(ES, "/_settings"),
    g(ES, "/{i}/_settings"),
    g(ES, "/_stats"),
    g(ES, "/{i}/_stats"),
    g(ES, "/_tasks"),
    g(ES, "/_tasks/**"),
    g(ES, "/_alias"),
    g(ES, "/_alias/**"),
    g(ES, "/_aliases"),
    g(ES, "/{i}/_doc/{n}"),
    g(ES, "/{i}/_source/{n}"),
    g(ES, "/"),
    // Grafana.
    p(GF, "/api/ds/query"),
    g(GF, "/api/search"),
    g(GF, "/api/dashboards/uid/**"),
    g(GF, "/api/datasources"),
    g(GF, "/api/datasources/**"),
    g(GF, "/api/health"),
    g(GF, "/api/frontend/settings"),
    g(GF, "/api/alertmanager/grafana/api/v2/alerts"),
    g(GF, "/api/prometheus/grafana/api/v1/rules"),
    g(GF, "/api/annotations"),
];

/// Header names that make some servers use another method.
const OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "*",
];

/// Scheme-less hosts curl maps to another protocol.
const GUESSED_PROTOCOL_PREFIXES: &[&str] = &[
    "ftp.", "dict.", "ldap.", "imap.", "smtp.", "pop3.", "gopher.", "tftp.",
];

/// Every URL a word may stand for: its literal alternatives, else one
/// rendering with every run-time part as [`DYN`].
fn rendering(w: &Word) -> Vec<String> {
    if let Some(alts) = w.alternatives() {
        return alts;
    }
    let mut s = String::new();
    for p in &w.parts {
        match p {
            Part::Lit(l) => s.push_str(&l.replace(DYN, "")),
            _ => s.push(DYN),
        }
    }
    vec![s]
}

/// `(segments, run-time part before the path end)` or `None` when the
/// path cannot be known.
fn path_of(url: &str, globoff: bool) -> Option<(Vec<Seg>, bool)> {
    let (scheme, rest) = match url.find("://") {
        Some(k) => (url.get(..k)?, url.get(k + 3..)?),
        None => ("", url),
    };
    if scheme.contains(DYN) {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    if !scheme.is_empty() && scheme != "http" && scheme != "https" {
        return None;
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..auth_end)?;
    if authority.is_empty() || authority.contains(DYN) {
        return None;
    }
    if scheme.is_empty() {
        let host = authority
            .rsplit('@')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if GUESSED_PROTOCOL_PREFIXES
            .iter()
            .any(|p| host.starts_with(p))
        {
            return None;
        }
    }
    let after = rest.get(auth_end..)?;
    let path_end = after.find(['?', '#']).unwrap_or(after.len());
    let path = after.get(..path_end)?;
    // A URL glob (`{a,b}`, `[1-3]`) in the authority / path makes several
    // requests; with `-g` the characters are literal and match nothing.
    let globby = |s: &str| s.contains(['{', '}', '[', ']']);
    if globby(authority) && !globoff || globby(path) {
        return None;
    }
    if path.is_empty() || path == "/" {
        return Some((Vec::new(), false));
    }
    let body = path.strip_prefix('/')?;
    let mut segs = Vec::new();
    let mut dynamic = false;
    for s in body.split('/') {
        if s.contains(DYN) {
            dynamic = true;
            segs.push(Seg::Dyn);
            continue;
        }
        let bad = s.is_empty()
            || s == "."
            || s == ".."
            || s.chars().any(|c| {
                matches!(c, '%' | '\\' | ';')
                    || c.is_whitespace()
                    || !c.is_ascii()
                    || c.is_control()
            });
        if bad {
            return None;
        }
        segs.push(Seg::Lit(s.to_string()));
    }
    Some((segs, dynamic))
}

fn index_ok(s: &Seg) -> bool {
    match s {
        Seg::Dyn => true,
        Seg::Lit(l) => !l.starts_with(['_', '-', '+']),
    }
}

fn matches(pat: &str, segs: &[Seg]) -> bool {
    let want: Vec<&str> = pat
        .trim_start_matches('/')
        .split('/')
        .filter(|x| !x.is_empty())
        .collect();
    let mut i = 0;
    for (k, w) in want.iter().enumerate() {
        if *w == "**" {
            // One or more literal segments, and nothing after `**`.
            return k + 1 == want.len()
                && segs.len() > i
                && segs
                    .get(i..)
                    .is_some_and(|r| r.iter().all(|s| matches!(s, Seg::Lit(_))));
        }
        let Some(s) = segs.get(i) else {
            return false;
        };
        let ok = match *w {
            "{i}" => index_ok(s),
            "{n}" => matches!(s, Seg::Lit(_)),
            lit => matches!(s, Seg::Lit(l) if l == lit),
        };
        if !ok {
            return false;
        }
        i += 1;
    }
    i == segs.len()
}

/// Strip Grafana datasource-proxy prefixes (`/api/datasources/proxy/<id>/`,
/// `/api/datasources/proxy/uid/<uid>/`); `None` when the id is run-time.
fn strip_proxy(mut segs: &[Seg]) -> Option<&[Seg]> {
    let lit = |s: Option<&Seg>, v: &str| matches!(s, Some(Seg::Lit(l)) if l == v);
    for _ in 0..4 {
        if !(lit(segs.first(), "api")
            && lit(segs.get(1), "datasources")
            && lit(segs.get(2), "proxy"))
        {
            return Some(segs);
        }
        let skip = if lit(segs.get(3), "uid") { 5 } else { 4 };
        if segs.get(3..skip)?.iter().any(|s| matches!(s, Seg::Dyn)) || segs.len() < skip {
            return None;
        }
        segs = segs.get(skip..)?;
    }
    None
}

/// The API family of a read endpoint for `m`, else `None`.
fn classify(m: Method, segs: &[Seg]) -> Option<&'static str> {
    let inner = strip_proxy(segs)?;
    let proxied = inner.len() != segs.len();
    for pat in PATTERNS {
        let method_ok = match m {
            Method::Get => pat.get,
            Method::Post => pat.post,
        };
        if !method_ok || !matches(pat.path, inner) {
            continue;
        }
        // A Run-time segment is only an index name before a literal endpoint.
        let dyn_ok = inner.iter().enumerate().all(|(k, s)| {
            !matches!(s, Seg::Dyn)
                || pat.path.trim_start_matches('/').split('/').nth(k) == Some("{i}")
        });
        if !dyn_ok {
            return None;
        }
        // Behind the datasource proxy, `/api/datasources/**` is not a read.
        if proxied && pat.api == GF && pat.path.starts_with("/api/datasources") {
            return None;
        }
        return Some(pat.api);
    }
    None
}

/// Fill `net.read_query` / `net.api` / `net.dynamic_path` from the URLs of
/// one execution and its (single) method.
pub(crate) fn fill(net: &mut NetFacts, urls: &[Word], method: &str, opts: ReadOpts) {
    net.read_query = false;
    net.api = String::new();
    let mut apis: Vec<&'static str> = Vec::new();
    let mut all_read = !urls.is_empty();
    let m = match method {
        "GET" | "HEAD" => Some(Method::Get),
        "POST" => Some(Method::Post),
        _ => None,
    };
    for w in urls {
        for url in rendering(w) {
            match path_of(&url, opts.globoff) {
                Some((segs, dynamic)) => {
                    net.dynamic_path |= dynamic;
                    match m.and_then(|m| classify(m, &segs)) {
                        Some(a) => apis.push(a),
                        None => all_read = false,
                    }
                }
                None => {
                    net.dynamic_path |= url.contains(DYN);
                    all_read = false;
                }
            }
        }
    }
    let override_header = net
        .headers
        .iter()
        .any(|h| OVERRIDE_HEADERS.contains(&h.as_str()));
    if !all_read
        || opts.blocked
        || override_header
        || net.config_file
        || net.redirected
        || net.dynamic_host
    {
        return;
    }
    net.read_query = true;
    apis.dedup();
    if apis.len() == 1 {
        net.api = apis.first().map_or("", |a| a).to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::super::exec_facts;
    use crate::shell_v2::analyze;

    /// `(read_query, api, dynamic_path)` of the first HTTP client in `cmd`.
    #[track_caller]
    fn rq(cmd: &str) -> (bool, String, bool) {
        let a = analyze(cmd);
        assert!(a.is_analyzable(), "{cmd:?}: {:?}", a.unanalyzable);
        let e = a
            .executions
            .iter()
            .find(|e| matches!(e.bin.as_str(), "curl" | "wget" | "http" | "https" | "xh"))
            .unwrap_or_else(|| panic!("{cmd:?}: no http client"));
        let f = exec_facts(e, &a);
        (f.net.read_query, f.net.api, f.net.dynamic_path)
    }

    #[track_caller]
    fn read(cmd: &str, api: &str) {
        let (r, a, _) = rq(cmd);
        assert!(r, "{cmd:?} should be a read query");
        assert_eq!(a, api, "{cmd:?}");
    }

    #[track_caller]
    fn not_read(cmd: &str) {
        let (r, a, _) = rq(cmd);
        assert!(!r, "{cmd:?} must not be a read query");
        assert_eq!(a, "", "{cmd:?}");
    }

    #[test]
    fn prometheus_reads() {
        let p = "prometheus";
        read("curl -s 'http://prom:9090/api/v1/query?query=up'", p);
        read("curl -s -X POST http://prom:9090/api/v1/query --data-urlencode 'query=sum(rate(x[5m]))'", p);
        read("curl -s http://prom:9090/api/v1/query_range -d 'query=up' -d start=1 -d end=2 -d step=60", p);
        read(
            "curl -sG http://prom:9090/api/v1/series --data-urlencode 'match[]=up'",
            p,
        );
        read("curl -s -XPOST http://prom:9090/api/v1/labels", p);
        read("curl -s http://prom:9090/api/v1/label/__name__/values", p);
        read(
            "curl -s http://prom:9090/api/v1/query_exemplars -d query=x",
            p,
        );
        read("curl -s http://prom:9090/api/v1/format_query -d query=x", p);
        read("curl -s http://prom:9090/api/v1/parse_query -d query=x", p);
        read("curl -s http://prom:9090/api/v1/metadata", p);
        read("curl -s http://prom:9090/api/v1/targets", p);
        read("curl -s http://prom:9090/api/v1/targets/metadata", p);
        read("curl -s http://prom:9090/api/v1/rules", p);
        read("curl -sI http://prom:9090/api/v1/alerts", p);
        read("curl -s http://prom:9090/api/v1/status/tsdb", p);
        read("curl -s localhost:9090/api/v1/query -d query=up", p);
        read("wget -qO- 'http://prom:9090/api/v1/query?query=up'", p);
        read("http POST prom:9090/api/v1/query query==up", p);
        // GET-only endpoints are not reads with POST.
        not_read("curl -s -XPOST http://prom:9090/api/v1/targets");
        not_read("curl -s -XPOST http://prom:9090/api/v1/status/tsdb");
        not_read("curl -s -XPOST http://prom:9090/api/v1/admin/tsdb/delete_series -d 'match[]=up'");
        not_read("curl -s -XDELETE http://prom:9090/api/v1/series");
        not_read("curl -s -XPOST http://prom:9090/api/v1/admin/tsdb/snapshot");
    }

    #[test]
    fn alertmanager_reads() {
        let a = "alertmanager";
        for path in [
            "/api/v2/alerts",
            "/api/v2/alerts/groups",
            "/api/v2/silences",
            "/api/v2/silence/abc-123",
            "/api/v2/status",
            "/api/v2/receivers",
        ] {
            read(&format!("curl -s http://am:9093{path}"), a);
        }
        not_read("curl -s -XPOST http://am:9093/api/v2/silences -d @silence.json");
        not_read("curl -s -XPOST -H 'Content-Type: application/json' http://am:9093/api/v2/alerts -d '[]'");
        not_read("curl -s -XDELETE http://am:9093/api/v2/silence/abc");
    }

    #[test]
    fn elasticsearch_reads() {
        let e = "elasticsearch";
        for (m, path) in [
            ("POST", "/_search"),
            ("POST", "/logs-2026.10.30/_search"),
            ("GET", "/logs-*/_search"),
            ("POST", "/_msearch"),
            ("POST", "/a,b/_msearch"),
            ("POST", "/_count"),
            ("GET", "/x/_count"),
            ("POST", "/x/_field_caps"),
            ("POST", "/_search/scroll"),
            ("POST", "/_sql"),
            ("POST", "/_plugins/_sql"),
            ("POST", "/_opendistro/_sql"),
            ("POST", "/x/_validate/query"),
            ("GET", "/x/_explain/42"),
            ("GET", "/_cat/indices"),
            ("GET", "/_cat/shards/x"),
            ("GET", "/_cluster/health"),
            ("GET", "/_cluster/stats"),
            ("GET", "/_cluster/state"),
            ("GET", "/_cluster/pending_tasks"),
            ("GET", "/_cluster/settings"),
            ("GET", "/_nodes"),
            ("GET", "/_nodes/stats"),
            ("GET", "/x/_mapping"),
            ("GET", "/x/_settings"),
            ("GET", "/x/_stats"),
            ("GET", "/_tasks"),
            ("GET", "/_alias"),
            ("GET", "/_aliases"),
            ("GET", "/x/_doc/1"),
            ("GET", "/x/_source/1"),
            ("GET", "/"),
            ("POST", "/_cluster/allocation/explain"),
        ] {
            read(&format!("curl -s -X {m} 'http://es:9200{path}?pretty'"), e);
        }
        read("curl -s es:9200", e);
        read("curl -s -H 'Content-Type: application/json' http://es:9200/x/_search -d '{\"size\":1}'", e);
        for (m, path) in [
            ("POST", "/_bulk"),
            ("POST", "/x/_bulk"),
            ("POST", "/x/_delete_by_query"),
            ("POST", "/x/_update_by_query"),
            ("PUT", "/x/_settings"),
            ("POST", "/x/_settings"),
            ("PUT", "/x/_doc/1"),
            ("POST", "/x/_doc/1"),
            ("POST", "/x/_doc"),
            ("DELETE", "/x"),
            ("DELETE", "/_search/scroll"),
            ("POST", "/_reindex"),
            ("POST", "/x/_close"),
            ("POST", "/x/_open"),
            ("POST", "/x/_forcemerge"),
            ("POST", "/x/_rollover"),
            ("POST", "/_cluster/reroute"),
            ("PUT", "/_snapshot/repo/snap"),
            ("GET", "/_snapshot/repo"),
            ("POST", "/_security/user/x"),
            ("PUT", "/_ingest/pipeline/p"),
            ("POST", "/_cluster/settings"),
            ("PUT", "/_cluster/settings"),
            ("POST", "/_cat/indices"),
            ("POST", "/x/_mapping"),
            ("GET", "/x"),
            ("GET", "/_security/user"),
        ] {
            not_read(&format!("curl -s -X {m} 'http://es:9200{path}'"));
        }
        // `_`-prefixed "index" is not an index.
        not_read("curl -s -XPOST http://es:9200/_security/_search");
    }

    #[test]
    fn grafana_reads() {
        let g = "grafana";
        read("curl -s -XPOST http://graf/api/ds/query -H 'Content-Type: application/json' -d @q.json", g);
        for path in [
            "/api/search?query=x",
            "/api/dashboards/uid/abc",
            "/api/datasources",
            "/api/datasources/3",
            "/api/datasources/uid/abc/health",
            "/api/health",
            "/api/frontend/settings",
            "/api/alertmanager/grafana/api/v2/alerts",
            "/api/prometheus/grafana/api/v1/rules",
            "/api/annotations",
        ] {
            read(&format!("curl -s 'http://graf:3000{path}'"), g);
        }
        not_read("curl -s -XPOST http://graf/api/dashboards/db -d @dash.json");
        not_read("curl -s -XPOST http://graf/api/annotations -d '{}'");
        not_read("curl -s -XDELETE http://graf/api/dashboards/uid/abc");
        not_read("curl -s -XPOST http://graf/api/datasources -d '{}'");
        not_read("curl -s -XGET http://graf/api/ds/query");
    }

    #[test]
    fn grafana_datasource_proxy() {
        read(
            "curl -s -XPOST http://graf/api/datasources/proxy/3/api/v1/query -d query=up",
            "prometheus",
        );
        read(
            "curl -s 'http://graf/api/datasources/proxy/uid/P1/api/v1/query_range?query=up'",
            "prometheus",
        );
        read(
            "curl -s -XPOST http://graf/api/datasources/proxy/uid/E1/logs-*/_search -d '{}'",
            "elasticsearch",
        );
        // The proxied path decides; `/api/datasources/**` does not apply.
        not_read("curl -s http://graf/api/datasources/proxy/3/api/v1/admin/tsdb/snapshot");
        not_read("curl -s -XPOST http://graf/api/datasources/proxy/uid/E1/_bulk -d @b");
        not_read("curl -s http://graf/api/datasources/proxy/3/whatever");
        not_read("curl -s http://graf/api/datasources/proxy/uid/");
        // A run-time datasource id: unknown.
        not_read("curl -s -XPOST \"http://graf/api/datasources/proxy/$(cat id)/api/v1/query\" -d query=up");
    }

    #[test]
    fn dynamic_parts() {
        // A run-time index before a literal endpoint: read, but dynamic_path.
        let (r, a, d) = rq("curl -s -XPOST \"http://es:9200/$(date +logs-%F)/_search\" -d '{}'");
        assert!(r && a == "elasticsearch" && d);
        let (r, _, d) = rq("I=$(cat f); curl -s \"http://es:9200/logs-$I/_count\"");
        assert!(r && d);
        // Literal URL: not dynamic.
        let (r, _, d) = rq("curl -s http://es:9200/x/_search");
        assert!(r && !d);
        // A run-time part in the endpoint suffix, the host or the method.
        not_read("curl -s -XPOST \"http://es:9200/x/$(cat ep)\" -d '{}'");
        not_read("curl -s -XPOST \"http://es:9200/x/_search$S\" -d '{}'");
        not_read("curl -s \"http://es:9200/x/_doc/$(cat id)\"");
        not_read("curl -s \"http://prom:9090/api/v1/label/$(cat n)/values\"");
        let (r, _, d) = rq("curl -s -XPOST \"$(cat es)/_search\" -d '{}'");
        assert!(!r && d);
        not_read("curl -s -X \"$(cat m)\" http://es:9200/_search");
        not_read("curl -s http://$(cat h):9200/_search");
        // A run-time query string does not touch the path.
        let (r, _, d) = rq("curl -s \"http://prom:9090/api/v1/query?query=$(cat q)\"");
        assert!(r && !d);
        // Constant propagation makes it literal.
        read(
            "ES=http://es:9200; curl -s -XPOST \"$ES/x/_search\" -d '{}'",
            "elasticsearch",
        );
        // An unquoted `?` is a shell glob: unknown.
        not_read("curl -s http://prom:9090/api/v1/query?query=up");
        // Brace expansion: every alternative must be a read.
        // (dash keeps `{a,b}` literal, a curl URL glob).
        not_read("curl -s http://es:9200/{a,b}/_count");
        not_read("curl -s -XPOST http://es:9200/{_search,_bulk}");
    }

    #[test]
    fn client_options() {
        not_read("curl -s -K cfg http://es:9200/_search");
        not_read("curl -s -XPOST http://es:9200/_search --next -XDELETE http://es:9200/x");
        not_read("curl -s -XPOST http://es:9200/_search -H 'X-HTTP-Method-Override: DELETE'");
        not_read("curl -s -XPOST http://es:9200/_search -H \"$H\"");
        not_read("curl -s --request-target /_bulk -XPOST http://es:9200/_search");
        not_read("curl -s --variable m=DELETE --expand-request '{{m}}' http://es:9200/_search");
        not_read("curl -s --proto-default gopher es:9200/_search");
        not_read("curl -s -x http://evil:8080 http://es:9200/_search");
        not_read("curl -s --unix-socket /var/run/docker.sock http://x/_search");
        not_read("curl -s ftp.example.com/_search");
        not_read("curl -s gopher://es:9200/_search");
        not_read("curl -s file:///etc/passwd");
        not_read("curl -s -T f http://es:9200/_search");
        not_read("curl -s 'http://es:9200/x/../_bulk'");
        not_read("curl -s 'http://es:9200/x/%2e%2e/_bulk'");
        not_read("curl -s 'http://es:9200//_search'");
        not_read("curl -s 'http://es:9200/_search/'");
        not_read("curl -s 'http://es:9200/x;y/_search'");
        // URL globs make several requests.
        not_read("curl -s 'http://es:9200/{_search,_bulk}'");
        not_read("curl -s 'http://es{?,/_bulk?}/_search'");
        not_read("curl -s 'http://es:9200/x[1-2]/_search'");
        // `-g`: the query may hold PromQL brackets.
        read(
            "curl -sg 'http://prom:9090/api/v1/query?query=rate(x[5m])'",
            "prometheus",
        );
        // Every request must be a read.
        read(
            "curl -s 'http://prom:9090/api/v1/query?q=1' http://prom:9090/api/v1/rules",
            "prometheus",
        );
        not_read("curl -s http://prom:9090/api/v1/rules http://prom:9090/api/v1/admin/x");
        // Mixed families: read, no single api.
        let (r, a, _) = rq("curl -s http://prom:9090/api/v1/rules http://es:9200/_cat/indices");
        assert!(r && a.is_empty());
        // wget: POST data, recursion, input files.
        read(
            "wget -qO- --post-data 'query=up' http://prom:9090/api/v1/query",
            "prometheus",
        );
        not_read("wget -qO- --post-data 'x' http://am:9093/api/v2/silences");
        not_read("wget -r http://es:9200/_cat/indices");
        not_read("wget -i urls.txt");
        not_read("wget --method=DELETE http://es:9200/x");
        // httpie: data implies POST.
        read("http prom:9090/api/v1/query query=up", "prometheus");
        not_read("http PUT es:9200/x/_settings index.number_of_replicas:=0");
    }
}
