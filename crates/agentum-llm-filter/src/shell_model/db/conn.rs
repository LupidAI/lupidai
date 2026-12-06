//! Connection-string and host parsing. Credentials are dropped here.

/// Parsed connection target. Never carries userinfo or passwords.
#[derive(Debug, Default, Clone)]
pub(super) struct Conn {
    pub hosts: Vec<String>,
    pub database: Option<String>,
}

/// Normalise one host entry: strip any `user:pass@` prefix, trim, lower-case.
/// Anything that does not look like a host (whitespace, `=`) is dropped so a
/// malformed argument can never smuggle a secret into the facts.
pub(super) fn clean_host(h: &str) -> String {
    let h = h.trim();
    let h = match h.rfind('@') {
        Some(i) => &h[i + 1..],
        None => h,
    };
    let h = h.trim().trim_end_matches('/');
    if h.chars().any(|c| c.is_whitespace() || c == '=' || c == '?') {
        return String::new();
    }
    h.to_ascii_lowercase()
}

/// Split a comma separated host list (userinfo already removed by the caller
/// or removed per item).
pub(super) fn host_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(clean_host)
        .filter(|h| !h.is_empty())
        .collect()
}

/// Does the host already carry a port?
fn has_port(h: &str) -> bool {
    if h.starts_with('/') {
        return true;
    }
    if h.starts_with('[') {
        return h.contains("]:");
    }
    h.contains(':')
}

/// Attach `port` to every host that has none. With no host and a port,
/// `localhost:port` is recorded.
pub(super) fn apply_port(mut hosts: Vec<String>, port: Option<&str>) -> Vec<String> {
    let Some(p) = port.map(str::trim).filter(|p| !p.is_empty()) else {
        return hosts;
    };
    if p.chars().any(|c| !c.is_ascii_digit()) {
        return hosts;
    }
    if hosts.is_empty() {
        hosts.push(format!("localhost:{p}"));
        return hosts;
    }
    hosts
        .into_iter()
        .map(|h| if has_port(&h) { h } else { format!("{h}:{p}") })
        .collect()
}

/// `scheme://[userinfo@]h1[:p1][,h2[:p2]][/db][?query]`.
pub(super) fn parse_uri(s: &str) -> Option<Conn> {
    let (scheme, rest) = s.trim().split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    // Userinfo is everything up to the last '@' of the authority.
    let auth = match auth.rfind('@') {
        Some(i) => &auth[i + 1..],
        None => auth,
    };
    let mut conn = Conn {
        hosts: host_list(auth),
        database: None,
    };
    let tail = &rest[end..];
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, q),
        None => (tail, ""),
    };
    let path = path.split('#').next().unwrap_or("");
    if let Some(db) = path.strip_prefix('/') {
        let db = db.split('/').next().unwrap_or("");
        if !db.is_empty() {
            conn.database = Some(db.to_string());
        }
    }
    let query = query.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k.to_ascii_lowercase().as_str() {
                "host" | "hostaddr" => conn.hosts.extend(host_list(v)),
                "dbname" if conn.database.is_none() && !v.is_empty() => {
                    conn.database = Some(v.to_string());
                }
                _ => {}
            }
        }
    }
    Some(conn)
}

/// libpq keyword/value conninfo: `host=h port=5 dbname=d user=u password=p`.
/// Only host/hostaddr/port/dbname are read.
pub(super) fn parse_conninfo(s: &str) -> Conn {
    let mut conn = Conn::default();
    let mut port: Option<String> = None;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let ks = i;
        while i < chars.len() && chars[i] != '=' && !chars[i].is_whitespace() {
            i += 1;
        }
        let key: String = chars[ks..i].iter().collect();
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '=' {
            continue;
        }
        i += 1;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < chars.len() && chars[i] == '\'' {
            i += 1;
            while i < chars.len() && chars[i] != '\'' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                val.push(chars[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                val.push(chars[i]);
                i += 1;
            }
        }
        match key.to_ascii_lowercase().as_str() {
            "host" | "hostaddr" => conn.hosts.extend(host_list(&val)),
            "port" => port = Some(val),
            "dbname" if !val.is_empty() => conn.database = Some(val),
            _ => {}
        }
    }
    conn.hosts = apply_port(conn.hosts, port.as_deref());
    conn
}

/// A psql `dbname` positional / `-d` value: URI, conninfo string or plain name.
pub(super) fn parse_pg_target(s: &str) -> Conn {
    let s = s.trim();
    if s.contains("://") {
        return parse_uri(s).unwrap_or_default();
    }
    if s.contains('=') {
        return parse_conninfo(s);
    }
    // `user:pw@host/db` without a scheme: never keep the userinfo.
    let s = match s.rfind('@') {
        Some(i) => &s[i + 1..],
        None => s,
    };
    Conn {
        hosts: Vec::new(),
        database: if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        },
    }
}

/// mongosh / mongo positional address:
/// `mongodb://...`, `host[:port][/db]`, `[:port]/db`, `db`.
pub(super) fn parse_mongo_target(s: &str) -> Conn {
    let s = s.trim();
    if s.contains("://") {
        return parse_uri(s).unwrap_or_default();
    }
    let s = match s.rfind('@') {
        Some(i) => &s[i + 1..],
        None => s,
    };
    if let Some((host, db)) = s.split_once('/') {
        let mut conn = Conn {
            hosts: host_list(host),
            database: None,
        };
        if !db.is_empty() {
            conn.database = Some(db.to_string());
        }
        return conn;
    }
    if s.contains(':') || s.contains('.') || s.eq_ignore_ascii_case("localhost") {
        return Conn {
            hosts: host_list(s),
            database: None,
        };
    }
    Conn {
        hosts: Vec::new(),
        database: if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        },
    }
}

/// `--host` value of mongosh: `h`, `h1,h2`, `rs0/h1:27017,h2:27017`.
pub(super) fn parse_mongo_host_opt(s: &str) -> Conn {
    if s.contains("://") {
        return parse_uri(s).unwrap_or_default();
    }
    let list = match s.split_once('/') {
        Some((_set, rest)) => rest,
        None => s,
    };
    Conn {
        hosts: host_list(list),
        database: None,
    }
}
