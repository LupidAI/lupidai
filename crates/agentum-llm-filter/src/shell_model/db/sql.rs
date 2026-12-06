//! Shared SQL front-end for psql / mysql / sqlite3: statement splitting,
//! client-command extraction and statement classification (spec R01 2.6).
//!
//! Classification is keyword driven (robust against dialect gaps in the SQL
//! parser) and uses `sqlparser` only to *prove* a query is a read: it must
//! parse, must not write (`INTO`, locks, data-modifying CTEs) and may only call
//! allow-listed functions. A parse failure of anything that is not already a
//! recognised write/admin keyword statement is `unknown`.

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use sqlparser::ast::{
    Expr, FunctionArguments, ObjectName, ObjectNamePart, Query, SetExpr, Statement, TableFactor,
    Visit, Visitor,
};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;

use super::{DbFacts, ADMIN, READ, SENSITIVE, UNKNOWN, WRITE};

/// SQL dialect of the client.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Dialect {
    Postgres,
    MySql,
    Sqlite,
}

/// One unit of client input.
#[derive(Debug)]
enum Item {
    /// A SQL statement, comments stripped.
    Stmt(String),
    /// A client-side command (`\x`, mysql `system ...`, sqlite `.x`), raw text.
    Cmd(String),
}

const MAX_EXPLAIN_DEPTH: usize = 3;

// ---------------------------------------------------------------------------
// Function allow-lists (lower case). Anything else makes a query `unknown`.
// ---------------------------------------------------------------------------

const PG_FUNCS: &[&str] = &[
    // aggregates and window functions
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "array_agg",
    "string_agg",
    "bool_and",
    "bool_or",
    "every",
    "json_agg",
    "jsonb_agg",
    "json_object_agg",
    "jsonb_object_agg",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "variance",
    "var_pop",
    "var_samp",
    "corr",
    "covar_pop",
    "covar_samp",
    "percentile_cont",
    "percentile_disc",
    "mode",
    "rank",
    "dense_rank",
    "row_number",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "nth_value",
    "cume_dist",
    "percent_rank",
    "bit_and",
    "bit_or",
    // strings
    "lower",
    "upper",
    "length",
    "char_length",
    "character_length",
    "octet_length",
    "bit_length",
    "concat",
    "concat_ws",
    "substr",
    "substring",
    "trim",
    "ltrim",
    "rtrim",
    "btrim",
    "lpad",
    "rpad",
    "left",
    "right",
    "replace",
    "translate",
    "position",
    "strpos",
    "split_part",
    "regexp_replace",
    "regexp_match",
    "regexp_matches",
    "regexp_split_to_array",
    "regexp_split_to_table",
    "initcap",
    "repeat",
    "reverse",
    "md5",
    "ascii",
    "chr",
    "format",
    "quote_ident",
    "quote_literal",
    "quote_nullable",
    "to_hex",
    "overlay",
    "encode",
    "decode",
    "starts_with",
    // date / time
    "now",
    "clock_timestamp",
    "statement_timestamp",
    "transaction_timestamp",
    "timeofday",
    "current_date",
    "current_time",
    "current_timestamp",
    "localtime",
    "localtimestamp",
    "date_trunc",
    "date_part",
    "extract",
    "age",
    "to_char",
    "to_date",
    "to_timestamp",
    "make_date",
    "make_time",
    "make_timestamp",
    "make_interval",
    "justify_days",
    "justify_hours",
    "justify_interval",
    "isfinite",
    "date_bin",
    // math / generic
    "abs",
    "ceil",
    "ceiling",
    "floor",
    "round",
    "trunc",
    "sqrt",
    "cbrt",
    "power",
    "pow",
    "exp",
    "ln",
    "log",
    "log10",
    "mod",
    "div",
    "sign",
    "random",
    "greatest",
    "least",
    "coalesce",
    "nullif",
    "generate_series",
    "generate_subscripts",
    "unnest",
    "to_number",
    // json
    "json_build_object",
    "jsonb_build_object",
    "json_build_array",
    "jsonb_build_array",
    "to_json",
    "to_jsonb",
    "json_extract_path",
    "json_extract_path_text",
    "jsonb_extract_path",
    "jsonb_extract_path_text",
    "json_array_length",
    "jsonb_array_length",
    "json_each",
    "jsonb_each",
    "json_each_text",
    "jsonb_each_text",
    "json_object_keys",
    "jsonb_object_keys",
    "jsonb_pretty",
    "jsonb_typeof",
    "json_typeof",
    "jsonb_array_elements",
    "json_array_elements",
    "jsonb_array_elements_text",
    "json_array_elements_text",
    "jsonb_path_query",
    "jsonb_path_exists",
    "jsonb_set",
    // arrays
    "array_length",
    "array_upper",
    "array_lower",
    "array_dims",
    "array_to_string",
    "string_to_array",
    "array_append",
    "array_prepend",
    "array_cat",
    "array_remove",
    "array_replace",
    "array_position",
    "array_positions",
    "cardinality",
    // introspection (read only)
    "pg_size_pretty",
    "pg_database_size",
    "pg_relation_size",
    "pg_total_relation_size",
    "pg_indexes_size",
    "pg_table_size",
    "pg_is_in_recovery",
    "pg_last_wal_receive_lsn",
    "pg_last_wal_replay_lsn",
    "pg_last_xact_replay_timestamp",
    "pg_current_wal_lsn",
    "pg_current_wal_flush_lsn",
    "pg_current_wal_insert_lsn",
    "pg_wal_lsn_diff",
    "pg_postmaster_start_time",
    "pg_conf_load_time",
    "pg_backend_pid",
    "pg_blocking_pids",
    "pg_is_wal_replay_paused",
    "pg_walfile_name",
    "pg_control_checkpoint",
    "pg_control_system",
    "pg_get_indexdef",
    "pg_get_viewdef",
    "pg_get_constraintdef",
    "pg_get_userbyid",
    "pg_get_expr",
    "pg_get_triggerdef",
    "pg_table_is_visible",
    "pg_my_temp_schema",
    "pg_encoding_to_char",
    "version",
    "current_setting",
    "current_database",
    "current_user",
    "session_user",
    "current_schema",
    "current_schemas",
    "current_catalog",
    "user",
    "has_table_privilege",
    "has_schema_privilege",
    "has_database_privilege",
    "format_type",
    "obj_description",
    "col_description",
];

const MYSQL_FUNCS: &[&str] = &[
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "group_concat",
    "json_arrayagg",
    "json_objectagg",
    "std",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "variance",
    "var_pop",
    "var_samp",
    "bit_and",
    "bit_or",
    "bit_xor",
    "concat",
    "concat_ws",
    "lower",
    "upper",
    "lcase",
    "ucase",
    "length",
    "char_length",
    "character_length",
    "substr",
    "substring",
    "trim",
    "ltrim",
    "rtrim",
    "lpad",
    "rpad",
    "replace",
    "reverse",
    "left",
    "right",
    "instr",
    "locate",
    "hex",
    "unhex",
    "md5",
    "sha1",
    "sha2",
    "format",
    "repeat",
    "space",
    "ascii",
    "elt",
    "field",
    "find_in_set",
    "now",
    "curdate",
    "curtime",
    "current_date",
    "current_time",
    "current_timestamp",
    "date",
    "date_format",
    "date_add",
    "date_sub",
    "datediff",
    "timestampdiff",
    "timestampadd",
    "unix_timestamp",
    "from_unixtime",
    "year",
    "month",
    "day",
    "hour",
    "minute",
    "second",
    "dayofweek",
    "dayofmonth",
    "dayofyear",
    "week",
    "weekday",
    "extract",
    "str_to_date",
    "sysdate",
    "utc_timestamp",
    "utc_date",
    "last_day",
    "to_days",
    "from_days",
    "timediff",
    "time",
    "abs",
    "ceil",
    "ceiling",
    "floor",
    "round",
    "truncate",
    "mod",
    "pow",
    "power",
    "sqrt",
    "exp",
    "ln",
    "log",
    "rand",
    "sign",
    "greatest",
    "least",
    "coalesce",
    "ifnull",
    "nullif",
    "if",
    "isnull",
    "cast",
    "convert",
    "json_extract",
    "json_unquote",
    "json_object",
    "json_array",
    "json_length",
    "json_contains",
    "json_keys",
    "json_type",
    "database",
    "schema",
    "user",
    "current_user",
    "session_user",
    "system_user",
    "version",
    "connection_id",
    "last_insert_id",
    "row_count",
    "found_rows",
    "uuid",
    "uuid_short",
    "row_number",
    "rank",
    "dense_rank",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "ntile",
];

const SQLITE_FUNCS: &[&str] = &[
    "count",
    "sum",
    "total",
    "avg",
    "min",
    "max",
    "group_concat",
    "abs",
    "lower",
    "upper",
    "length",
    "substr",
    "substring",
    "trim",
    "ltrim",
    "rtrim",
    "replace",
    "instr",
    "hex",
    "quote",
    "typeof",
    "coalesce",
    "ifnull",
    "nullif",
    "iif",
    "date",
    "time",
    "datetime",
    "julianday",
    "strftime",
    "unixepoch",
    "round",
    "printf",
    "format",
    "sqlite_version",
    "changes",
    "total_changes",
    "last_insert_rowid",
    "json",
    "json_extract",
    "json_array",
    "json_object",
    "json_group_array",
    "json_group_object",
    "json_each",
    "json_tree",
    "json_type",
    "json_valid",
    "json_array_length",
    "like",
    "glob",
    "likely",
    "unlikely",
    "random",
    "row_number",
    "rank",
    "dense_rank",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "ntile",
    "sqlite_source_id",
    "sqlite_compileoption_used",
    "sqlite_compileoption_get",
];

fn allowed_function(d: Dialect, name: &str) -> bool {
    let list = match d {
        Dialect::Postgres => PG_FUNCS,
        Dialect::MySql => MYSQL_FUNCS,
        Dialect::Sqlite => SQLITE_FUNCS,
    };
    list.contains(&name)
}

// ---------------------------------------------------------------------------
// Scanner: comments, quoting, statement and client-command splitting.
// ---------------------------------------------------------------------------

const MYSQL_LONG_CMDS: &[&str] = &[
    "system",
    "source",
    "tee",
    "pager",
    "nopager",
    "notee",
    "edit",
    "connect",
    "charset",
    "delimiter",
    "ego",
    "go",
    "help",
    "print",
    "prompt",
    "quit",
    "exit",
    "rehash",
    "resetconnection",
    "status",
    "warnings",
    "nowarning",
    "clear",
    "query_attributes",
];

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Copy a quoted run starting at `c[i]` (the opening quote) into `out`.
/// A doubled quote is an escaped quote; with `backslash` a backslash escapes
/// the next character. Returns the index after the closing quote (or the end
/// of input when unterminated).
fn take_quoted(c: &[char], i: usize, backslash: bool, out: &mut String) -> usize {
    let quote = c[i];
    out.push(quote);
    let mut j = i + 1;
    while j < c.len() {
        let ch = c[j];
        out.push(ch);
        j += 1;
        if backslash && ch == '\\' {
            if let Some(&n) = c.get(j) {
                out.push(n);
                j += 1;
            }
        } else if ch == quote {
            if c.get(j) == Some(&quote) {
                out.push(quote);
                j += 1;
            } else {
                return j;
            }
        }
    }
    j
}

fn starts_with_at(c: &[char], i: usize, pat: &[char]) -> bool {
    !pat.is_empty() && c.len() >= i + pat.len() && c[i..i + pat.len()] == *pat
}

/// Split `text` into statements and client commands.
///
/// `backslash_strings`: treat `\` as an escape inside plain `'..'` strings
/// (MySQL default, PostgreSQL with `standard_conforming_strings = off`).
fn scan(d: Dialect, text: &str, backslash_strings: bool, delimiter: &str) -> Vec<Item> {
    let mut c: Vec<char> = text.chars().collect();
    let mut delim: Vec<char> = delimiter.chars().collect();
    if delim.is_empty() {
        delim = vec![';'];
    }
    let mut items: Vec<Item> = Vec::new();
    let mut cur = String::new();
    let mut line_blank = true;
    let mut i = 0;

    let flush = |cur: &mut String, items: &mut Vec<Item>| {
        let t = cur.trim();
        if !t.is_empty() {
            items.push(Item::Stmt(t.to_string()));
        }
        cur.clear();
    };

    while i < c.len() {
        let ch = c[i];
        let cur_blank = cur.chars().all(char::is_whitespace);

        // Client commands that only exist at the start of a statement.
        if cur_blank {
            if d == Dialect::Sqlite && ch == '.' && line_blank {
                let mut raw = String::new();
                while i < c.len() && c[i] != '\n' {
                    raw.push(c[i]);
                    i += 1;
                }
                items.push(Item::Cmd(raw));
                continue;
            }
            if d == Dialect::MySql && (ch.is_ascii_alphabetic() || ch == '?') {
                let mut j = i;
                let mut word = String::new();
                while j < c.len() && (c[j].is_ascii_alphanumeric() || c[j] == '_' || c[j] == '?') {
                    word.push(c[j]);
                    j += 1;
                }
                let lw = word.to_ascii_lowercase();
                let boundary = match c.get(j) {
                    None => true,
                    Some(n) => n.is_whitespace() || *n == ';',
                };
                if boundary && (MYSQL_LONG_CMDS.contains(&lw.as_str()) || lw == "?") {
                    let mut raw = String::new();
                    while i < c.len() && c[i] != '\n' {
                        raw.push(c[i]);
                        i += 1;
                    }
                    if lw == "delimiter" {
                        let arg = raw.trim()[word.len()..].trim();
                        if !arg.is_empty() {
                            delim = arg.chars().collect();
                        }
                    }
                    items.push(Item::Cmd(raw));
                    continue;
                }
            }
        }

        if starts_with_at(&c, i, &delim) {
            flush(&mut cur, &mut items);
            i += delim.len();
            continue;
        }

        match ch {
            '\n' => {
                cur.push('\n');
                line_blank = true;
                i += 1;
                continue;
            }
            '\'' => {
                let escape = match d {
                    Dialect::Postgres => {
                        let mut it = cur.chars().rev();
                        let prev = it.next();
                        let before = it.next();
                        backslash_strings
                            || (matches!(prev, Some('e') | Some('E'))
                                && !before.map(is_ident_char).unwrap_or(false))
                    }
                    Dialect::MySql => backslash_strings,
                    Dialect::Sqlite => false,
                };
                i = take_quoted(&c, i, escape, &mut cur);
            }
            '"' => {
                let escape = d == Dialect::MySql && backslash_strings;
                i = take_quoted(&c, i, escape, &mut cur);
            }
            '`' if d != Dialect::Postgres => {
                i = take_quoted(&c, i, false, &mut cur);
            }
            '[' if d == Dialect::Sqlite => {
                // [identifier]
                cur.push('[');
                i += 1;
                while i < c.len() {
                    cur.push(c[i]);
                    i += 1;
                    if c[i - 1] == ']' {
                        break;
                    }
                }
            }
            '$' if d == Dialect::Postgres => {
                let prev_ident = cur.chars().next_back().map(is_ident_char).unwrap_or(false);
                let mut j = i + 1;
                while j < c.len() && is_ident_char(c[j]) && c[j] != '$' {
                    j += 1;
                }
                let tag_ok = !prev_ident
                    && c.get(j) == Some(&'$')
                    && !c.get(i + 1).map(|x| x.is_ascii_digit()).unwrap_or(false);
                if tag_ok {
                    let tag: Vec<char> = c[i..=j].to_vec();
                    let mut k = j + 1;
                    let mut end = c.len();
                    while k < c.len() {
                        if starts_with_at(&c, k, &tag) {
                            end = k + tag.len();
                            break;
                        }
                        k += 1;
                    }
                    cur.extend(c[i..end].iter());
                    i = end;
                } else {
                    cur.push('$');
                    i += 1;
                }
            }
            '-' if c.get(i + 1) == Some(&'-')
                && (d != Dialect::MySql
                    || c.get(i + 2)
                        .map(|x| x.is_whitespace() || x.is_control())
                        .unwrap_or(true)) =>
            {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                cur.push(' ');
            }
            '#' if d == Dialect::MySql => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                cur.push(' ');
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                let mysql_exec = d == Dialect::MySql
                    && (c.get(i + 2) == Some(&'!')
                        || (c.get(i + 2) == Some(&'M') && c.get(i + 3) == Some(&'!')));
                // Find the end of the comment (PostgreSQL comments nest).
                let mut depth = 1;
                let mut j = i + 2;
                while j < c.len() && depth > 0 {
                    if c[j] == '*' && c.get(j + 1) == Some(&'/') {
                        depth -= 1;
                        j += 2;
                    } else if d == Dialect::Postgres && c[j] == '/' && c.get(j + 1) == Some(&'*') {
                        depth += 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                if mysql_exec {
                    // Executable comment: its content is SQL.
                    let start = if c.get(i + 2) == Some(&'M') {
                        i + 4
                    } else {
                        i + 3
                    };
                    let mut s = start;
                    while s < c.len() && c[s].is_ascii_digit() {
                        s += 1;
                    }
                    let end_content = if depth == 0 { j.saturating_sub(2) } else { j };
                    let content: Vec<char> = if s <= end_content {
                        c[s..end_content].to_vec()
                    } else {
                        Vec::new()
                    };
                    c.splice(i..j.min(c.len()), content);
                    continue;
                }
                i = j;
                cur.push(' ');
            }
            '\\' if d == Dialect::Postgres => {
                if c.get(i + 1) == Some(&'\\') {
                    i += 2;
                    continue;
                }
                i = scan_psql_meta(&c, i, &mut items);
                continue;
            }
            '\\' if d == Dialect::MySql => {
                match c.get(i + 1) {
                    Some('g') | Some('G') => {
                        flush(&mut cur, &mut items);
                        i += 2;
                    }
                    _ => {
                        let mut raw = String::new();
                        while i < c.len() && c[i] != '\n' {
                            raw.push(c[i]);
                            i += 1;
                        }
                        items.push(Item::Cmd(raw));
                    }
                }
                continue;
            }
            _ => {
                if !ch.is_whitespace() {
                    line_blank = false;
                }
                cur.push(ch);
                i += 1;
                continue;
            }
        }
        line_blank = false;
    }
    flush(&mut cur, &mut items);
    items
}

/// Read one psql meta command starting at the backslash `c[i]`; returns the
/// index at which SQL scanning resumes.
fn scan_psql_meta(c: &[char], start: usize, items: &mut Vec<Item>) -> usize {
    let mut i = start + 1;
    let mut raw = String::from("\\");
    // `\!` takes the whole rest of the line verbatim.
    if c.get(i) == Some(&'!') {
        while i < c.len() && c[i] != '\n' {
            raw.push(c[i]);
            i += 1;
        }
        items.push(Item::Cmd(raw));
        return i;
    }
    // Command name (a single non-alphanumeric char is its own name).
    if let Some(&first) = c.get(i) {
        raw.push(first);
        i += 1;
        if first.is_alphanumeric() || first == '_' {
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || c[i] == '+') {
                raw.push(c[i]);
                i += 1;
            }
        }
    }
    let mut resume = i;
    while i < c.len() {
        match c[i] {
            '\n' => {
                resume = i;
                break;
            }
            '\\' => {
                // `\\` separates; any other backslash starts a new command.
                if c.get(i + 1) == Some(&'\\') {
                    resume = i + 2;
                } else {
                    resume = i;
                }
                break;
            }
            '\'' | '"' | '`' => {
                // psql lets backslash escape inside single quotes.
                let q = c[i];
                raw.push(q);
                i += 1;
                while i < c.len() {
                    let ch = c[i];
                    raw.push(ch);
                    i += 1;
                    if ch == '\\' && q == '\'' {
                        if let Some(&n) = c.get(i) {
                            raw.push(n);
                            i += 1;
                        }
                    } else if ch == q {
                        if q != '`' && c.get(i) == Some(&q) {
                            raw.push(q);
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
                resume = i;
            }
            ch => {
                raw.push(ch);
                i += 1;
                resume = i;
            }
        }
    }
    items.push(Item::Cmd(raw));
    resume
}

/// Unquoted words of a statement, upper-cased, with byte offsets.
pub(super) fn words(d: Dialect, s: &str) -> Vec<(String, usize)> {
    let c: Vec<(usize, char)> = s.char_indices().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let (pos, ch) = c[i];
        match ch {
            '\'' | '"' | '`' => {
                let q = ch;
                i += 1;
                while i < c.len() {
                    let x = c[i].1;
                    i += 1;
                    if x == '\\' && d == Dialect::MySql && q != '`' {
                        i += 1;
                    } else if x == q {
                        if c.get(i).map(|y| y.1) == Some(q) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            '$' if d == Dialect::Postgres => {
                let mut j = i + 1;
                while j < c.len() && is_ident_char(c[j].1) && c[j].1 != '$' {
                    j += 1;
                }
                if c.get(j).map(|y| y.1) == Some('$')
                    && !c.get(i + 1).map(|y| y.1.is_ascii_digit()).unwrap_or(false)
                {
                    let tag: Vec<char> = c[i..=j].iter().map(|y| y.1).collect();
                    let mut k = j + 1;
                    let mut end = c.len();
                    while k + tag.len() <= c.len() {
                        if c[k..k + tag.len()]
                            .iter()
                            .map(|y| y.1)
                            .eq(tag.iter().copied())
                        {
                            end = k + tag.len();
                            break;
                        }
                        k += 1;
                    }
                    i = end;
                } else {
                    i += 1;
                }
            }
            c0 if c0.is_alphabetic() || c0 == '_' => {
                let mut j = i;
                let mut w = String::new();
                while j < c.len() && is_ident_char(c[j].1) {
                    w.push(c[j].1);
                    j += 1;
                }
                out.push((w.to_ascii_uppercase(), pos));
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

/// First quoted literal following the word `kw` in `stmt`.
pub(super) fn literal_after(d: Dialect, stmt: &str, kw: &str) -> Option<String> {
    let ws = words(d, stmt);
    let (w, pos) = ws.iter().find(|(w, _)| w == kw)?;
    let rest = stmt[pos + w.len()..].trim_start();
    let mut chars = rest.chars();
    let q = chars.next()?;
    if q != '\'' && q != '"' {
        return None;
    }
    let mut out = String::new();
    let mut esc = false;
    for ch in chars {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == q {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// AST analysis of queries.
// ---------------------------------------------------------------------------

fn parse(d: Dialect, sql: &str) -> Option<Vec<Statement>> {
    let r = match d {
        Dialect::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        Dialect::MySql => Parser::parse_sql(&MySqlDialect {}, sql),
        Dialect::Sqlite => Parser::parse_sql(&SQLiteDialect {}, sql),
    };
    r.ok()
}

#[derive(Default)]
struct Scan {
    funcs: BTreeSet<String>,
    rels: BTreeSet<String>,
    files_read: BTreeSet<String>,
    write: bool,
    unknown: bool,
    bad_func: bool,
}

struct V {
    d: Dialect,
    nstmts: usize,
    s: Scan,
}

fn last_part(name: &ObjectName) -> Option<String> {
    match name.0.last() {
        Some(ObjectNamePart::Identifier(id)) => Some(id.value.to_ascii_lowercase()),
        _ => None,
    }
}

fn clean_rel(name: &ObjectName) -> String {
    name.to_string().replace(['"', '`'], "")
}

impl V {
    fn note_func(&mut self, name: &ObjectName) {
        match last_part(name) {
            Some(n) => {
                if !allowed_function(self.d, &n) {
                    self.s.bad_func = true;
                }
                self.s.funcs.insert(n);
            }
            None => self.s.bad_func = true,
        }
    }

    fn check_set_expr(&mut self, e: &SetExpr) {
        match e {
            SetExpr::Select(sel) => {
                if sel.into.is_some() {
                    self.s.write = true;
                }
            }
            SetExpr::SetOperation { left, right, .. } => {
                self.check_set_expr(left);
                self.check_set_expr(right);
            }
            SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
                self.s.write = true;
            }
            _ => {}
        }
    }
}

impl Visitor for V {
    type Break = ();

    fn pre_visit_statement(&mut self, s: &Statement) -> ControlFlow<()> {
        self.nstmts += 1;
        if let Statement::Drop { names, .. } = s {
            for n in names {
                self.s.rels.insert(clean_rel(n));
            }
        }
        if self.nstmts > 1 && !matches!(s, Statement::Query(_)) {
            self.s.write = true;
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
        if !q.locks.is_empty() {
            self.s.write = true;
        }
        self.check_set_expr(&q.body);
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, r: &ObjectName) -> ControlFlow<()> {
        self.s.rels.insert(clean_rel(r));
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, t: &TableFactor) -> ControlFlow<()> {
        match t {
            TableFactor::Table { name, args, .. } => {
                if args.is_some() {
                    self.note_func(name);
                }
            }
            TableFactor::Function { name, .. } => self.note_func(name),
            TableFactor::Derived { .. }
            | TableFactor::NestedJoin { .. }
            | TableFactor::UNNEST { .. }
            | TableFactor::TableFunction { .. } => {}
            _ => self.s.unknown = true,
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<()> {
        if let Expr::Function(func) = e {
            self.note_func(&func.name);
            if let Some(n) = last_part(&func.name) {
                if matches!(
                    n.as_str(),
                    "load_file" | "pg_read_file" | "pg_read_binary_file" | "lo_import"
                ) {
                    if let FunctionArguments::List(l) = &func.args {
                        if let Some(a) = l.args.first() {
                            let t = a.to_string();
                            if let Some(lit) =
                                t.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))
                            {
                                self.s.files_read.insert(lit.to_string());
                            }
                        }
                    }
                }
            }
        }
        ControlFlow::Continue(())
    }
}

fn visit_all(d: Dialect, stmts: &[Statement]) -> Scan {
    let mut total = Scan::default();
    for st in stmts {
        let mut v = V {
            d,
            nstmts: 0,
            s: Scan::default(),
        };
        let _ = st.visit(&mut v);
        total.funcs.extend(v.s.funcs);
        total.rels.extend(v.s.rels);
        total.files_read.extend(v.s.files_read);
        total.write |= v.s.write;
        total.unknown |= v.s.unknown;
        total.bad_func |= v.s.bad_func;
    }
    total
}

fn is_sensitive_rel(d: Dialect, rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    let last = l.rsplit('.').next().unwrap_or("");
    match d {
        Dialect::Postgres => matches!(last, "pg_authid" | "pg_shadow" | "pg_largeobject"),
        Dialect::MySql => matches!(
            l.as_str(),
            "mysql.user" | "mysql.global_priv" | "mysql.authentication"
        ),
        Dialect::Sqlite => false,
    }
}

// ---------------------------------------------------------------------------
// Statement classification.
// ---------------------------------------------------------------------------

/// Analyse a block of client input (may hold several statements and client
/// commands). Both escape interpretations of `\` inside strings are analysed
/// and unioned so a server-side mode we cannot see cannot hide a statement.
pub(super) fn analyze_text(d: Dialect, text: &str, f: &mut DbFacts, delimiter: &str) {
    let base = d == Dialect::MySql;
    let mut modes = vec![base];
    if d != Dialect::Sqlite && text.contains('\\') {
        modes.push(!base);
    }
    for mode in modes {
        for item in scan(d, text, mode, delimiter) {
            match item {
                Item::Stmt(s) => {
                    // A chunk ended by a custom mysql DELIMITER may still hold
                    // several `;` separated statements (the server splits it).
                    if d == Dialect::MySql && s.contains(';') {
                        for sub in scan(d, &s, mode, ";") {
                            dispatch(d, sub, f);
                        }
                    } else {
                        dispatch(d, Item::Stmt(s), f);
                    }
                }
                cmd => dispatch(d, cmd, f),
            }
        }
    }
}

fn dispatch(d: Dialect, item: Item, f: &mut DbFacts) {
    match item {
        Item::Stmt(s) => classify_statement(d, &s, f, 0),
        Item::Cmd(raw) => match d {
            Dialect::Postgres => super::psql::meta(&raw, f),
            Dialect::MySql => super::mysql::client_cmd(&raw, f),
            Dialect::Sqlite => super::sqlite::dot_cmd(&raw, f),
        },
    }
}

/// Record the relations / functions of a non-read statement, best effort.
fn note_details(d: Dialect, stmt: &str, f: &mut DbFacts) {
    if let Some(stmts) = parse(d, stmt) {
        let sc = visit_all(d, &stmts);
        f.collections.extend(sc.rels);
        f.functions.extend(sc.funcs);
        f.files_read.extend(sc.files_read);
    }
}

fn classify_statement(d: Dialect, stmt: &str, f: &mut DbFacts, depth: usize) {
    let ws = words(d, stmt);
    let paren = stmt.trim_start().starts_with('(');
    let w0 = if paren {
        "SELECT".to_string()
    } else {
        match ws.first() {
            Some((w, _)) => w.clone(),
            None => {
                f.unknown();
                return;
            }
        }
    };
    let kind = w0.to_ascii_lowercase();
    f.statements.insert(kind.clone());
    f.op(&kind);
    let has = |w: &str| ws.iter().any(|(x, _)| x == w);
    let second = ws.get(1).map(|(w, _)| w.as_str());

    match w0.as_str() {
        "SELECT" | "WITH" | "VALUES" | "TABLE" => query(d, stmt, &ws, f),
        "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "TRUNCATE" => {
            f.class(WRITE);
            note_details(d, stmt, f);
        }
        "REPLACE" if d == Dialect::MySql => {
            f.class(WRITE);
            note_details(d, stmt, f);
        }
        "COPY" if d == Dialect::Postgres => {
            f.class(WRITE);
            if has("PROGRAM") {
                f.add_classes(&[ADMIN, UNKNOWN]);
                f.client_escape = true;
            }
            note_details(d, stmt, f);
        }
        "CREATE" | "ALTER" | "DROP" | "COMMENT" | "SECURITY" | "REFRESH" | "RENAME"
        | "OPTIMIZE" | "REPAIR" | "IMPORT" => {
            f.add_classes(&[WRITE, ADMIN]);
            note_details(d, stmt, f);
        }
        "VACUUM" | "ANALYZE" | "ANALYSE" | "REINDEX" | "CLUSTER" => {
            if d == Dialect::Sqlite {
                f.add_classes(&[WRITE, ADMIN]);
                if w0 == "VACUUM" && has("INTO") {
                    f.client_escape = true;
                    if let Some(p) = literal_after(d, stmt, "INTO") {
                        f.file_write(&p);
                    }
                }
            } else {
                f.class(ADMIN);
            }
        }
        "GRANT" | "REVOKE" | "SET" | "RESET" | "DISCARD" | "LOCK" | "UNLOCK" | "KILL" | "FLUSH"
        | "PURGE" | "CHANGE" | "INSTALL" | "UNINSTALL" | "STOP" | "SHUTDOWN" | "RESTART"
        | "PREPARE" | "DEALLOCATE" | "LISTEN" | "UNLISTEN" | "NOTIFY" | "DETACH" => {
            f.class(ADMIN);
        }
        "ATTACH" if d == Dialect::Sqlite => {
            f.add_classes(&[WRITE, ADMIN]);
            f.client_escape = true;
        }
        "START" => {
            if second == Some("TRANSACTION") {
                f.class(READ);
            } else {
                f.class(ADMIN);
            }
        }
        "LOAD" => {
            if d == Dialect::MySql {
                f.add_classes(&[WRITE, UNKNOWN]);
                if let Some(p) = literal_after(d, stmt, "INFILE") {
                    f.file_read(&p);
                }
                if has("LOCAL") {
                    f.client_escape = true;
                }
                note_details(d, stmt, f);
            } else {
                f.add_classes(&[WRITE, ADMIN]);
            }
        }
        "CALL" | "DO" | "EXECUTE" | "HANDLER" => f.add_classes(&[WRITE, UNKNOWN]),
        "BEGIN" | "COMMIT" | "ROLLBACK" | "END" | "ABORT" | "SAVEPOINT" | "RELEASE" => {
            f.class(READ);
        }
        "USE" if d == Dialect::MySql => {
            f.class(READ);
            if let Some((w, pos)) = ws.first() {
                let name = stmt[pos + w.len()..]
                    .trim()
                    .trim_end_matches(';')
                    .trim_matches(|c| c == '`' || c == '"' || c == '\'');
                f.database(name);
            }
        }
        "HELP" if d == Dialect::MySql => f.class(READ),
        "SHOW" => match d {
            Dialect::Postgres => f.class(READ),
            Dialect::MySql => {
                let ok = matches!(
                    second,
                    Some(
                        "DATABASES"
                            | "SCHEMAS"
                            | "TABLES"
                            | "COLUMNS"
                            | "FIELDS"
                            | "INDEX"
                            | "INDEXES"
                            | "KEYS"
                            | "STATUS"
                            | "VARIABLES"
                            | "PROCESSLIST"
                            | "GRANTS"
                            | "CREATE"
                            | "ENGINE"
                            | "ENGINES"
                            | "PLUGINS"
                            | "PRIVILEGES"
                            | "SLAVE"
                            | "MASTER"
                            | "REPLICA"
                            | "REPLICAS"
                            | "BINARY"
                            | "BINLOG"
                            | "RELAYLOG"
                            | "EVENTS"
                            | "WARNINGS"
                            | "ERRORS"
                            | "COLLATION"
                            | "CHARACTER"
                            | "CHARSET"
                            | "TABLE"
                            | "TRIGGERS"
                            | "FUNCTION"
                            | "PROCEDURE"
                            | "OPEN"
                            | "PROFILE"
                            | "PROFILES"
                            | "FULL"
                            | "GLOBAL"
                            | "SESSION"
                            | "COUNT"
                            | "STORAGE"
                    )
                );
                if ok {
                    f.class(READ);
                } else {
                    f.unknown();
                }
            }
            Dialect::Sqlite => f.unknown(),
        },
        "DESCRIBE" | "DESC" if d == Dialect::MySql => f.class(READ),
        "EXPLAIN" => explain(d, stmt, &ws, f, depth),
        "PRAGMA" if d == Dialect::Sqlite => pragma(stmt, &ws, f),
        _ => f.unknown(),
    }
}

trait StripPrefixCi {
    /// Case-insensitive `strip_prefix` that requires a word boundary after
    /// the prefix.
    fn strip_prefix_ci(&self, prefix: &str) -> Option<&str>;
}

impl StripPrefixCi for str {
    fn strip_prefix_ci(&self, prefix: &str) -> Option<&str> {
        let head = self.get(..prefix.len())?;
        if !head.eq_ignore_ascii_case(prefix) {
            return None;
        }
        let rest = &self[prefix.len()..];
        match rest.chars().next() {
            Some(c) if is_ident_char(c) => None,
            _ => Some(rest),
        }
    }
}

fn query(d: Dialect, stmt: &str, ws: &[(String, usize)], f: &mut DbFacts) {
    let has = |w: &str| ws.iter().any(|(x, _)| x == w);
    if d == Dialect::MySql && (has("OUTFILE") || has("DUMPFILE")) {
        f.class(WRITE);
        f.client_escape = true;
        for kw in ["OUTFILE", "DUMPFILE"] {
            if let Some(p) = literal_after(d, stmt, kw) {
                f.file_write(&p);
            }
        }
        return;
    }
    if d == Dialect::MySql && has("INTO") {
        // SELECT ... INTO @var / table: not provably harmless.
        f.unknown();
        return;
    }
    // `TABLE name` is a plain read the parser does not always accept.
    if let Some(name) = stmt.trim().strip_prefix_ci("TABLE") {
        let name = name.trim().trim_end_matches(';').trim();
        if !name.is_empty()
            && name
                .chars()
                .all(|c| is_ident_char(c) || c == '.' || c == '"' || c == '`')
        {
            f.collection(&name.replace(['"', '`'], ""));
            f.class(READ);
            return;
        }
    }
    let Some(stmts) = parse(d, stmt) else {
        f.unknown();
        return;
    };
    let sc = visit_all(d, &stmts);
    let text_write = d != Dialect::MySql && has("INTO");
    f.functions.extend(sc.funcs);
    f.collections.extend(sc.rels.iter().cloned());
    f.files_read.extend(sc.files_read);
    let sensitive = sc.rels.iter().any(|r| is_sensitive_rel(d, r));
    if sc.write || text_write {
        f.class(WRITE);
    }
    if sc.bad_func || sc.unknown || stmts.is_empty() {
        f.unknown();
    }
    if !(sc.write || text_write || sc.bad_func || sc.unknown || stmts.is_empty()) {
        f.class(READ);
    }
    if sensitive {
        f.class(SENSITIVE);
    }
}

fn explain(d: Dialect, stmt: &str, ws: &[(String, usize)], f: &mut DbFacts, depth: usize) {
    let analyze = ws.iter().any(|(w, _)| w == "ANALYZE" || w == "ANALYSE");
    if !analyze || d == Dialect::Sqlite {
        // EXPLAIN without ANALYZE never executes the statement.
        f.class(READ);
        return;
    }
    if depth >= MAX_EXPLAIN_DEPTH {
        f.unknown();
        return;
    }
    match d {
        Dialect::Postgres => {
            let inner = parse(d, stmt).and_then(|mut v| {
                if v.len() == 1 {
                    match v.pop() {
                        Some(Statement::Explain { statement, .. }) => Some(statement.to_string()),
                        _ => None,
                    }
                } else {
                    None
                }
            });
            match inner {
                Some(text) => classify_statement(d, &text, f, depth + 1),
                None => f.unknown(),
            }
        }
        _ => {
            // MySQL: classify from the first statement keyword onwards.
            let start = ws.iter().skip(1).find(|(w, _)| {
                matches!(
                    w.as_str(),
                    "SELECT" | "WITH" | "TABLE" | "INSERT" | "UPDATE" | "DELETE" | "REPLACE"
                )
            });
            match start {
                Some((_, pos)) => classify_statement(d, &stmt[*pos..], f, depth + 1),
                None => f.unknown(),
            }
        }
    }
}

fn pragma(stmt: &str, ws: &[(String, usize)], f: &mut DbFacts) {
    let Some((name, pos)) = ws.get(1) else {
        f.unknown();
        return;
    };
    // `PRAGMA schema.name` puts the schema first.
    let (name, pos) = if stmt[pos + name.len()..].trim_start().starts_with('.') {
        match ws.get(2) {
            Some((n, p)) => (n, *p),
            None => {
                f.unknown();
                return;
            }
        }
    } else {
        (name, *pos)
    };
    let name = name.to_ascii_lowercase();
    f.op(&format!("pragma {name}"));
    let rest = stmt[pos + name.len()..].trim();
    let rest = rest.trim_end_matches(';').trim();
    let with_arg = matches!(
        name.as_str(),
        "table_info"
            | "table_xinfo"
            | "table_list"
            | "index_list"
            | "index_info"
            | "index_xinfo"
            | "foreign_key_list"
            | "foreign_key_check"
            | "integrity_check"
            | "quick_check"
    );
    let query_only = matches!(
        name.as_str(),
        "database_list"
            | "collation_list"
            | "compile_options"
            | "function_list"
            | "module_list"
            | "pragma_list"
            | "user_version"
            | "schema_version"
            | "page_count"
            | "page_size"
            | "freelist_count"
            | "journal_mode"
            | "encoding"
            | "data_version"
            | "foreign_keys"
            | "cache_size"
            | "busy_timeout"
            | "synchronous"
            | "auto_vacuum"
            | "application_id"
            | "max_page_count"
            | "locking_mode"
            | "secure_delete"
            | "temp_store"
            | "wal_autocheckpoint"
    );
    let with_arg_query =
        with_arg && (rest.is_empty() || (rest.starts_with('(') && !rest.contains('=')));
    if with_arg_query || (query_only && rest.is_empty()) {
        f.class(READ);
    } else if with_arg || query_only {
        // Setter form.
        f.class(ADMIN);
    } else if matches!(
        name.as_str(),
        "wal_checkpoint" | "optimize" | "shrink_memory"
    ) {
        f.class(ADMIN);
    } else {
        f.unknown();
    }
}
