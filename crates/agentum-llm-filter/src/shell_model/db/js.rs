//! Restricted JavaScript front-end for mongosh code (spec R01 section 2.6).
//!
//! Accepts a sequence of expression statements that are call chains
//! `ident(.ident | [lit] | (args))*` whose arguments are literals, plus the
//! `use db` / `show dbs` shell helpers. Anything else (variables, functions,
//! operators, template literals, loops, `eval`, ...) stops parsing with
//! `complete = false`; the caller then classifies the statement as unknown.

/// Parse failure marker. Carries no detail on purpose: the caller only needs
/// to know that the code is outside the accepted grammar.
#[derive(Debug)]
pub(super) struct Unsupported;

type R<T> = Result<T, Unsupported>;

const MAX_DEPTH: usize = 48;

const CTORS: &[&str] = &[
    "ObjectId",
    "ISODate",
    "NumberLong",
    "NumberInt",
    "NumberDecimal",
    "Decimal128",
    "UUID",
    "Timestamp",
    "BinData",
    "HexData",
    "MinKey",
    "MaxKey",
    "Date",
    "DBRef",
];

/// A literal value.
#[derive(Debug, Clone)]
pub(super) enum Val {
    Str(String),
    Num,
    Bool,
    Null,
    Regex,
    Obj(Vec<(String, Val)>),
    Arr(Vec<Val>),
    Ctor,
}

impl Val {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// A call argument: a literal, or (inside `print`-like wrappers) a nested chain.
#[derive(Debug, Clone)]
pub(super) enum Arg {
    Val(Val),
    Chain(Chain),
}

impl Arg {
    pub fn val(&self) -> Option<&Val> {
        match self {
            Arg::Val(v) => Some(v),
            Arg::Chain(_) => None,
        }
    }
}

/// One link of a call chain.
#[derive(Debug, Clone)]
pub(super) enum Link {
    /// `.name`
    Name(String),
    /// `[literal]`
    Index(Val),
    /// `(args)`
    Call(Vec<Arg>),
}

/// `base(.name | [lit] | (args))*`, `links[0]` is the base identifier.
#[derive(Debug, Clone)]
pub(super) struct Chain {
    pub links: Vec<Link>,
}

/// One statement of the program.
#[derive(Debug, Clone)]
pub(super) enum Stmt {
    Chain(Chain),
    /// `use name`
    Use(String),
    /// `show word`
    Show(String),
}

/// Parse result: the statements understood so far and whether the whole input
/// was understood.
#[derive(Debug, Default)]
pub(super) struct Program {
    pub stmts: Vec<Stmt>,
    pub complete: bool,
}

/// Parse `src` into a [`Program`].
pub(super) fn parse(src: &str) -> Program {
    let mut p = Parser {
        c: src.chars().collect(),
        pos: 0,
    };
    let mut stmts = Vec::new();
    let complete = p.program(&mut stmts).is_ok();
    Program { stmts, complete }
}

struct Parser {
    c: Vec<char>,
    pos: usize,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.c.get(self.pos).copied()
    }

    fn at(&self, n: usize) -> Option<char> {
        self.c.get(self.pos + n).copied()
    }

    fn bump(&mut self) {
        self.pos += 1;
    }

    fn eat(&mut self, ch: char) -> R<()> {
        if self.peek() == Some(ch) {
            self.bump();
            Ok(())
        } else {
            Err(Unsupported)
        }
    }

    /// Whitespace (including newlines) and comments.
    fn skip_ws(&mut self) -> R<()> {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => self.bump(),
                Some('/') if self.at(1) == Some('/') => {
                    while let Some(c) = self.peek() {
                        if c == '\n' || c == '\r' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some('/') if self.at(1) == Some('*') => {
                    self.pos += 2;
                    loop {
                        match self.peek() {
                            None => return Err(Unsupported),
                            Some('*') if self.at(1) == Some('/') => {
                                self.pos += 2;
                                break;
                            }
                            Some(_) => self.bump(),
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    /// Spaces, tabs and comments, but not newlines.
    fn skip_inline(&mut self) -> R<()> {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() && c != '\n' && c != '\r' => self.bump(),
                Some('/') if self.at(1) == Some('/') => {
                    while let Some(c) = self.peek() {
                        if c == '\n' || c == '\r' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some('/') if self.at(1) == Some('*') => {
                    self.pos += 2;
                    loop {
                        match self.peek() {
                            None => return Err(Unsupported),
                            Some('*') if self.at(1) == Some('/') => {
                                self.pos += 2;
                                break;
                            }
                            Some(_) => self.bump(),
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn peek_ident(&self) -> Option<String> {
        let c = self.peek()?;
        if !is_ident_start(c) {
            return None;
        }
        let mut n = 0;
        let mut s = String::new();
        while let Some(ch) = self.at(n) {
            if !is_ident_char(ch) {
                break;
            }
            s.push(ch);
            n += 1;
        }
        Some(s)
    }

    fn ident(&mut self) -> Option<String> {
        let s = self.peek_ident()?;
        self.pos += s.chars().count();
        Some(s)
    }

    fn program(&mut self, out: &mut Vec<Stmt>) -> R<()> {
        loop {
            loop {
                self.skip_ws()?;
                if self.peek() == Some(';') {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek().is_none() {
                return Ok(());
            }
            let stmt = self.stmt()?;
            out.push(stmt);
            self.skip_inline()?;
            match self.peek() {
                None | Some('\n') | Some('\r') => {}
                Some(';') => self.bump(),
                Some(_) => return Err(Unsupported),
            }
        }
    }

    fn stmt(&mut self) -> R<Stmt> {
        if let Some(word) = self.peek_ident() {
            if word == "use" || word == "show" {
                let save = self.pos;
                self.pos += word.len();
                while matches!(self.peek(), Some(' ') | Some('\t')) {
                    self.bump();
                }
                let helper = matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric()
                    || c == '_' || c == '\'' || c == '"');
                if helper {
                    let arg = self.helper_arg()?;
                    if word == "use" {
                        return Ok(Stmt::Use(arg));
                    }
                    // Remaining words of `show log startupWarnings` etc. are
                    // arguments of the helper.
                    while let Some(c) = self.peek() {
                        if c == '\n' || c == '\r' || c == ';' {
                            break;
                        }
                        self.bump();
                    }
                    return Ok(Stmt::Show(arg.to_ascii_lowercase()));
                }
                self.pos = save;
            }
        }
        let chain = self.chain(0)?;
        Ok(Stmt::Chain(chain))
    }

    fn helper_arg(&mut self) -> R<String> {
        match self.peek() {
            Some(q) if q == '\'' || q == '"' => self.string(),
            _ => {
                let mut s = String::new();
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$') {
                        s.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
                if s.is_empty() {
                    Err(Unsupported)
                } else {
                    Ok(s)
                }
            }
        }
    }

    fn is_wrapper(links: &[Link]) -> bool {
        let names: Vec<&str> = links
            .iter()
            .filter_map(|l| match l {
                Link::Name(n) => Some(n.as_str()),
                _ => None,
            })
            .collect();
        if names.len() != links.len() {
            return false;
        }
        matches!(
            names.as_slice(),
            ["print"]
                | ["printjson"]
                | ["printjsononeline"]
                | ["tojson"]
                | ["tojsononeline"]
                | ["JSON", "stringify"]
                | ["EJSON", "stringify"]
                | ["console", "log" | "info" | "warn" | "error" | "debug"]
        )
    }

    fn starts_chain(&self) -> bool {
        matches!(
            self.peek_ident().as_deref(),
            Some(
                "db" | "rs"
                    | "sh"
                    | "print"
                    | "printjson"
                    | "printjsononeline"
                    | "tojson"
                    | "tojsononeline"
                    | "JSON"
                    | "EJSON"
                    | "console"
            )
        )
    }

    fn chain(&mut self, depth: usize) -> R<Chain> {
        if depth > MAX_DEPTH {
            return Err(Unsupported);
        }
        let first = self.ident().ok_or(Unsupported)?;
        let mut links = vec![Link::Name(first)];
        loop {
            let save = self.pos;
            self.skip_ws()?;
            match self.peek() {
                Some('.') => {
                    self.bump();
                    self.skip_ws()?;
                    let n = self.ident().ok_or(Unsupported)?;
                    links.push(Link::Name(n));
                }
                Some('(') => {
                    self.bump();
                    let wrapper = Self::is_wrapper(&links);
                    let args = self.args(wrapper, depth)?;
                    links.push(Link::Call(args));
                }
                Some('[') => {
                    self.bump();
                    self.skip_ws()?;
                    let v = self.val(depth + 1)?;
                    self.skip_ws()?;
                    self.eat(']')?;
                    links.push(Link::Index(v));
                }
                _ => {
                    self.pos = save;
                    break;
                }
            }
        }
        Ok(Chain { links })
    }

    fn args(&mut self, wrapper: bool, depth: usize) -> R<Vec<Arg>> {
        let mut out = Vec::new();
        loop {
            self.skip_ws()?;
            if self.peek() == Some(')') {
                self.bump();
                return Ok(out);
            }
            self.skip_ws()?;
            let arg = if wrapper && self.starts_chain() {
                Arg::Chain(self.chain(depth + 1)?)
            } else {
                Arg::Val(self.val(depth + 1)?)
            };
            out.push(arg);
            self.skip_ws()?;
            match self.peek() {
                Some(',') => self.bump(),
                Some(')') => {}
                _ => return Err(Unsupported),
            }
        }
    }

    fn val(&mut self, depth: usize) -> R<Val> {
        if depth > MAX_DEPTH {
            return Err(Unsupported);
        }
        self.skip_ws()?;
        let c = self.peek().ok_or(Unsupported)?;
        match c {
            '\'' | '"' => Ok(Val::Str(self.string()?)),
            '{' => self.object(depth),
            '[' => self.array(depth),
            '/' => self.regex(),
            '-' | '+' => {
                self.bump();
                self.skip_ws()?;
                self.number_or_const()?;
                Ok(Val::Num)
            }
            c if c.is_ascii_digit() || c == '.' => {
                self.number_or_const()?;
                Ok(Val::Num)
            }
            c if is_ident_start(c) => {
                let word = self.ident().ok_or(Unsupported)?;
                match word.as_str() {
                    "true" | "false" => Ok(Val::Bool),
                    "null" | "undefined" => Ok(Val::Null),
                    "NaN" | "Infinity" => Ok(Val::Num),
                    "new" => {
                        self.skip_ws()?;
                        let name = self.ident().ok_or(Unsupported)?;
                        if !CTORS.contains(&name.as_str()) {
                            return Err(Unsupported);
                        }
                        if self.peek() == Some('(') {
                            self.bump();
                            self.ctor_args(depth)?;
                        }
                        Ok(Val::Ctor)
                    }
                    w if CTORS.contains(&w) => {
                        if self.peek() != Some('(') {
                            return Err(Unsupported);
                        }
                        self.bump();
                        self.ctor_args(depth)?;
                        Ok(Val::Ctor)
                    }
                    _ => Err(Unsupported),
                }
            }
            _ => Err(Unsupported),
        }
    }

    fn ctor_args(&mut self, depth: usize) -> R<()> {
        loop {
            self.skip_ws()?;
            if self.peek() == Some(')') {
                self.bump();
                return Ok(());
            }
            self.val(depth + 1)?;
            self.skip_ws()?;
            match self.peek() {
                Some(',') => self.bump(),
                Some(')') => {}
                _ => return Err(Unsupported),
            }
        }
    }

    fn number_or_const(&mut self) -> R<()> {
        match self.peek() {
            Some(c) if is_ident_start(c) => {
                let w = self.ident().ok_or(Unsupported)?;
                if w == "Infinity" || w == "NaN" {
                    Ok(())
                } else {
                    Err(Unsupported)
                }
            }
            Some('0') if matches!(self.at(1), Some('x') | Some('X')) => {
                self.pos += 2;
                let mut n = 0;
                while matches!(self.peek(), Some(c) if c.is_ascii_hexdigit()) {
                    self.bump();
                    n += 1;
                }
                if n == 0 {
                    Err(Unsupported)
                } else {
                    Ok(())
                }
            }
            Some(c) if c.is_ascii_digit() || c == '.' => {
                let mut digits = 0;
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.bump();
                    digits += 1;
                }
                if self.peek() == Some('.') {
                    self.bump();
                    while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                        self.bump();
                        digits += 1;
                    }
                }
                if digits == 0 {
                    return Err(Unsupported);
                }
                if matches!(self.peek(), Some('e') | Some('E')) {
                    self.bump();
                    if matches!(self.peek(), Some('+') | Some('-')) {
                        self.bump();
                    }
                    let mut e = 0;
                    while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                        self.bump();
                        e += 1;
                    }
                    if e == 0 {
                        return Err(Unsupported);
                    }
                }
                Ok(())
            }
            _ => Err(Unsupported),
        }
    }

    fn string(&mut self) -> R<String> {
        let quote = self.peek().ok_or(Unsupported)?;
        self.bump();
        let mut s = String::new();
        loop {
            let c = self.peek().ok_or(Unsupported)?;
            self.bump();
            if c == quote {
                return Ok(s);
            }
            match c {
                '\n' | '\r' => return Err(Unsupported),
                '\\' => {
                    let e = self.peek().ok_or(Unsupported)?;
                    self.bump();
                    match e {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        'b' => s.push('\u{8}'),
                        'f' => s.push('\u{c}'),
                        'v' => s.push('\u{b}'),
                        '0' => s.push('\0'),
                        '\n' | '\r' => {}
                        'x' => {
                            let h = self.hex(2)?;
                            s.push(char::from_u32(h).unwrap_or('\u{fffd}'));
                        }
                        'u' => {
                            if self.peek() == Some('{') {
                                self.bump();
                                let mut v: u32 = 0;
                                let mut n = 0;
                                while let Some(d) = self.peek().and_then(|c| c.to_digit(16)) {
                                    v = v.checked_mul(16).ok_or(Unsupported)? + d;
                                    self.bump();
                                    n += 1;
                                }
                                self.eat('}')?;
                                if n == 0 {
                                    return Err(Unsupported);
                                }
                                s.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                            } else {
                                let h = self.hex(4)?;
                                s.push(char::from_u32(h).unwrap_or('\u{fffd}'));
                            }
                        }
                        other => s.push(other),
                    }
                }
                other => s.push(other),
            }
        }
    }

    fn hex(&mut self, n: usize) -> R<u32> {
        let mut v: u32 = 0;
        for _ in 0..n {
            let d = self
                .peek()
                .and_then(|c| c.to_digit(16))
                .ok_or(Unsupported)?;
            self.bump();
            v = v * 16 + d;
        }
        Ok(v)
    }

    fn regex(&mut self) -> R<Val> {
        self.eat('/')?;
        let mut in_class = false;
        let mut any = false;
        loop {
            let c = self.peek().ok_or(Unsupported)?;
            self.bump();
            match c {
                '\n' | '\r' => return Err(Unsupported),
                '\\' => {
                    self.peek().ok_or(Unsupported)?;
                    self.bump();
                }
                '[' => in_class = true,
                ']' => in_class = false,
                '/' if !in_class => break,
                _ => {}
            }
            any = true;
        }
        if !any {
            return Err(Unsupported);
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_alphabetic()) {
            self.bump();
        }
        Ok(Val::Regex)
    }

    fn object(&mut self, depth: usize) -> R<Val> {
        self.eat('{')?;
        let mut pairs = Vec::new();
        loop {
            self.skip_ws()?;
            if self.peek() == Some('}') {
                self.bump();
                return Ok(Val::Obj(pairs));
            }
            let key = match self.peek() {
                Some(q) if q == '\'' || q == '"' => self.string()?,
                Some(c) if is_ident_start(c) => self.ident().ok_or(Unsupported)?,
                Some(c) if c.is_ascii_digit() => {
                    let start = self.pos;
                    self.number_or_const()?;
                    self.c[start..self.pos].iter().collect()
                }
                _ => return Err(Unsupported),
            };
            self.skip_ws()?;
            self.eat(':')?;
            let v = self.val(depth + 1)?;
            pairs.push((key, v));
            self.skip_ws()?;
            match self.peek() {
                Some(',') => self.bump(),
                Some('}') => {}
                _ => return Err(Unsupported),
            }
        }
    }

    fn array(&mut self, depth: usize) -> R<Val> {
        self.eat('[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws()?;
            if self.peek() == Some(']') {
                self.bump();
                return Ok(Val::Arr(items));
            }
            items.push(self.val(depth + 1)?);
            self.skip_ws()?;
            match self.peek() {
                Some(',') => self.bump(),
                Some(']') => {}
                _ => return Err(Unsupported),
            }
        }
    }
}
