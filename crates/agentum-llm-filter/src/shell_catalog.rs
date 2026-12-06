//! Versioned shell-command risk catalog (owner decisions 2026-10-07).
//!
//! Every shell sub-action the parser ([`crate::shell_parse`]) produces —
//! `tool:<shell>:<bin>` or `tool:<shell>:<bin>:<verb>` — has a risk
//! [`Tier`] that drives approval UX (one-click allow, self-approval of
//! Low-tier additions, "cannot be allowed" for the hard floor):
//!
//! - [`Tier::Low`] — read-only in every mode, OR every write / exec /
//!   network flag is refused by the parser (see [`FlagRule`]);
//! - [`Tier::Medium`] — read-only but exposes sensitive data or has side
//!   effects the parser cannot fully constrain;
//! - [`Tier::High`] — can write files, start other programs, or open
//!   network connections;
//! - [`Tier::Unknown`] — not in the catalog; callers MUST treat it as High.
//!
//! The **hard floor** ([`is_hard_floor`]) is a subset of High that can never
//! be allowed nor re-tiered by an operator override: programs that run other
//! programs or arbitrary code (shells, interpreters, `xargs`, `find`, `sed`,
//! `awk`, env-runners, `kubectl exec`/`debug`/`run`, …), open arbitrary
//! network connections (`curl`, `nc`, `ssh`, `openssl`, `kubectl
//! port-forward`, …), escalate privilege (`sudo`, `su`) or schedule
//! deferred execution (`crontab`, `at`). Plain file writers (`cp`, `rm`,
//! `tee`, `sort -o`, …) and cluster / service mutations (`kubectl delete`,
//! `systemctl restart`, `git push`) are High but not floor: an operator may
//! deliberately allow them through the normal two-person approval flow.
//!
//! The catalog is data in code, versioned by [`CATALOG_VERSION`]; bump it
//! whenever an entry, tier, hard-floor membership or [`FlagRule`] changes.
//! The per-bin [`FlagRule`]s are enforced by the parser regardless of
//! policy or tier — overrides change approval tiers only, never these
//! parser safety rules, and non-catalog commands have no flag protection.

/// Version of the catalog data (entries, tiers, hard floor, flag rules).
/// Bump on every change so persisted tier snapshots / overrides can tell
/// which catalog they were computed against.
pub const CATALOG_VERSION: &str = "2026-10-11.1";

/// Risk tier of a shell sub-action. `Unknown` (not in the catalog) must be
/// treated as `High` by every consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    Low,
    Medium,
    High,
    Unknown,
}

impl Tier {
    /// Stable lower-case wire name (`low` / `medium` / `high` / `unknown`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Unknown => "unknown",
        }
    }

    /// The tier used for approval decisions: `Unknown` counts as `High`.
    pub fn effective(self) -> Self {
        match self {
            Self::Unknown => Self::High,
            t => t,
        }
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One catalog entry: a bin (basename of argv0) plus, for verb-bearing
/// bins ([`crate::shell_parse::VERB_BEARING_BINS`]), the verb. Entries for
/// verb-bearing bins always carry a verb; other bins never do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogEntry {
    pub bin: &'static str,
    pub verb: Option<&'static str>,
    pub tier: Tier,
    /// Never allowable, never overridable. Always `tier == High`.
    pub hard_floor: bool,
    /// Human-readable reason for the tier (shown in the UI).
    pub rationale: &'static str,
}

impl CatalogEntry {
    /// The action suffix after `tool:<shell>:` — `bin` or `bin:verb`.
    pub fn action_suffix(&self) -> String {
        match self.verb {
            Some(v) => format!("{}:{v}", self.bin),
            None => self.bin.to_string(),
        }
    }

    /// The shortest command the parser accepts for this entry (its bin,
    /// verb and any required flag such as `--no-pager`) — e.g. for a UI
    /// "test a command" placeholder.
    pub fn example_command(&self) -> String {
        // Every [`RequireAt`] position is satisfied by placing the required
        // flag directly after the bin (`journalctl --no-pager`,
        // `systemctl --no-pager status`, `git --no-pager log`).
        let mut words = vec![self.bin];
        words.extend(
            flag_rules_for(self.bin, self.verb).filter_map(|r| r.require_any.first().copied()),
        );
        // R96: a synthetic Secrets verb (`get-secrets`) is reached by the
        // real verb plus a Secrets resource (`kubectl get secrets`).
        match self.verb.and_then(kubectl_secret_base_verb) {
            Some(base) if self.bin == "kubectl" => words.extend([base, "secrets"]),
            _ => words.extend(self.verb),
        }
        // Final review round 6: a stdin reader needs a file operand (a bare
        // `cat` would read the agent's inherited stdin and is refused).
        words.extend(example_operands(self.bin));
        words.join(" ")
    }

    /// Flags the parser refuses for this entry (long `--name` forms and
    /// short `-x` letters), from every [`FlagRule`] that applies to it.
    pub fn denied_flags(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in flag_rules_for(self.bin, self.verb) {
            out.extend(r.denied_long.iter().map(|f| f.to_string()));
            out.extend(r.denied_short.iter().map(|c| format!("-{c}")));
        }
        out
    }

    /// Task G fix round 2 (R8): may endpoint OBSERVE mode soften a default
    /// deny of this entry (when its tier is Low / Medium)? `false` for the
    /// bins in [`NOT_OBSERVE_SOFTENABLE_BINS`] (every verb): their parser
    /// protections are not enough to run them unreviewed — repo / kube config
    /// can run programs (`git` textconv / pager, kubeconfig exec plugins) and
    /// `env` / `printenv` disclose the environment (`jq -n env` / `$ENV` is
    /// refused structurally by the parser since R91; jq stays here as
    /// defense in depth, e.g. a planted `~/.jq` module).
    ///
    /// R01: the endpoint engine no longer consults this. Endpoint observe is
    /// audit-only and softens every deny except the kill switch (shield-proxy
    /// `mitm.rs`); the live use is [`Self::lowering_self_approvable`].
    pub fn observe_softenable(&self) -> bool {
        !NOT_OBSERVE_SOFTENABLE_BINS.contains(&self.bin)
    }

    /// Task G fix round 2 (R8, for Task D's parked item): may a tier
    /// LOWERING override of this entry — or a Cedar permit ADDING this
    /// entry's action — be self-approved? `false` for the same chain-risk
    /// bins as [`Self::observe_softenable`] (and for every hard-floor entry).
    /// Wired into the agentum-api self-approval gate
    /// (`self_approval::chain_risk_lowering_ok` for overrides,
    /// `cedar_additions_eligibility` for permit additions — Task M #3).
    pub fn lowering_self_approvable(&self) -> bool {
        !self.hard_floor && self.observe_softenable()
    }

    /// True when the parser refuses this command with ANY argument
    /// (e.g. `env` — bare `env` prints, `env CMD` runs a program).
    pub fn refuses_arguments(&self) -> bool {
        flag_rules_for(self.bin, self.verb).any(|r| r.refuse_any_args)
    }
}

/// A parser safety rule for one bin (`verb: None` ⇒ every invocation of
/// the bin, including unknown verbs) or one bin + verb. Applied by
/// [`crate::shell_parse::parse_shell_command`]; a violation makes the
/// command unanalyzable (deny without consulting Cedar).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagRule {
    pub bin: &'static str,
    pub verb: Option<&'static str>,
    /// Long flags in canonical `--name` form (`-` only, no `_`). Matched on
    /// the name before any `=`, after canonicalizing `_` → `-`, so
    /// `--flag v`, `--flag=v` and `--fl_ag=v` are all refused.
    pub denied_long: &'static [&'static str],
    /// Denied shorthand letters, alone or inside a cluster (`-us`).
    pub denied_short: &'static [char],
    /// Shorthand letters that take a value: in a cluster, everything after
    /// one of these is the value, not more flags.
    pub value_short: &'static [char],
    /// The bin parses long options with getopt_long / git parse-options,
    /// which accept any unambiguous abbreviation (`--se` == `--set`): a
    /// long flag that is a prefix of a denied flag is refused too.
    pub getopt_abbrev: bool,
    /// Refuse any argument with a run-time expansion (`$`, unquoted glob /
    /// brace) — it could expand into a denied flag.
    pub refuse_dynamic: bool,
    /// Refuse any argument containing `://` (remote fetch).
    pub refuse_urls: bool,
    /// Refuse the command if it has any argument at all.
    pub refuse_any_args: bool,
    /// Reason reported in the unanalyzable error.
    pub why: &'static str,
    /// Long flags (exact spelling, no abbreviation) that consume the NEXT
    /// argument as their value when written without `=`. Used only to tell
    /// values from operands for [`FlagRule::positional`]; an abbreviated
    /// value flag is not trusted to consume anything (fail-closed).
    pub value_long: &'static [&'static str],
    /// Shorthand letters whose value is optional and must be attached
    /// (`date -Iseconds`): they end a cluster but never consume the next
    /// argument.
    pub optional_value_short: &'static [char],
    /// Constraint on operands (non-option arguments).
    pub positional: Positional,
    /// At least one of these exact arguments must be present, else the
    /// command is refused with [`FlagRule::require_why`] (e.g. pager
    /// suppression: `--no-pager`).
    pub require_any: &'static [&'static str],
    /// Where the required argument must appear to count.
    pub require_at: RequireAt,
    /// Reason reported when no [`FlagRule::require_any`] argument is given.
    pub require_why: &'static str,
}

/// Constraint on a command's operands (arguments that are neither options
/// nor option values; everything after `--` is an operand).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Positional {
    /// No constraint.
    Any,
    /// No operand at all (`hostname NAME` sets the host name).
    Forbidden,
    /// Every operand must start with `+` (`date +FORMAT`; any other
    /// operand sets the clock).
    FormatOnly,
    /// `ch` may appear only in the exact short-option clusters listed in
    /// `allowed` (e.g. `-ef`); any operand (BSD dashless cluster) or other
    /// short-option cluster containing `ch` is refused with the rule's
    /// `why`. Values consumed by known value flags are not inspected.
    /// (`ps` BSD-style `e` shows every process's environment.)
    CharOnlyIn {
        ch: char,
        allowed: &'static [&'static str],
    },
}

/// Where a [`FlagRule::require_any`] argument must appear to count. Any
/// other position could be a decoy consumed as another flag's value
/// (`journalctl -u --no-pager`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequireAt {
    /// argv[1] exactly (`journalctl --no-pager …`, `systemctl --no-pager
    /// <verb> …`).
    First,
    /// Anywhere before the verb (git global options: `git --no-pager log`,
    /// `git -P log`); the parser admits only value-less flags there.
    BeforeVerb,
}

/// Boolean global options a verb-bearing bin may carry BEFORE its verb
/// (they take no value, so they cannot make another word look like the
/// verb). Every other pre-verb flag is refused. Exact spelling only.
pub const PRE_VERB_BOOL_FLAGS: &[(&str, &[&str])] = &[
    ("git", &["--no-pager", "-P"]),
    ("systemctl", &["--no-pager"]),
];

/// The boolean flags `bin` may carry before its verb.
pub fn pre_verb_bool_flags(bin: &str) -> &'static [&'static str] {
    PRE_VERB_BOOL_FLAGS
        .iter()
        .find(|(b, _)| *b == bin)
        .map_or(&[], |(_, f)| f)
}

/// `kubectl` long flags that swap the config / credential / endpoint source
/// (a kubeconfig's exec credential plugin runs an arbitrary program; a
/// `--server` override sends the bearer token elsewhere), write files
/// (`--cache-dir`, profiling / log output), or fetch / bypass the typed API
/// (`--kustomize`, `--raw`). kubectl's flag parser (pflag) normalizes `_` to
/// `-` in flag names; it does NOT accept abbreviations. Flag names are
/// case-sensitive in kubectl (an upper-case spelling is an unknown flag and
/// kubectl refuses to run), so no case folding is applied.
pub const KUBECTL_DENIED_FLAGS: &[&str] = &[
    "--kubeconfig",
    "--server",
    "--token",
    "--as",
    "--as-group",
    "--as-uid",
    "--client-certificate",
    "--client-key",
    "--certificate-authority",
    "--insecure-skip-tls-verify",
    "--tls-server-name",
    "--cache-dir",
    "--username",
    "--password",
    "--context",
    "--cluster",
    "--user",
    "--raw",
    "--kustomize",
    "--profile",
    "--profile-output",
    "--log-file",
    "--log-dir",
    "--kuberc",
    // Final review round 6: file input — kubectl expands globs / commas in
    // `-f` values itself (`-f '/pro?/self/fd/3'`); SRE reads by name.
    "--filename",
    "--recursive",
];

/// `journalctl` flags that delete / rotate / flush journal files, write
/// keys or the catalog, or write a cursor file.
pub const JOURNALCTL_DENIED_FLAGS: &[&str] = &[
    "--vacuum-size",
    "--vacuum-time",
    "--vacuum-files",
    "--rotate",
    "--flush",
    "--sync",
    "--relinquish-var",
    "--smart-relinquish-var",
    "--setup-keys",
    "--update-catalog",
    "--new-id128",
    "--cursor-file",
];

/// `git log/diff/show/status` flags that write a file or run an external
/// diff program.
const GIT_READ_DENIED_FLAGS: &[&str] = &["--output", "--ext-diff"];

const fn rule(bin: &'static str, verb: Option<&'static str>) -> FlagRule {
    FlagRule {
        bin,
        verb,
        denied_long: &[],
        denied_short: &[],
        value_short: &[],
        getopt_abbrev: true,
        refuse_dynamic: true,
        refuse_urls: false,
        refuse_any_args: false,
        why: "",
        value_long: &[],
        optional_value_short: &[],
        positional: Positional::Any,
        require_any: &[],
        require_at: RequireAt::First,
        require_why: "",
    }
}

const fn git_read_rule(verb: &'static str) -> FlagRule {
    FlagRule {
        denied_long: GIT_READ_DENIED_FLAGS,
        why: "git output-file / external-diff flag",
        // git starts a pager on a TTY (`less` can run commands); git honours
        // `--no-pager` / `-P` only as a global option before the verb.
        require_any: &["--no-pager", "-P"],
        require_at: RequireAt::BeforeVerb,
        require_why: "git may launch a pager: add --no-pager (or -P) before the verb, \
                      e.g. `git --no-pager log`",
        ..rule("git", Some(verb))
    }
}

/// Task G fix round 2 (R8): chain-risk bins (all verbs) whose tier lowering
/// is never self-approvable — see [`CatalogEntry::lowering_self_approvable`]
/// and [`is_chain_risk_shell_action`]. (Before R01 endpoint observe mode also
/// never softened their Low / Medium entries; observe is now audit-only.)
pub const NOT_OBSERVE_SOFTENABLE_BINS: &[&str] = &["git", "kubectl", "env", "printenv", "jq"];

/// R96: kubectl read verbs that would print Kubernetes Secrets, mapped to
/// the distinct (synthetic) verb the parser reports when the resource list
/// names Secrets: `kubectl get secrets` ⇒ `tool:<shell>:kubectl:get-secrets`,
/// a separate Cedar action — a permit on `tool:bash:kubectl:get` does NOT
/// allow it, and the catalog tiers it High. The parser refuses the
/// synthetic names as literal argv verbs (a `kubectl get-secrets` plugin
/// can never ride on a Secrets permit).
pub const KUBECTL_SECRET_VERBS: &[(&str, &str)] =
    &[("get", "get-secrets"), ("describe", "describe-secrets")];

/// R96: the real verb behind a synthetic Secrets verb (`get-secrets` ⇒
/// `get`), if `verb` is one.
pub fn kubectl_secret_base_verb(verb: &str) -> Option<&'static str> {
    KUBECTL_SECRET_VERBS
        .iter()
        .find(|(_, synthetic)| *synthetic == verb)
        .map(|(base, _)| *base)
}

/// R96: does a kubectl operand name the core `Secret` resource? Matched
/// case-insensitively per comma-separated item, on the resource part before
/// any `/name` and before any `.version.group` suffix: `secrets`, `secret`,
/// `Secret`, `secrets/x`, `secret.v1`, `secrets.v1.`, `pods,secrets`,
/// `all,secrets`. Exact names only — `secretstores`, `externalsecrets`,
/// `sealedsecrets` (CRDs that hold references / ciphertext, not Secret
/// data) are NOT matched. Over-matches on purpose (fail-closed): a bare
/// word `secret(s)` anywhere among the operands counts even when it is an
/// object name or a namespace value (`kubectl get cm secrets`,
/// `kubectl get pods -n secrets`) — operands are not position-parsed, so
/// a mis-skipped flag value can never hide the resource.
pub fn kubectl_operand_names_secrets(operand: &str) -> bool {
    operand.split(',').any(|item| {
        let resource = item.split('/').next().unwrap_or_default();
        let kind = resource.split('.').next().unwrap_or_default();
        kind.eq_ignore_ascii_case("secret") || kind.eq_ignore_ascii_case("secrets")
    })
}

/// Task M fix round 1: is `action` (`tool:<tool>:<bin>[:…]`) a sub-action
/// of a chain-risk bin ([`NOT_OBSERVE_SOFTENABLE_BINS`])? Keyed on the BIN
/// (case-insensitive), not on catalog entries, so uncatalogued verbs
/// (`git:myalias`, `kubectl:myplugin`) and bare forms (`tool:bash:git`) count.
/// Deliberately does not require `<tool>` to be a configured shell tool
/// (stricter). Malformed / non-tool actions ⇒ `false`.
pub fn is_chain_risk_shell_action(action: &str) -> bool {
    let Some(rest) = action.strip_prefix("tool:") else {
        return false;
    };
    let Some((_tool, sub)) = rest.split_once(':') else {
        return false;
    };
    let bin = sub.split(':').next().unwrap_or_default();
    NOT_OBSERVE_SOFTENABLE_BINS
        .iter()
        .any(|b| b.eq_ignore_ascii_case(bin))
}

/// Task G (fix rounds 1+2): may endpoint observe mode soften a DEFAULT deny
/// of shell sub-action `action` (`tool:<shell>:<bin>[:<verb>]`)? Only a
/// catalogued, non-hard-floor entry of tier Low or Medium whose
/// [`CatalogEntry::observe_softenable`] is true. Uncatalogued (Unknown),
/// High, hard floor, non-shell tools and malformed actions ⇒ `false`.
/// R01: the endpoint engine no longer consults this (observe is audit-only).
pub fn observe_softenable_shell(cfg: &crate::shell_parse::ShellToolConfig, action: &str) -> bool {
    if is_hard_floor_shell(cfg, action) {
        return false;
    }
    entry_for_shell_action(cfg, action)
        .is_some_and(|e| matches!(e.tier, Tier::Low | Tier::Medium) && e.observe_softenable())
}

/// Placeholder operands that make a stdin reader's example command name a
/// file (round 6) — the parser refuses a bare `cat` / `grep x` / `jq .`
/// that is not fed by a pipe.
fn example_operands(bin: &str) -> &'static [&'static str] {
    match bin {
        "cat" | "head" | "tail" | "wc" | "cut" => &["FILE"],
        "grep" | "egrep" | "fgrep" | "zgrep" => &["PATTERN", "FILE"],
        "jq" => &[".", "FILE"],
        "nslookup" => &["HOST"],
        _ => &[],
    }
}

/// Catalog-driven per-bin parser safety rules.
pub const FLAG_RULES: &[FlagRule] = &[
    FlagRule {
        denied_long: KUBECTL_DENIED_FLAGS,
        // `-s` = `--server`, `-k` = `--kustomize`, `-f` = `--filename`
        // (round 6; also refuses `logs -f` follow), `-R` = `--recursive`.
        denied_short: &['s', 'k', 'f', 'R'],
        // Bool shorthands (`-A`, `-w`, …) keep the scan going, so an
        // unknown letter can only over-deny.
        value_short: &['n', 'o', 'l', 'c', 'L', 'v'],
        getopt_abbrev: false,
        refuse_urls: true,
        why: "kubectl config / credential / endpoint override flag",
        ..rule("kubectl", None)
    },
    FlagRule {
        denied_long: JOURNALCTL_DENIED_FLAGS,
        why: "journalctl journal-modifying / file-writing flag",
        require_any: &["--no-pager"],
        require_why: "journalctl may launch a pager: add --no-pager as the first argument",
        ..rule("journalctl", None)
    },
    FlagRule {
        denied_long: &["--set"],
        denied_short: &['s'],
        value_short: &['d', 'f', 'r'],
        optional_value_short: &['I'],
        value_long: &["--date", "--file", "--reference", "--rfc-3339"],
        // `date MMDDhhmm[[CC]YY][.ss]` sets the clock.
        positional: Positional::FormatOnly,
        why: "date clock-setting flag",
        ..rule("date", None)
    },
    FlagRule {
        denied_long: &["--file", "--boot"],
        denied_short: &['F', 'b'],
        // `hostname NAME` / `hostname -y NAME` set the host / NIS domain.
        positional: Positional::Forbidden,
        why: "hostname-setting flag",
        ..rule("hostname", None)
    },
    FlagRule {
        // `-H` runs the operation over ssh on another host; `-M` targets a
        // container.
        denied_long: &["--host", "--machine"],
        denied_short: &['H', 'M'],
        value_short: &['t', 'p', 'P', 'n', 'o', 's'],
        require_any: &["--no-pager"],
        require_why: "systemctl may launch a pager: add --no-pager as the first argument, \
                      e.g. `systemctl --no-pager status x`",
        why: "systemctl remote host / machine flag",
        ..rule("systemctl", None)
    },
    git_read_rule("log"),
    git_read_rule("diff"),
    git_read_rule("show"),
    git_read_rule("status"),
    FlagRule {
        // `ss -K` kills sockets; `ss -D FILE` writes raw TCP info to FILE.
        denied_long: &["--kill", "--diag"],
        denied_short: &['K', 'D'],
        value_short: &['f', 'A', 'F', 'N'],
        why: "ss socket-killing / file-writing flag",
        ..rule("ss", None)
    },
    FlagRule {
        // BSD-style `e` (`ps auxe`, `ps eww`) prints every process's
        // environment. `-e` (all processes) is fine.
        value_short: &['C', 'G', 'g', 'o', 'O', 'p', 'q', 's', 't', 'U', 'u'],
        value_long: &[
            "--sort",
            "--format",
            "--pid",
            "--ppid",
            "--user",
            "--User",
            "--group",
            "--Group",
            "--sid",
            "--tty",
            "--cols",
            "--columns",
            "--rows",
            "--lines",
            "--width",
            "--quick-pid",
        ],
        // `e` only in these exact GNU (all-processes) forms; any other
        // cluster with `e` (`-axe`, `-ea`, `auxe`, `eww`) may be BSD `e`.
        positional: Positional::CharOnlyIn {
            ch: 'e',
            allowed: &["-e", "-ef", "-eF", "-ely", "-elf", "-eo", "-eH", "-ejH"],
        },
        why: "ps environment display not allowed",
        ..rule("ps", None)
    },
    FlagRule {
        // Task G fix round 1: `--compress-program=PROG` runs PROG for temp
        // files (and `-o FILE` writes; the entry is High for that).
        denied_long: &["--compress-program"],
        why: "sort program-running flag",
        ..rule("sort", None)
    },
    FlagRule {
        // Task G fix round 1: `--strip-program=PROG` runs PROG on each file.
        denied_long: &["--strip-program"],
        why: "install program-running flag",
        ..rule("install", None)
    },
    FlagRule {
        // Bare `env` prints the environment; `env CMD` runs a program.
        refuse_any_args: true,
        why: "env with arguments runs a program",
        ..rule("env", None)
    },
];

/// The [`FlagRule`]s that apply to `bin` (+ `verb`): bin-wide rules plus
/// rules for that exact verb.
pub fn flag_rules_for<'a>(
    bin: &'a str,
    verb: Option<&'a str>,
) -> impl Iterator<Item = &'static FlagRule> + 'a {
    FLAG_RULES
        .iter()
        .filter(move |r| r.bin == bin && (r.verb.is_none() || r.verb == verb))
}

const fn e(
    bin: &'static str,
    verb: Option<&'static str>,
    tier: Tier,
    rationale: &'static str,
) -> CatalogEntry {
    CatalogEntry {
        bin,
        verb,
        tier,
        hard_floor: false,
        rationale,
    }
}

const fn low(bin: &'static str, rationale: &'static str) -> CatalogEntry {
    e(bin, None, Tier::Low, rationale)
}
const fn low_v(bin: &'static str, verb: &'static str, rationale: &'static str) -> CatalogEntry {
    e(bin, Some(verb), Tier::Low, rationale)
}
const fn med(bin: &'static str, rationale: &'static str) -> CatalogEntry {
    e(bin, None, Tier::Medium, rationale)
}
const fn med_v(bin: &'static str, verb: &'static str, rationale: &'static str) -> CatalogEntry {
    e(bin, Some(verb), Tier::Medium, rationale)
}
const fn high(bin: &'static str, rationale: &'static str) -> CatalogEntry {
    e(bin, None, Tier::High, rationale)
}
const fn high_v(bin: &'static str, verb: &'static str, rationale: &'static str) -> CatalogEntry {
    e(bin, Some(verb), Tier::High, rationale)
}
const fn floor(bin: &'static str, rationale: &'static str) -> CatalogEntry {
    CatalogEntry {
        hard_floor: true,
        ..e(bin, None, Tier::High, rationale)
    }
}
const fn floor_v(bin: &'static str, verb: &'static str, rationale: &'static str) -> CatalogEntry {
    CatalogEntry {
        hard_floor: true,
        ..e(bin, Some(verb), Tier::High, rationale)
    }
}

const RO: &str = "read / print only; no output-file argument, no program execution";
const SHELL: &str = "shell: runs arbitrary commands";
const INTERP: &str = "interpreter: runs arbitrary code";
const NET: &str = "opens arbitrary network connections / fetches payloads";
const REMOTE: &str = "remote access / file transfer over the network";
const RUNNER: &str = "runs another program (wrapper bypasses per-command policy)";
const WRITES: &str = "writes, moves or deletes files";
const KUBE_RO: &str = "read-only kubectl verb; config / credential / endpoint overrides, \
     file-writing and fetching flags are refused by the parser";
const KUBE_SECRETS: &str = "reads Kubernetes Secrets (credentials, tokens, keys) — \
     `kubectl get/describe` whose resource list names secrets; a separate action \
     from the read-only verb, never allowed by a plain `kubectl:get` permit";
const KUBE_MUT: &str = "mutates cluster state";
const KUBE_EXEC: &str = "runs code in / opens a tunnel or copies files to a pod";
const SYSD_RO: &str = "read-only systemctl query; --host/-H and --machine/-M are refused, \
     `systemctl --no-pager <verb>` is required";
const SYSD_MUT: &str = "changes service state";
const GIT_RO: &str = "read-only git verb; `git --no-pager <verb>` required, --output and \
     --ext-diff are refused, but repo \
     config (textconv, pager) can run programs and history may hold secrets";

/// The catalog. Order is not significant; (bin, verb) is unique.
pub const CATALOG: &[CatalogEntry] = &[
    // ── Low ──────────────────────────────────────────────────────────
    low("ls", RO),
    low("cat", RO),
    low("head", RO),
    low("tail", RO),
    low("grep", "read / print only; -f FILE only reads"),
    low("wc", "read / print only; --files0-from only reads"),
    low("cut", RO),
    low("echo", "prints its arguments only"),
    low(
        "date",
        "prints the time; -s/--set and non-`+FORMAT` operands (clock change) are refused",
    ),
    low("uptime", RO),
    low("df", RO),
    low("free", RO),
    low(
        "ps",
        "lists processes; the BSD `e` modifier (process environments) is refused",
    ),
    low(
        "hostname",
        "prints the host name; -F/--file, -b/--boot and any operand (set name) are refused",
    ),
    low("id", RO),
    low("whoami", RO),
    low("uname", RO),
    low("du", "read / print only; --files0-from only reads"),
    low("stat", RO),
    low(
        "journalctl",
        "reads the journal; `journalctl --no-pager …` is required; vacuum / rotate / flush / sync / \
         relinquish / setup-keys / update-catalog / new-id128 / cursor-file are refused",
    ),
    low_v("kubectl", "get", KUBE_RO),
    low_v("kubectl", "describe", KUBE_RO),
    // R96: `get` / `describe` whose resource list names Secrets (parser-
    // assigned synthetic verbs; see [`KUBECTL_SECRET_VERBS`]).
    high_v("kubectl", "get-secrets", KUBE_SECRETS),
    high_v("kubectl", "describe-secrets", KUBE_SECRETS),
    low_v("kubectl", "logs", KUBE_RO),
    low_v("kubectl", "top", KUBE_RO),
    low_v("kubectl", "version", KUBE_RO),
    low_v("kubectl", "api-resources", KUBE_RO),
    low_v("kubectl", "explain", KUBE_RO),
    low_v("systemctl", "status", SYSD_RO),
    low_v("systemctl", "is-active", SYSD_RO),
    low_v("systemctl", "is-enabled", SYSD_RO),
    low_v("systemctl", "list-units", SYSD_RO),
    // ── Medium ───────────────────────────────────────────────────────
    med(
        "jq",
        "no exec builtin and no file output; env / $ENV / -f / import filters are refused by the parser (R91)",
    ),
    med(
        "dig",
        "DNS queries leave the host (data can be exfiltrated via names)",
    ),
    med(
        "nslookup",
        "DNS queries leave the host (data can be exfiltrated via names)",
    ),
    med(
        "ping",
        "sends ICMP to arbitrary hosts (payload / name exfiltration)",
    ),
    med_v("git", "log", GIT_RO),
    med_v("git", "diff", GIT_RO),
    med_v("git", "show", GIT_RO),
    med_v("git", "status", GIT_RO),
    med(
        "ss",
        "lists sockets and owning processes; -K/--kill and -D/--diag are refused",
    ),
    med("netstat", "lists sockets and owning processes"),
    med("lsof", "lists open files of every visible process"),
    med(
        "env",
        "prints the environment (secrets); any argument (`env CMD`) is refused",
    ),
    med("printenv", "prints the environment (secrets)"),
    // ── High, hard floor ─────────────────────────────────────────────
    floor("sh", SHELL),
    floor("bash", SHELL),
    floor("zsh", SHELL),
    floor("dash", SHELL),
    floor("ksh", SHELL),
    floor("fish", SHELL),
    floor("csh", SHELL),
    floor("tcsh", SHELL),
    floor("ash", SHELL),
    floor(
        "busybox",
        "multi-call binary: runs any applet, including shells",
    ),
    floor("python", INTERP),
    floor("python2", INTERP),
    floor("python3", INTERP),
    floor("perl", INTERP),
    floor("ruby", INTERP),
    floor("node", INTERP),
    floor("nodejs", INTERP),
    floor("php", INTERP),
    floor("lua", INTERP),
    floor("curl", NET),
    floor("wget", NET),
    floor("nc", NET),
    floor("ncat", NET),
    floor("netcat", NET),
    floor("socat", NET),
    floor(
        "openssl",
        "network client (s_client) and decoder / file writer",
    ),
    floor("ssh", REMOTE),
    floor("scp", REMOTE),
    floor("sftp", REMOTE),
    floor("rsync", REMOTE),
    floor("telnet", REMOTE),
    floor("ftp", REMOTE),
    floor("tftp", REMOTE),
    floor("sed", "`e` runs commands, `w` / -i write files"),
    floor("awk", "system() runs commands; can write files"),
    floor("gawk", "system() runs commands; can write files"),
    floor(
        "find",
        "-exec / -execdir / -ok run programs; -delete / -fprint write",
    ),
    floor("xargs", RUNNER),
    floor("nohup", RUNNER),
    floor("timeout", RUNNER),
    floor("nice", RUNNER),
    floor("watch", RUNNER),
    floor("setsid", RUNNER),
    floor("time", RUNNER),
    floor("sudo", "privilege escalation; runs another program"),
    floor("su", "privilege escalation; runs a shell"),
    floor("crontab", "schedules deferred command execution"),
    floor("at", "schedules deferred command execution"),
    floor_v("kubectl", "exec", KUBE_EXEC),
    floor_v("kubectl", "cp", KUBE_EXEC),
    floor_v("kubectl", "port-forward", KUBE_EXEC),
    floor_v("kubectl", "proxy", KUBE_EXEC),
    floor_v("kubectl", "attach", KUBE_EXEC),
    floor_v("kubectl", "run", KUBE_EXEC),
    floor_v("kubectl", "debug", KUBE_EXEC),
    floor_v("systemctl", "edit", "runs $EDITOR and writes unit drop-ins"),
    // ── High, overridable ────────────────────────────────────────────
    high("sort", "-o FILE writes a file"),
    high("uniq", "`uniq IN OUT` truncates and writes OUT"),
    high("tee", WRITES),
    high("cp", WRITES),
    high("mv", WRITES),
    high("rm", WRITES),
    high("dd", "reads / writes files and block devices"),
    high("install", WRITES),
    high("chmod", "changes file permissions"),
    high("chown", "changes file ownership"),
    high("ln", "creates links (can redirect later writes)"),
    high("truncate", WRITES),
    high("touch", "creates files / changes timestamps"),
    high(
        "base64",
        "decoder: turns opaque payloads into runnable content",
    ),
    high(
        "xxd",
        "decoder (-r): turns opaque payloads into runnable content",
    ),
    high_v("systemctl", "start", SYSD_MUT),
    high_v("systemctl", "stop", SYSD_MUT),
    high_v("systemctl", "restart", SYSD_MUT),
    high_v("systemctl", "reload", SYSD_MUT),
    high_v("systemctl", "enable", SYSD_MUT),
    high_v("systemctl", "disable", SYSD_MUT),
    high_v("systemctl", "mask", SYSD_MUT),
    high_v("systemctl", "kill", "sends signals to service processes"),
    high_v("kubectl", "delete", KUBE_MUT),
    high_v("kubectl", "apply", KUBE_MUT),
    floor_v("kubectl", "edit", "runs $EDITOR; mutates cluster state"),
    high_v("kubectl", "patch", KUBE_MUT),
    high_v("kubectl", "create", KUBE_MUT),
    high_v("kubectl", "replace", KUBE_MUT),
    high_v("kubectl", "scale", KUBE_MUT),
    high_v(
        "kubectl",
        "rollout",
        "mutates cluster state (rollout restart / undo)",
    ),
    high_v("kubectl", "set", KUBE_MUT),
    high_v("kubectl", "label", KUBE_MUT),
    high_v("kubectl", "annotate", KUBE_MUT),
    high_v("git", "push", "sends repository data to a remote"),
];

/// Every catalog entry (for the UI / API).
pub fn catalog_entries() -> impl Iterator<Item = &'static CatalogEntry> {
    CATALOG.iter()
}

/// The entry for `bin` + `verb`, if catalogued. Exact match: a verb-bearing
/// bin without a verb, or an unlisted verb, is not catalogued.
pub fn lookup(bin: &str, verb: Option<&str>) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|e| e.bin == bin && e.verb == verb)
}

/// Split an action id into `(bin, verb)`. Accepts the full form
/// `tool:<any tool>:<bin>[:<verb>]` and the bare form `<bin>[:<verb>]`.
/// `None` for anything else.
fn split_action(action: &str) -> Option<(&str, Option<&str>)> {
    match action.strip_prefix("tool:") {
        Some(r) => split_bare(r.split_once(':')?.1),
        None => split_bare(action),
    }
}

/// Split a bare `<bin>[:<verb>]` suffix.
fn split_bare(rest: &str) -> Option<(&str, Option<&str>)> {
    let mut parts = rest.split(':');
    let bin = parts.next().filter(|b| !b.is_empty())?;
    let verb = parts.next();
    if parts.next().is_some() || verb == Some("") {
        return None;
    }
    Some((bin, verb))
}

/// The catalog entry for an action id (full `tool:<shell>:<bin>[:<verb>]`
/// or bare `<bin>[:<verb>]`).
pub fn entry_for_action(action: &str) -> Option<&'static CatalogEntry> {
    let (bin, verb) = split_action(action)?;
    lookup(bin, verb)
}

/// The catalog entry for `tool:<t>:<bin>[:<verb>]` where `<t>` is one of
/// `cfg`'s shell tools (case-sensitive, like the parser). Any other shape —
/// a non-shell tool (`tool:github:cat`), the bare form — is `None`.
pub fn entry_for_shell_action(
    cfg: &crate::shell_parse::ShellToolConfig,
    action: &str,
) -> Option<&'static CatalogEntry> {
    let (tool, sub) = action.strip_prefix("tool:")?.split_once(':')?;
    if !cfg.is_shell_tool(tool) {
        return None;
    }
    let (bin, verb) = split_bare(sub)?;
    lookup(bin, verb)
}

/// Exec-capable program families that are ALWAYS hard floor, catalogued or
/// not (Task D fix round 1): container / namespace / sandbox runtimes,
/// debuggers / tracers, shell-escape editors / pagers, command wrappers and
/// interpreters. Matched case-insensitively against the bin basename.
pub const HARD_FLOOR_FAMILY_BINS: &[&str] = &[
    // container / namespace / sandbox runtimes
    "docker",
    "podman",
    "nerdctl",
    "crictl",
    "ctr",
    "nsenter",
    "chroot",
    "unshare",
    "systemd-run",
    "machinectl",
    "runc",
    "crun",
    "lxc",
    // debuggers / tracers
    "gdb",
    "lldb",
    "strace",
    "ltrace",
    "perf",
    // shell-escape editors / pagers
    "vi",
    "vim",
    "nvim",
    "view",
    "vimdiff",
    "rvim",
    "nano",
    "pico",
    "emacs",
    "less",
    "more",
    "most",
    "man",
    "ed",
    "ex",
    // wrappers
    "expect",
    "script",
    "stdbuf",
    "flock",
    "xargs",
    "parallel",
    "busybox",
    "toybox",
    // Task G fix round 1: privilege / identity / capability wrappers
    "doas",
    "pkexec",
    "runuser",
    "setpriv",
    "sg",
    "newgrp",
    "capsh",
    // scheduling / resource / NUMA / personality wrappers
    "chrt",
    "ionice",
    "taskset",
    "numactl",
    "prlimit",
    "setarch",
    "linux32",
    "linux64",
    "cgexec",
    "chpst",
    "faketime",
    "fakeroot",
    "eatmydata",
    "valgrind",
    // pty / terminal multiplexers that run a command
    "unbuffer",
    "rlwrap",
    "tmux",
    "screen",
    "dtach",
    "abduco",
    // network-proxy wrappers / password feeders
    "torsocks",
    "tsocks",
    "sshpass",
    // sandboxes / containers-lite
    "firejail",
    "bwrap",
    "proot",
    "nsjail",
    "minijail0",
    "systemd-nspawn",
    "flatpak-spawn",
    // awk variants (system()) and build drivers (recipes run shell)
    "mawk",
    "nawk",
    "busybox-awk",
    "make",
    "gmake",
    "bmake",
    // interpreters without a version-suffixed family
    "pwsh",
    "powershell",
    "deno",
    "bun",
    "r",
    "rscript",
    "julia",
    "java",
    "jshell",
    "osascript",
    // Final review #6: restricted / minor shells, run-a-directory, editors
    // and agents that spawn programs, database shells (`\!` escapes),
    // package managers (install scripts / `exec`), archivers (`--to-command`,
    // `-T -TT`, write anywhere), packet capture / scanners (`-z`, NSE
    // scripts) and `ip netns exec` / `ip` route+link mutation.
    "rbash",
    "mksh",
    "yash",
    "posh",
    "run-parts",
    "sudoedit",
    "ssh-agent",
    "dbus-run-session",
    "sqlite3",
    "psql",
    "mysql",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "pip",
    "pip3",
    "pipx",
    "tar",
    "zip",
    "unzip",
    "tcpdump",
    "nmap",
    "ip",
];

/// Interpreter / runtime families matched by lower-cased basename PREFIX, so
/// versioned / variant names (`python3.12`, `perl5.36`, `node18`, `lxc-attach`)
/// are covered.
pub const HARD_FLOOR_FAMILY_PREFIXES: &[&str] = &[
    "python",
    "perl",
    "ruby",
    "node",
    "php",
    "lua",
    "tclsh",
    "wish",
    "lxc-",
    // Task G fix round 1: proxychains / proxychains4 / proxychains-ng.
    "proxychains",
];

/// `true` for a dynamic loader basename (`ld.so`, `ld-linux-x86-64.so.2`,
/// `ld-musl-x86_64.so.1`, `ld64.so.2`): invoking the loader directly runs
/// any program (`/lib64/ld-linux-x86-64.so.2 /usr/bin/curl`).
fn is_dynamic_loader(lower_bin: &str) -> bool {
    lower_bin.starts_with("ld") && lower_bin.contains(".so")
}

/// `true` iff `bin` (argv0 basename) belongs to an always-hard-floor family.
pub fn is_hard_floor_family(bin: &str) -> bool {
    let b = bin.to_ascii_lowercase();
    HARD_FLOOR_FAMILY_BINS.contains(&b.as_str())
        || HARD_FLOOR_FAMILY_PREFIXES.iter().any(|p| b.starts_with(p))
        || is_dynamic_loader(&b)
}

/// Hard floor for a `(bin, verb)` pair: an exec-capable family, or a catalog
/// hard-floor entry matched case-insensitively (`Curl`, `BASH`).
fn is_hard_floor_bin_verb(bin: &str, verb: Option<&str>) -> bool {
    if is_hard_floor_family(bin) {
        return true;
    }
    let lb = bin.to_ascii_lowercase();
    let lv = verb.map(str::to_ascii_lowercase);
    CATALOG
        .iter()
        .any(|e| e.hard_floor && e.bin == lb && e.verb == lv.as_deref())
}

/// Risk tier of a shell sub-action for APPROVAL decisions: `Unknown`
/// unless `action` is `tool:<t>:<bin>[:<verb>]` with `<t>` a configured
/// shell tool. One-click allow / self-approval callers MUST use this (not
/// [`tier_of`]): `tool:github:cat` is not a shell command and must not
/// inherit `cat`'s Low tier.
pub fn tier_of_shell(cfg: &crate::shell_parse::ShellToolConfig, action: &str) -> Tier {
    if is_hard_floor_shell(cfg, action) {
        return Tier::High;
    }
    entry_for_shell_action(cfg, action).map_or(Tier::Unknown, |e| e.tier)
}

/// Hard-floor check for approval decisions; see [`tier_of_shell`]. Covers
/// catalog hard-floor entries (case-insensitive) AND the always-hard-floor
/// exec-capable families ([`is_hard_floor_family`]), for any verb.
pub fn is_hard_floor_shell(cfg: &crate::shell_parse::ShellToolConfig, action: &str) -> bool {
    let Some((tool, sub)) = action.strip_prefix("tool:").and_then(|r| r.split_once(':')) else {
        return false;
    };
    if !cfg.is_shell_tool(tool) {
        return false;
    }
    match split_bare(sub) {
        Some((bin, verb)) => is_hard_floor_bin_verb(bin, verb),
        None => false,
    }
}

/// DISPLAY-ONLY risk tier of an action id, ignoring which tool it belongs
/// to (full form for any tool name, or bare `<bin>[:<verb>]`). Not
/// catalogued or malformed ⇒ [`Tier::Unknown`] (treat as High). Approval /
/// self-approval / one-click-allow callers MUST use [`tier_of_shell`].
pub fn tier_of(action: &str) -> Tier {
    if is_hard_floor(action) {
        return Tier::High;
    }
    entry_for_action(action).map_or(Tier::Unknown, |e| e.tier)
}

/// DISPLAY-ONLY hard-floor check (any tool name, or bare form); approval
/// callers MUST use [`is_hard_floor_shell`]. Implies
/// `tier_of(action) == Tier::High`.
pub fn is_hard_floor(action: &str) -> bool {
    split_action(action).is_some_and(|(bin, verb)| is_hard_floor_bin_verb(bin, verb))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Final review #6: these exec-capable families are hard floor and none
    /// of them is a Low/Medium catalog entry (a floor would silently change a
    /// shipped tier).
    #[test]
    fn final_review_hard_floor_families() {
        let cfg = crate::shell_parse::ShellToolConfig::default();
        for b in [
            "rbash",
            "mksh",
            "yash",
            "posh",
            "run-parts",
            "sudoedit",
            "ssh-agent",
            "dbus-run-session",
            "sqlite3",
            "psql",
            "mysql",
            "npm",
            "npx",
            "pnpm",
            "yarn",
            "pip",
            "pip3",
            "pipx",
            "tar",
            "zip",
            "unzip",
            "tcpdump",
            "nmap",
            "ip",
        ] {
            assert!(is_hard_floor_family(b), "{b}");
            assert!(is_hard_floor_family(&b.to_ascii_uppercase()), "{b}");
            assert!(
                !CATALOG
                    .iter()
                    .any(|e| e.bin == b && matches!(e.tier, Tier::Low | Tier::Medium)),
                "{b} is a Low/Medium catalog entry"
            );
            assert_eq!(
                tier_of_shell(&cfg, &format!("tool:bash:{b}")),
                Tier::High,
                "{b}"
            );
            assert_eq!(
                tier_of_shell(&cfg, &format!("tool:bash:{b}:x")),
                Tier::High,
                "{b}"
            );
        }
    }
    use crate::shell_parse::{parse_shell_command, ShellToolConfig, VERB_BEARING_BINS};
    use std::collections::HashSet;

    /// Shell-tool names the tier lookup must be agnostic to.
    const TOOLS: &[&str] = &["bash", "Bash", "shell", "exec_command", "zsh"];

    #[test]
    fn version_is_set() {
        assert!(!CATALOG_VERSION.is_empty());
    }

    #[test]
    fn brief_tiers_verbatim() {
        let low = [
            "ls",
            "cat",
            "head",
            "tail",
            "grep",
            "wc",
            "cut",
            "date",
            "uptime",
            "df",
            "free",
            "ps",
            "hostname",
            "id",
            "whoami",
            "uname",
            "du",
            "stat",
            "journalctl",
            "kubectl:get",
            "kubectl:describe",
            "kubectl:logs",
            "kubectl:top",
            "kubectl:version",
            "kubectl:api-resources",
            "kubectl:explain",
            "systemctl:status",
            "systemctl:is-active",
            "systemctl:is-enabled",
            "systemctl:list-units",
        ];
        let medium = [
            "jq",
            "dig",
            "nslookup",
            "ping",
            "git:log",
            "git:diff",
            "git:show",
            "git:status",
            "ss",
            "netstat",
            "lsof",
            "env",
            "printenv",
        ];
        let high = [
            "sh",
            "bash",
            "zsh",
            "dash",
            "ksh",
            "fish",
            "python",
            "python3",
            "perl",
            "ruby",
            "node",
            "php",
            "curl",
            "wget",
            "nc",
            "ncat",
            "netcat",
            "socat",
            "ssh",
            "scp",
            "sftp",
            "rsync",
            "telnet",
            "ftp",
            "tftp",
            "sed",
            "awk",
            "gawk",
            "find",
            "xargs",
            "sort",
            "uniq",
            "tee",
            "cp",
            "mv",
            "rm",
            "dd",
            "install",
            "chmod",
            "chown",
            "ln",
            "truncate",
            "touch",
            "crontab",
            "at",
            "sudo",
            "su",
            "nohup",
            "timeout",
            "nice",
            "watch",
            "setsid",
            "time",
            "base64",
            "xxd",
            "openssl",
            "systemctl:start",
            "systemctl:stop",
            "systemctl:restart",
            "systemctl:reload",
            "systemctl:enable",
            "systemctl:disable",
            "systemctl:mask",
            "systemctl:edit",
            "systemctl:kill",
            "kubectl:exec",
            "kubectl:cp",
            "kubectl:port-forward",
            "kubectl:proxy",
            "kubectl:attach",
            "kubectl:run",
            "kubectl:debug",
            "kubectl:delete",
            "kubectl:apply",
            "kubectl:edit",
            "kubectl:patch",
            "kubectl:create",
            "kubectl:replace",
            "kubectl:scale",
            "kubectl:rollout",
            "kubectl:set",
            "kubectl:label",
            "kubectl:annotate",
            "git:push",
        ];
        for (set, tier) in [
            (&low[..], Tier::Low),
            (&medium[..], Tier::Medium),
            (&high[..], Tier::High),
        ] {
            for a in set {
                assert_eq!(tier_of(a), tier, "bare {a}");
                for t in TOOLS {
                    assert_eq!(tier_of(&format!("tool:{t}:{a}")), tier, "tool:{t}:{a}");
                }
            }
        }
    }

    #[test]
    fn unknown_and_malformed_actions() {
        for a in [
            "",
            "tool:bash",
            "tool:bash:",
            "tool:",
            "frobnicate",
            "tool:bash:frobnicate",
            // Verb-bearing bin without a verb has no catalog entry.
            "tool:bash:kubectl",
            "tool:bash:systemctl",
            // Unlisted verb.
            "tool:bash:kubectl:frob",
            // A verb on a non-verb-bearing bin is never produced by the parser.
            "tool:bash:ls:x",
            "tool:bash:kubectl:get:x",
            "tool:bash:*",
            "llm:chat.completion",
        ] {
            assert_eq!(tier_of(a), Tier::Unknown, "{a:?}");
            assert!(!is_hard_floor(a), "{a:?}");
        }
    }

    #[test]
    fn verb_vs_bare_lookup() {
        assert_eq!(tier_of("tool:bash:kubectl:get"), Tier::Low);
        assert_eq!(tier_of("kubectl:get"), Tier::Low);
        assert_eq!(tier_of("tool:bash:kubectl:exec"), Tier::High);
        assert_eq!(tier_of("tool:bash:git:log"), Tier::Medium);
        assert_eq!(tier_of("tool:bash:git:push"), Tier::High);
        assert_eq!(tier_of("tool:bash:grep"), Tier::Low);
        assert_eq!(tier_of("grep"), Tier::Low);
        assert!(lookup("kubectl", Some("get")).is_some());
        assert!(lookup("kubectl", None).is_none());
        assert!(lookup("grep", None).is_some());
        assert!(lookup("grep", Some("x")).is_none());
    }

    /// Task D fix round 1: exec-capable families are hard floor whatever the
    /// catalog lists — case-insensitive, interpreter families by basename
    /// prefix (versioned / variant interpreters).
    #[test]
    fn exec_capable_families_are_hard_floor_case_insensitive() {
        let cfg = ShellToolConfig::default();
        for bin in [
            "PYTHON3",
            "python3.12",
            "Python",
            "perl5.36",
            "ruby3.2",
            "nodejs",
            "node18",
            "php8.2",
            "lua5.4",
            "tclsh8.6",
            "wish",
            "pwsh",
            "deno",
            "bun",
            "R",
            "Rscript",
            "julia",
            "java",
            "jshell",
            "osascript",
            "Curl",
            "CURL",
            "Bash",
            "docker",
            "podman",
            "nerdctl",
            "crictl",
            "ctr",
            "nsenter",
            "chroot",
            "unshare",
            "systemd-run",
            "machinectl",
            "runc",
            "lxc",
            "lxc-attach",
            "gdb",
            "lldb",
            "strace",
            "ltrace",
            "perf",
            "vi",
            "vim",
            "nvim",
            "nano",
            "emacs",
            "less",
            "more",
            "man",
            "ed",
            "ex",
            "expect",
            "script",
            "stdbuf",
            "flock",
            "xargs",
            "parallel",
            "busybox",
            "toybox",
        ] {
            let a = format!("tool:bash:{bin}");
            assert!(is_hard_floor_shell(&cfg, &a), "{a}");
            assert_eq!(tier_of_shell(&cfg, &a), Tier::High, "{a}");
            assert!(is_hard_floor(&a), "{a}");
        }
        // Verb-bearing container runtimes: every verb.
        for a in [
            "tool:bash:docker:run",
            "tool:bash:docker:ps",
            "tool:bash:Docker:exec",
        ] {
            assert!(is_hard_floor_shell(&cfg, a), "{a}");
        }
        // Not over-broad: ordinary Low/Medium entries stay as catalogued.
        for a in [
            "tool:bash:ls",
            "tool:bash:journalctl",
            "tool:bash:git:log",
            "tool:bash:jq",
        ] {
            assert!(!is_hard_floor_shell(&cfg, a), "{a}");
        }
        // Non-shell tools still never inherit.
        assert!(!is_hard_floor_shell(&cfg, "tool:github:python3"));
    }

    #[test]
    fn hard_floor_is_subset_of_high_and_non_empty() {
        let floor: Vec<_> = catalog_entries().filter(|e| e.hard_floor).collect();
        assert!(!floor.is_empty());
        for e in floor {
            assert_eq!(e.tier, Tier::High, "{e:?}");
        }
        for a in [
            "tool:bash:bash",
            "tool:bash:sh",
            "tool:bash:python3",
            "tool:bash:curl",
            "tool:bash:sudo",
            "tool:bash:xargs",
            "tool:bash:find",
            "tool:bash:nohup",
            "tool:bash:kubectl:exec",
            "tool:bash:kubectl:debug",
        ] {
            assert!(is_hard_floor(a), "{a}");
            assert_eq!(tier_of(a), Tier::High, "{a}");
        }
        for a in [
            "tool:bash:grep",
            "tool:bash:git:log",
            "tool:bash:kubectl:get",
        ] {
            assert!(!is_hard_floor(a), "{a}");
        }
    }

    /// Task G fix round 1 (C1/R2): privilege / scheduling / sandbox /
    /// terminal / proxy wrappers, awk variants and dynamic loaders run another
    /// program — always hard floor, any spelling / path.
    #[test]
    fn wrapper_and_loader_families_are_hard_floor() {
        let cfg = ShellToolConfig::default();
        for bin in [
            "doas",
            "pkexec",
            "runuser",
            "setpriv",
            "sg",
            "newgrp",
            "capsh",
            "chrt",
            "ionice",
            "taskset",
            "unbuffer",
            "rlwrap",
            "tmux",
            "screen",
            "torsocks",
            "proxychains",
            "proxychains4",
            "firejail",
            "bwrap",
            "proot",
            "sshpass",
            "mawk",
            "nawk",
            "gawk",
            "busybox",
            "setarch",
            "numactl",
            "prlimit",
            "cgexec",
            "systemd-nspawn",
            "chpst",
            "nsjail",
            "faketime",
            "fakeroot",
            "valgrind",
            "make",
            "gmake",
            "PKEXEC",
            "ld-linux-x86-64.so.2",
            "ld-linux-aarch64.so.1",
            "ld-musl-x86_64.so.1",
            "ld.so",
            "ld64.so.2",
        ] {
            // `gawk` / `busybox` are catalog floor entries; the rest families.
            assert!(
                is_hard_floor_family(bin) || matches!(bin, "gawk" | "busybox"),
                "{bin}"
            );
            assert!(
                is_hard_floor_shell(&cfg, &format!("tool:bash:{bin}")),
                "{bin}"
            );
            assert_eq!(
                tier_of_shell(&cfg, &format!("tool:bash:{bin}")),
                Tier::High,
                "{bin}"
            );
        }
        for bin in ["ldd", "ls", "ldconfig", "sgdisk"] {
            assert!(!is_hard_floor_family(bin), "{bin} must not over-match");
        }
        // A loader invoked by path is outside the system bin dirs: refused by
        // the parser (fix round 2, R6) before the floor even applies.
        assert!(parse_shell_command("/lib64/ld-linux-x86-64.so.2 /usr/bin/curl x").is_err());
    }

    /// Task G fix round 2 (R8): observe softening is limited to Low /
    /// Medium entries outside the chain-risk bins.
    #[test]
    fn chain_risk_shell_action_is_bin_keyed() {
        for a in [
            "tool:bash:git",
            "tool:bash:git:log",
            "tool:bash:git:myalias",
            "tool:zsh:kubectl:myplugin",
            "tool:bash:ENV",
            "tool:bash:printenv",
            "tool:bash:jq",
        ] {
            assert!(is_chain_risk_shell_action(a), "{a}");
        }
        for a in [
            "tool:bash",
            "tool:bash:gitk",
            "tool:bash:envsubst",
            "tool:bash:ls",
            "git",
            "llm:chat",
        ] {
            assert!(!is_chain_risk_shell_action(a), "{a}");
        }
    }

    #[test]
    fn observe_softenable_shell_matrix() {
        let cfg = ShellToolConfig::default();
        for a in [
            "tool:bash:whoami",
            "tool:bash:ls",
            "tool:bash:dig",
            "tool:bash:ss",
            "tool:bash:systemctl:status",
        ] {
            assert!(observe_softenable_shell(&cfg, a), "{a}");
        }
        for a in [
            "tool:bash:kubectl:get",
            "tool:bash:kubectl:logs",
            "tool:bash:git:log",
            "tool:bash:git:status",
            "tool:bash:env",
            "tool:bash:printenv",
            "tool:bash:jq",
            "tool:bash:rm",
            "tool:bash:curl",
            "tool:bash:doas",
            "tool:bash:frobnicate",
            "tool:bash:kubectl:frob",
            "tool:bash",
            "tool:read",
            "tool:github:cat",
            "garbage",
        ] {
            assert!(!observe_softenable_shell(&cfg, a), "{a}");
        }
        for e in catalog_entries() {
            let chain = NOT_OBSERVE_SOFTENABLE_BINS.contains(&e.bin);
            assert_eq!(e.observe_softenable(), !chain, "{e:?}");
            assert_eq!(
                e.lowering_self_approvable(),
                !chain && !e.hard_floor,
                "{e:?}"
            );
        }
        for b in NOT_OBSERVE_SOFTENABLE_BINS {
            assert!(catalog_entries().any(|e| e.bin == *b), "{b} is catalogued");
        }
    }

    /// Task G fix round 1 (R2): catalogued High entries refuse their
    /// program-running flags (`sort --compress-program`, `install
    /// --strip-program`).
    #[test]
    fn high_entries_refuse_exec_flags() {
        for cmd in [
            "sort --compress-program=sh x",
            "sort --compress-prog=sh x",
            "sort x --compress-program sh",
            "install --strip-program=sh a b",
            "install -s --strip-program sh a b",
        ] {
            assert!(parse_shell_command(cmd).is_err(), "{cmd:?} must be refused");
        }
        assert!(parse_shell_command("sort -u x").is_ok());
        assert!(parse_shell_command("install -m 644 a b").is_ok());
    }

    #[test]
    fn catalog_is_well_formed() {
        let mut seen = HashSet::new();
        for e in catalog_entries() {
            assert!(seen.insert((e.bin, e.verb)), "duplicate {e:?}");
            assert_ne!(e.tier, Tier::Unknown, "{e:?}");
            assert!(!e.rationale.is_empty(), "{e:?}");
            // Entries must be reachable: a verb iff the bin is verb-bearing.
            assert_eq!(
                e.verb.is_some(),
                VERB_BEARING_BINS.contains(&e.bin),
                "{e:?}"
            );
            // The minimal command for this entry MUST parse (no silent
            // skip) and map back to this entry's action and tier.
            let cmd = e.example_command();
            let p =
                parse_shell_command(&cmd).unwrap_or_else(|err| panic!("{cmd:?} must parse: {err}"));
            assert_eq!(p.len(), 1, "{cmd}");
            assert_eq!(
                p[0].action("bash"),
                format!("tool:bash:{}", e.action_suffix())
            );
            assert_eq!(tier_of(&p[0].action("bash")), e.tier, "{cmd}");
        }
        for r in all_flag_rules() {
            for f in r.denied_long {
                assert!(f.starts_with("--") && !f.contains('_'), "{r:?} {f}");
            }
        }
    }

    #[test]
    fn flag_rules_are_consistent() {
        for r in FLAG_RULES {
            assert!(!r.why.is_empty(), "{r:?}");
            // A rule must apply to something the catalog tiers.
            assert!(
                catalog_entries().any(|e| e.bin == r.bin && (r.verb.is_none() || e.verb == r.verb)),
                "{r:?}"
            );
            // A denied flag can be produced by a run-time expansion.
            if !r.denied_long.is_empty() || !r.denied_short.is_empty() {
                assert!(r.refuse_dynamic, "{r:?}");
            }
        }
        assert!(lookup("env", None).is_some_and(|e| e.refuses_arguments()));
        assert!(lookup("grep", None).is_some_and(|e| e.denied_flags().is_empty()));
        assert_eq!(Tier::Unknown.effective(), Tier::High);
        assert_eq!(Tier::Low.as_str(), "low");
    }

    fn all_flag_rules() -> impl Iterator<Item = &'static FlagRule> {
        catalog_entries().flat_map(|e| flag_rules_for(e.bin, e.verb))
    }

    /// Owner rule: Low = read-only OR every write / exec / network flag is
    /// refused by the parser. Table-driven over the whole catalog: every
    /// denied flag of every entry is refused in every spelling.
    #[test]
    fn every_entry_has_its_denied_flags_refused() {
        let mut checked = 0;
        for e in catalog_entries() {
            // The prefix itself parses, so each refusal below is caused by
            // the denied flag (asserted via the rule's exact reason).
            let prefix = e.example_command();
            assert!(parse_shell_command(&prefix).is_ok(), "{prefix:?}");
            for r in flag_rules_for(e.bin, e.verb) {
                let flags = r
                    .denied_long
                    .iter()
                    .map(|f| f.to_string())
                    .chain(r.denied_short.iter().map(|c| format!("-{c}")));
                for f in flags {
                    let mut shapes = vec![format!("{prefix} {f}"), format!("{prefix} {f} y")];
                    if let Some(long) = f.strip_prefix("--") {
                        shapes.push(format!("{prefix} {f}=x"));
                        shapes.push(format!("{prefix} --{}=x", long.replace('-', "_")));
                        shapes.push(format!("{prefix} '{f}'=x"));
                    }
                    for s in shapes {
                        assert_eq!(
                            parse_shell_command(&s),
                            Err(crate::shell_parse::ShellParseError::Unanalyzable(
                                r.why.to_string()
                            )),
                            "{s:?} ({:?})",
                            e.tier
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 0);
    }

    #[test]
    fn shell_variants_require_a_configured_shell_tool() {
        let cfg = ShellToolConfig::default();
        assert_eq!(tier_of_shell(&cfg, "tool:bash:cat"), Tier::Low);
        assert_eq!(tier_of_shell(&cfg, "tool:Bash:kubectl:get"), Tier::Low);
        assert_eq!(
            tier_of_shell(&cfg, "tool:exec_command:git:log"),
            Tier::Medium
        );
        assert!(is_hard_floor_shell(&cfg, "tool:bash:curl"));
        for a in [
            "tool:github:cat",
            "tool:read:cat",
            "tool:BASH:cat",
            "cat",
            "kubectl:get",
            "tool:bash",
            "tool:bash:frob",
        ] {
            assert_eq!(tier_of_shell(&cfg, a), Tier::Unknown, "{a}");
        }
        // A non-shell tool never reaches the hard floor through this API
        // either (it is not a shell sub-action at all).
        assert!(!is_hard_floor_shell(&cfg, "tool:github:curl"));
        // The display-only `tier_of` still accepts any tool name.
        assert_eq!(tier_of("tool:github:cat"), Tier::Low);
        let custom = ShellToolConfig::from_csv(Some("run_cmd"));
        assert_eq!(tier_of_shell(&custom, "tool:run_cmd:cat"), Tier::Low);
        assert_eq!(tier_of_shell(&custom, "tool:bash:cat"), Tier::Unknown);
    }

    #[test]
    fn low_entries_with_write_flags_have_denied_flags() {
        for (bin, verb, must) in [
            ("journalctl", None, "--vacuum-size"),
            ("journalctl", None, "--rotate"),
            ("journalctl", None, "--new-id128"),
            ("date", None, "--set"),
            ("date", None, "-s"),
            ("hostname", None, "--file"),
            ("kubectl", Some("get"), "--kubeconfig"),
            ("kubectl", Some("get"), "--kuberc"),
            ("kubectl", Some("get"), "-s"),
            ("systemctl", Some("status"), "--host"),
            ("systemctl", Some("status"), "-H"),
        ] {
            let e = lookup(bin, verb).unwrap_or_else(|| panic!("{bin} {verb:?}"));
            assert!(
                e.denied_flags().iter().any(|f| f == must),
                "{bin} {verb:?} missing {must}"
            );
        }
    }

    /// One `permit` / `forbid` statement of a policy text (comments
    /// stripped): its effect, the action ids its scope names, and whether it
    /// has a `when` / `unless` condition.
    struct Stmt {
        effect: &'static str,
        actions: Vec<String>,
        conditional: bool,
    }

    fn statements(policy: &str) -> Vec<Stmt> {
        let text: String = policy
            .lines()
            .map(|l| l.split_once("//").map_or(l, |(a, _)| a))
            .collect::<Vec<_>>()
            .join("\n");
        // Statement starts, in text order.
        let mut starts: Vec<(usize, &'static str)> = ["permit (", "forbid ("]
            .into_iter()
            .flat_map(|e| {
                text.match_indices(e).map(move |(i, _)| {
                    (
                        i,
                        if e.starts_with('p') {
                            "permit"
                        } else {
                            "forbid"
                        },
                    )
                })
            })
            .collect();
        starts.sort_unstable();
        let mut out = Vec::new();
        for (n, &(i, effect)) in starts.iter().enumerate() {
            let end = starts.get(n + 1).map_or(text.len(), |&(j, _)| j);
            let stmt = &text[i..end];
            // The scope is the parenthesised head (action lists hold no `)`).
            let scope_end = stmt.find(')').unwrap_or(stmt.len());
            let scope = &stmt[..scope_end];
            let mut actions = Vec::new();
            let mut rest = scope;
            while let Some(j) = rest.find("Action::\"") {
                let after = &rest[j + "Action::\"".len()..];
                let k = after.find('"').unwrap_or(after.len());
                actions.push(after[..k].to_string());
                rest = &after[k..];
            }
            let tail = &stmt[scope_end..];
            out.push(Stmt {
                effect,
                actions,
                conditional: tail.contains("when {") || tail.contains("unless {"),
            });
        }
        out
    }

    fn is_shell_sub_action(a: &str) -> bool {
        a.strip_prefix("tool:")
            .is_some_and(|r| r.split_once(':').is_some())
    }

    /// R01: `sre-agent.cedar` is an ARGUMENT-level allow-list. It deliberately
    /// permits a few catalog hard-floor programs (wrappers, filters that are
    /// languages, curl, node, ip, database clients) because each one is
    /// governed by argument facts — a `when` on its own permit and/or the
    /// policy's fact-based forbids (files, code, floor, db). This pins that
    /// set: permitting another hard-floor program is a reviewed change to
    /// this list, never an accident. (Before R01 the policy was a bare
    /// program allow-list and every permit had to be Low / Medium.)
    #[test]
    fn sre_agent_policy_matches_the_catalog_review() {
        const SRE_AGENT: &str =
            include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar");
        // Hard-floor programs the policy permits, and what governs them.
        const REVIEWED_HARD_FLOOR_PERMITS: &[&str] = &[
            // wrappers: the wrapped program is its own request (§2)
            "tool:bash:xargs",
            "tool:bash:find",
            "tool:bash:timeout",
            // `code.features == []` and no `sed -i` (§2)
            "tool:bash:awk",
            "tool:bash:gawk",
            "tool:bash:mawk",
            "tool:bash:sed",
            // measured hosts, read methods, no upload / proxy flags (§4)
            "tool:bash:curl",
            // repo / skill scripts only, never inline code (§4)
            "tool:bash:node",
            // inspection sub-commands only (§5)
            "tool:bash:ip",
            // `db.classes ⊆ {read}` (§5)
            "tool:bash:psql",
            "tool:bash:mysql",
        ];
        let stmts = statements(SRE_AGENT);
        let permits: Vec<&Stmt> = stmts.iter().filter(|s| s.effect == "permit").collect();
        assert!(permits.len() >= 15, "{}", permits.len());
        let mut hard: Vec<&str> = permits
            .iter()
            .flat_map(|s| s.actions.iter())
            .map(String::as_str)
            .filter(|a| is_shell_sub_action(a) && is_hard_floor(a))
            .collect();
        hard.sort_unstable();
        hard.dedup();
        let mut reviewed = REVIEWED_HARD_FLOOR_PERMITS.to_vec();
        reviewed.sort_unstable();
        assert_eq!(
            hard, reviewed,
            "hard-floor programs permitted by sre-agent.cedar"
        );
        for s in &permits {
            // `@unanalyzable` is never permitted, and an umbrella permit is
            // always conditional (the aws read-only rule).
            assert!(
                !s.actions.iter().any(|a| a.ends_with(":@unanalyzable")),
                "{:?}",
                s.actions
            );
            if s.actions.iter().any(|a| a.ends_with(":*")) {
                assert!(
                    s.conditional,
                    "unconditional umbrella permit {:?}",
                    s.actions
                );
            }
        }
        // An UNCONDITIONAL forbid never names a Low command (Low is what the
        // one-click / self-approval flows offer). R01: conditional forbids
        // may — they narrow a Low program's arguments (`journalctl -f`).
        let forbids: Vec<&Stmt> = stmts.iter().filter(|s| s.effect == "forbid").collect();
        assert!(forbids.iter().any(|s| !s.actions.is_empty()));
        for s in forbids.iter().filter(|s| !s.conditional) {
            for a in &s.actions {
                assert_ne!(tier_of(a), Tier::Low, "forbid {a} is Low");
            }
        }
    }
}
