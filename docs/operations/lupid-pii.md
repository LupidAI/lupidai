# `lupid pii` — operator runbook (Y08)

The `lupid pii` subcommand is the canonical CLI for the Spec 5 PII masking
pipeline. It exposes four operations that operators reach for during onboarding,
rotation, and lawful-access incidents.

```
agentum pii generate-secrets [--wipe]
agentum pii test     <pattern_id> <input>
agentum pii validate <manifest.yaml>
agentum pii reverse  <token>
```

All four are local-only: nothing crosses the wire to the Lupid control plane.

---

## 1. `generate-secrets` — mint fresh secrets

Mints fresh 32-byte values for the two PII secrets and prints the matching
`pii_key_id` fingerprint that will appear in `audit_events.pii_key_id` once the
rotated secrets reach the SDK.

```console
$ agentum pii generate-secrets
# Add to your .env / Kubernetes Secret / cloud secret store:
LUPID_PII_HASH_SECRET=hyI3...K0=
LUPID_PII_TOKENIZE_KEY=oF8q...P0=
# Expected pii_key_id in audit_events (when hash mode fires): 7a3e1c92fb805d34
# Tokenize-key fingerprint (fallback id if hash secret is unset): 2da1b6e0f4c89e57
```

- Values are base64-std-encoded (32 raw bytes → 44 chars). The SDK accepts
  base64-std when reading `LUPID_PII_HASH_SECRET` / `LUPID_PII_TOKENIZE_KEY`.
- The fingerprint is `SHA-256(secret)[:16]` hex — 64 bits, enough to
  disambiguate rotation epochs without enabling an offline preimage search.
  The algorithm is locked across the Rust CLI and the TS SDK
  (`sdk/typescript/src/pii/pii-key-fingerprint.ts`). Y09 includes a CI parity
  test against this exact transform.
- `--wipe` emits xterm-style scrollback-wipe control codes after printing.
  Best-effort only; harmless no-op on terminals that do not honour the codes.

### Key-rotation runbook

1. **Generate the new secret(s).**
   `agentum pii generate-secrets > /tmp/new-pii.env` (move to your secret store
   immediately; delete the file).
2. **Store the new value alongside the old one** in your secret store, keyed by
   rotation version (e.g. `LUPID_PII_HASH_SECRET_V2`).
3. **Roll the SDK env var** to point at the new value. The next process restart
   picks it up; the SDK's `getActiveKeyFingerprint()` cache rebuilds lazily.
4. **Confirm the fingerprint** by tailing `audit_events`:
   `SELECT DISTINCT pii_key_id FROM audit_events WHERE event_time > now() - INTERVAL 5 MINUTE`.
   The new 16-hex tag should appear within one event flush cycle.
5. **Retain the previous tokenize key forever** if you may need to reverse old
   tokens for lawful-access requests (Section 4). Hash secrets do not need
   long-term retention — hash rotation is a one-way breach-response semantic.
6. **(Optional) Decommission the old hash secret** after the rotation window
   has fully drained. Prior `h:<hex>` values become unjoinable, which is the
   intended forensics tradeoff.

---

## 2. `test` — smoke-test a regex against an input

Runs a single built-in pattern against an input string. Exits 0 on MATCH, 1 on
NO MATCH. Errors with a clear message on an unknown pattern id.

```console
$ agentum pii test email "user@example.com"
MATCH: "user@example.com"
$ echo $?
0

$ agentum pii test email "no email here"
NO MATCH
$ echo $?
1

$ agentum pii test no_such_pattern foo
Error: unknown pattern id `no_such_pattern`; see `pii-patterns/default.yaml`
       for the canonical list
$ echo $?
1
```

The 14 built-in patterns ship in `pii-patterns/default.yaml` at the repo root
and are loaded by both the Rust `Detector::default_builtins()` and the TS
`sdk/typescript/src/pii/pii-patterns-embedded.ts`. The CLI's pattern list is
kept in lock-step (`KNOWN_PATTERN_IDS` in `agentum-cli/src/commands/pii.rs`).

Use this command in CI to assert that a new payload format still gets caught
(or, conversely, that a known-clean string no longer triggers a false
positive).

---

## 3. `validate` — manifest `pii:` block check

Parses the manifest file, runs the full `agentum-manifest` validator, and
surfaces only the issues whose `path` is rooted in `/spec/pii`. Other issues
(runtime mode, capability cycles, …) belong to `lupid revision validate` and
are deliberately filtered out.

```console
$ agentum pii validate good.lupid.yaml
OK: 3 pii rule(s) validated

$ agentum pii validate bad.lupid.yaml
ERROR: /spec/pii/rules/0/path: pii.rules[0].path "/args/email" is not a valid
       JSONPath expression: JSON-pointer syntax is no longer accepted; use
       JSONPath ($. …)
$ echo $?
1
```

Warnings are printed to stderr even on the OK path so operators can see drift
in time (e.g. a future deprecation rule that is currently a warning).

---

## 4. `reverse` — decrypt a token (lawful-access only)

> **`# WARNING: This command reveals tokenized PII. Use only for lawful-access workflows.`**

Reverses a `t:<base64url>` token back to its original plaintext using
`LUPID_PII_TOKENIZE_KEY` from the environment. The token format is
`12-byte nonce || AES-256-GCM ciphertext || 16-byte tag`, base64url-encoded —
identical to the TS SDK at `sdk/typescript/src/pii/modes/tokenize.ts`.

```console
$ export LUPID_PII_TOKENIZE_KEY="oF8q...P0="     # 32 raw bytes, base64-std
$ agentum pii reverse "t:bm9uY2VjaXBoZXJ0YWc..."
# WARNING: This command reveals tokenized PII. Use only for lawful-access workflows.
alice@example.com
```

### Lawful-access procedure

The `reverse` command is privileged. The recommended operator workflow:

1. **Open a ticket** referencing the legal request (subpoena, GDPR Art. 15
   subject-access request, internal compliance review, …). Record the ticket
   id in the audit row that documents the operator's action.
2. **Sign in to the operator workstation** that holds the tokenize key. The
   key must NOT be present in any service-account context — only an operator
   with explicit access can run `reverse`.
3. **Run `agentum pii reverse <token>`.** The banner prints to stderr; the
   plaintext prints to stdout. If you pipe the output to another tool, the
   banner remains visible on the terminal.
4. **Record the result.** Treat the plaintext as raw PII — write it only to
   the ticketing system that backs the original request, never to a shared
   log or chat.
5. **Rotate the tokenize key** if you suspect the key may have been observed
   while in transit (e.g. cleartext over a shared screen). Section 1 covers
   the rotation procedure; keep the old key for any tokens that still need to
   be reversed.

### Error reference

| Error fragment                        | Cause                                            | Fix                                      |
| ------------------------------------- | ------------------------------------------------ | ---------------------------------------- |
| `LUPID_PII_TOKENIZE_KEY is not set`   | Env var absent                                   | Export the key from your secret store    |
| `... is not valid base64`             | Env var malformed (e.g. truncated, has whitespace) | Re-export from the secret store          |
| `decodes to N bytes; expected 32`     | Wrong key length (must be 32 raw bytes)          | Confirm the key is a 32-byte secret       |
| `missing required \`t:\` prefix`      | Input is not a Y08 tokenized value               | Check the source — is it actually a token? |
| `token base64 decode failed`          | Token body is not valid base64url                | Token corrupted in transit               |
| `too short ... expected at least 28`  | Token is missing nonce or tag                    | Token corrupted in transit               |
| `did not authenticate; wrong key or corrupted token` | Wrong tokenize key or token was tampered with | Try the previous rotation epoch's key  |

---

## See also

- Default pattern pack — `pii-patterns/default.yaml`
- TS-side fingerprint — `sdk/typescript/src/pii/pii-key-fingerprint.ts`
- TS-side tokenize/reverse — `sdk/typescript/src/pii/modes/tokenize.ts`
- Rust CLI implementation — `agentum-cli/src/commands/pii.rs`
