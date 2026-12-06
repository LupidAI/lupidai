/**
 * VG-14 — signed-identity signer unit tests.
 *
 * The GOLDEN canonical string is byte-identical to the Rust
 * `canonical_identity_claims` (`crates/agentum-pdp/src/proxy.rs:337-359`):
 * domain-separation prefix, six FIXED-order `key=value` lines newline-joined, no
 * trailing newline, absent header → empty value, `dimensions` = the raw header
 * verbatim. Any drift here is a cross-language 401 storm — this fixture is the
 * binding contract for the live parity verify.
 */

import {
  buildCanonicalIdentityClaims,
  signIdentityHex,
  signIdentityHeaders,
  IDENTITY_SIG_HEADER,
  type IdentityHeaderReader,
} from "../src/instrumentation/identity-signer";
import {
  loadIdentitySigningKeyHex,
  isLoopbackProxyUrl,
  resolveIdentitySigning,
} from "../src/instrumentation/identity-signing-secret";

// A deterministic 64-hex (32-byte) key shared with the golden digest.
const KEY_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/** Case-insensitive reader over a plain record (mirrors the interceptor readers). */
function recordReader(headers: Record<string, string>): IdentityHeaderReader {
  return (name: string) => {
    const lower = name.toLowerCase();
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === lower) return v;
    }
    return undefined;
  };
}

describe("buildCanonicalIdentityClaims — FROZEN v1 golden", () => {
  test("6-header fixture equals the byte-identical Rust canonical string", () => {
    const read = recordReader({
      "x-agentum-session-id": "sess-abc",
      "x-agentum-user-id": "user-123",
      "x-agentum-user-tier": "enterprise",
      "x-agentum-customer-id": "acme.com",
      "x-agentum-end-user-id": "eu-42",
      "x-agentum-dimensions": '{"account_id":"acme","user_tier":"enterprise"}',
    });

    // GOLDEN — matches proxy.rs canonical_identity_claims output exactly.
    const GOLDEN =
      "agentum-identity-v1\n" +
      "session_id=sess-abc\n" +
      "user_id=user-123\n" +
      "user_tier=enterprise\n" +
      "customer_id=acme.com\n" +
      "end_user_id=eu-42\n" +
      'dimensions={"account_id":"acme","user_tier":"enterprise"}';

    expect(buildCanonicalIdentityClaims(read)).toBe(GOLDEN);
  });

  test("absent headers contribute empty values; every line is present", () => {
    const read = recordReader({});
    expect(buildCanonicalIdentityClaims(read)).toBe(
      "agentum-identity-v1\n" +
        "session_id=\n" +
        "user_id=\n" +
        "user_tier=\n" +
        "customer_id=\n" +
        "end_user_id=\n" +
        "dimensions=",
    );
  });

  test("dimensions is signed VERBATIM — never re-serialized/re-ordered", () => {
    // Deliberately unsorted keys + whitespace: the exact bytes must survive.
    const raw = '{ "z":"1", "a":"2" }';
    const read = recordReader({ "x-agentum-dimensions": raw });
    expect(buildCanonicalIdentityClaims(read)).toContain(`dimensions=${raw}`);
  });

  test("reader is case-insensitive over header names", () => {
    const read = recordReader({ "X-Agentum-Customer-Id": "acme.com" });
    expect(buildCanonicalIdentityClaims(read)).toContain("customer_id=acme.com");
  });
});

describe("signIdentityHex — golden digest", () => {
  test("HMAC-SHA256 over the golden canonical with the golden key", () => {
    const canonical =
      "agentum-identity-v1\n" +
      "session_id=sess-abc\n" +
      "user_id=user-123\n" +
      "user_tier=enterprise\n" +
      "customer_id=acme.com\n" +
      "end_user_id=eu-42\n" +
      'dimensions={"account_id":"acme","user_tier":"enterprise"}';

    // GOLDEN digest — hex HMAC-SHA256(hex-decoded key, canonical).
    expect(signIdentityHex(canonical, KEY_HEX)).toBe(
      "80db33bbcf9b59209f80c673a63f0fa8e18e5a5918991f1d3d44dbba8ad3e425",
    );
  });

  test("signIdentityHeaders composes build + sign", () => {
    const read = recordReader({
      "x-agentum-session-id": "sess-abc",
      "x-agentum-user-id": "user-123",
      "x-agentum-user-tier": "enterprise",
      "x-agentum-customer-id": "acme.com",
      "x-agentum-end-user-id": "eu-42",
      "x-agentum-dimensions": '{"account_id":"acme","user_tier":"enterprise"}',
    });
    expect(signIdentityHeaders(read, KEY_HEX)).toBe(
      "80db33bbcf9b59209f80c673a63f0fa8e18e5a5918991f1d3d44dbba8ad3e425",
    );
  });

  test("the outbound header constant is canonical casing", () => {
    expect(IDENTITY_SIG_HEADER).toBe("X-Agentum-Identity-Sig");
  });
});

describe("loadIdentitySigningKeyHex", () => {
  test("prefers the dedicated env over the shared service secret", () => {
    expect(
      loadIdentitySigningKeyHex({
        AGENTUM_IDENTITY_SIGNING_SECRET_HEX: KEY_HEX,
        AGENTUM_SERVICE_SECRET_HEX: "ff".repeat(32),
      }),
    ).toBe(KEY_HEX);
  });

  test("falls back to AGENTUM_SERVICE_SECRET_HEX", () => {
    expect(
      loadIdentitySigningKeyHex({ AGENTUM_SERVICE_SECRET_HEX: KEY_HEX }),
    ).toBe(KEY_HEX);
  });

  test("unset → null", () => {
    expect(loadIdentitySigningKeyHex({})).toBeNull();
  });

  test("malformed (wrong length / non-hex) → null, does not throw", () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => {});
    try {
      expect(loadIdentitySigningKeyHex({ AGENTUM_SERVICE_SECRET_HEX: "deadbeef" })).toBeNull();
      expect(loadIdentitySigningKeyHex({ AGENTUM_SERVICE_SECRET_HEX: "z".repeat(64) })).toBeNull();
    } finally {
      warn.mockRestore();
    }
  });

  test("normalizes to lowercase hex", () => {
    expect(
      loadIdentitySigningKeyHex({ AGENTUM_SERVICE_SECRET_HEX: KEY_HEX.toUpperCase() }),
    ).toBe(KEY_HEX);
  });
});

describe("isLoopbackProxyUrl", () => {
  test.each([
    ["http://127.0.0.1:7081", true],
    ["http://127.5.5.5:7081", true],
    ["http://localhost:7081", true],
    ["http://[::1]:7081", true],
    ["https://pdp.internal.example.com", false],
    ["http://10.0.0.5:7081", false],
    [undefined, false],
    ["not a url", false],
  ] as const)("%s → %s", (url, expected) => {
    expect(isLoopbackProxyUrl(url)).toBe(expected);
  });
});

describe("resolveIdentitySigning — default selection (baked)", () => {
  const silent = { warn: () => {} };

  test("non-loopback proxy + key → enabled with key", () => {
    const d = resolveIdentitySigning({
      pdpProxyUrl: "https://pdp.example.com",
      env: { AGENTUM_SERVICE_SECRET_HEX: KEY_HEX },
      logger: silent,
    });
    expect(d).toEqual({ enabled: true, keyHex: KEY_HEX });
  });

  test("loopback proxy → OFF even with a key (back-compat)", () => {
    const d = resolveIdentitySigning({
      pdpProxyUrl: "http://127.0.0.1:7081",
      env: { AGENTUM_SERVICE_SECRET_HEX: KEY_HEX },
      logger: silent,
    });
    expect(d.enabled).toBe(false);
    expect(d.keyHex).toBe(KEY_HEX);
  });

  test("AGENTUM_SIGN_IDENTITY=1 forces ON even on loopback", () => {
    const d = resolveIdentitySigning({
      pdpProxyUrl: "http://127.0.0.1:7081",
      env: { AGENTUM_SERVICE_SECRET_HEX: KEY_HEX, AGENTUM_SIGN_IDENTITY: "1" },
      logger: silent,
    });
    expect(d).toEqual({ enabled: true, keyHex: KEY_HEX });
  });

  test("non-loopback + NO key → OFF (nothing to sign with)", () => {
    const d = resolveIdentitySigning({
      pdpProxyUrl: "https://pdp.example.com",
      env: {},
      logger: silent,
    });
    expect(d).toEqual({ enabled: false, keyHex: null });
  });

  test("forced but NO key → enabled true, keyHex null, warns once", () => {
    const warn = jest.fn();
    const d = resolveIdentitySigning({
      pdpProxyUrl: "http://127.0.0.1:7081",
      env: { AGENTUM_SIGN_IDENTITY: "1" },
      logger: { warn },
    });
    expect(d).toEqual({ enabled: true, keyHex: null });
    expect(warn).toHaveBeenCalledTimes(1);
  });

  test("no proxy url + no force → OFF", () => {
    const d = resolveIdentitySigning({
      pdpProxyUrl: undefined,
      env: { AGENTUM_SERVICE_SECRET_HEX: KEY_HEX },
      logger: silent,
    });
    expect(d.enabled).toBe(false);
  });
});
