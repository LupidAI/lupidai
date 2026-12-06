//! Hashes of the policy model: the canonical-JSON argument hash that HITL
//! grants are bound to, and the stable 64-bit digest of a context.

use serde_json::Value;
use sha2::{Digest, Sha256};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(HEX_LOWER[usize::from(b >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(b & 0x0f)]));
    }
    out
}

/// SHA-256 of `bytes`, lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Canonical form of a JSON value: object keys sorted recursively, arrays
/// in their own order, scalars unchanged. The same algorithm as
/// `agentum_pdp::hitl` and the TypeScript SDK use for the grant hash.
pub fn canonical_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted: Vec<(&String, &Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), canonical_json(val));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

/// The canonical JSON text of a value (compact, keys sorted).
pub fn canonical_json_string(v: &Value) -> String {
    canonical_json(v).to_string()
}

/// The argument hash a HITL grant is bound to: SHA-256 hex of the
/// canonical JSON of the RAW arguments. `null` and `{}` hash to different
/// values. Byte-identical to `agentum_pdp::hitl::hash_args`.
pub fn hash_args(raw: &Value) -> String {
    sha256_hex(canonical_json_string(raw).as_bytes())
}

fn write_canonical(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // serde_json maps are key-sorted unless a dependency turns on
            // `preserve_order` (cedar-policy does). Sort either way.
            if !entries
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.0 <= b.0))
            {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            out.push(b'{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_scalar(&Value::String(k.clone()), out);
                out.push(b':');
                write_canonical(val, out);
            }
            out.push(b'}');
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (i, val) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(val, out);
            }
            out.push(b']');
        }
        scalar => write_scalar(scalar, out),
    }
}

fn write_scalar(v: &Value, out: &mut Vec<u8>) {
    // Writing a scalar to a Vec cannot fail; if it ever did, the bytes of
    // its Display form still distinguish it.
    if serde_json::to_writer(&mut *out, v).is_err() {
        out.extend_from_slice(v.to_string().as_bytes());
    }
}

/// The canonical JSON bytes of a value (compact, keys sorted), whatever
/// order its maps iterate in.
pub fn canonical_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    write_canonical(v, &mut out);
    out
}

/// The digest of a context: [`digest64`] of its canonical JSON without
/// the top-level `segment` (two programs that differ only in their source
/// text get the same decision). Independent of key order, so a context
/// that went through another map type digests the same.
pub fn context_digest(context: &serde_json::Map<String, Value>) -> u64 {
    let mut entries: Vec<(&String, &Value)> = context
        .iter()
        .filter(|(k, _)| k.as_str() != "segment")
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = Vec::with_capacity(4096);
    out.push(b'{');
    for (i, (k, val)) in entries.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_scalar(&Value::String(k.clone()), &mut out);
        out.push(b':');
        write_canonical(val, &mut out);
    }
    out.push(b'}');
    digest64(&out)
}

/// Stable 64-bit digest of `bytes`: the first eight bytes of its SHA-256,
/// big-endian. Stable across processes, platforms and releases.
pub fn digest64(bytes: &[u8]) -> u64 {
    let d = Sha256::digest(bytes);
    let mut first = [0u8; 8];
    for (dst, src) in first.iter_mut().zip(d.iter()) {
        *dst = *src;
    }
    u64::from_be_bytes(first)
}
