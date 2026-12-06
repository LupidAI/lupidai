//! R06 (issue #5 WS1) — the self-describing endpoint enrolment token.
//!
//! Wire form: `lpe1.<base64url-no-pad(gateway_url)>.<key>`
//!
//! * `<key>` is an ordinary `launcher_enrol` API key. Central authenticates
//!   **only** this part; tenant / workspace / project come from the key's
//!   server-side row, never from the token string.
//! * The gateway segment is a dialling hint for the engine so an operator can
//!   onboard a device with `--token` alone. It carries no authority: a token
//!   whose gateway was edited still only authenticates against the central
//!   that minted `<key>`.
//!
//! Neutral crate: used by central (minting) and by the endpoint engine
//! (parsing). Pure, no I/O.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

/// Prefix (including the separator) of a v1 token.
pub const LPE1_PREFIX: &str = "lpe1.";

/// Upper bound on the encoded gateway segment, to reject garbage early.
const MAX_GATEWAY_LEN: usize = 2048;

/// A parsed enrolment credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolToken {
    /// Central base URL embedded in the token (`None` for a bare legacy key).
    pub gateway_url: Option<String>,
    /// The API key central authenticates.
    pub key: String,
}

/// Why a token string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrolTokenError {
    #[error("enrol token is empty")]
    Empty,
    #[error("lpe1 token must have exactly three '.'-separated parts")]
    Shape,
    #[error("lpe1 gateway segment is not valid base64url")]
    GatewayEncoding,
    #[error("lpe1 gateway is not an http(s) URL")]
    GatewayUrl,
    #[error("lpe1 key segment is empty")]
    EmptyKey,
}

/// Build `lpe1.<b64(gateway)>.<key>`. The gateway's trailing `/` is trimmed so
/// the engine can append `/api/v1/...` without producing `//`.
pub fn encode(gateway_url: &str, key: &str) -> String {
    let gw = gateway_url.trim().trim_end_matches('/');
    format!(
        "{LPE1_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(gw.as_bytes()),
        key
    )
}

/// True when `raw` looks like an `lpe1` token (cheap prefix check).
pub fn is_lpe1(raw: &str) -> bool {
    raw.trim().starts_with(LPE1_PREFIX)
}

/// Parse a credential string. A value without the `lpe1.` prefix is accepted
/// as a bare legacy key (`gateway_url: None`) so existing `--api-key` flows
/// keep working.
pub fn parse(raw: &str) -> Result<EnrolToken, EnrolTokenError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(EnrolTokenError::Empty);
    }
    let Some(rest) = raw.strip_prefix(LPE1_PREFIX) else {
        return Ok(EnrolToken {
            gateway_url: None,
            key: raw.to_string(),
        });
    };
    // The key itself never contains '.', but split only once so a future key
    // alphabet change cannot silently truncate it.
    let (gw_b64, key) = rest.split_once('.').ok_or(EnrolTokenError::Shape)?;
    if gw_b64.is_empty() || gw_b64.len() > MAX_GATEWAY_LEN {
        return Err(EnrolTokenError::Shape);
    }
    if key.is_empty() {
        return Err(EnrolTokenError::EmptyKey);
    }
    let gw_bytes = URL_SAFE_NO_PAD
        .decode(gw_b64)
        .map_err(|_| EnrolTokenError::GatewayEncoding)?;
    let gw = String::from_utf8(gw_bytes).map_err(|_| EnrolTokenError::GatewayEncoding)?;
    let lower = gw.to_ascii_lowercase();
    let scheme_ok = lower.starts_with("https://") || lower.starts_with("http://");
    if !scheme_ok || gw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(EnrolTokenError::GatewayUrl);
    }
    Ok(EnrolToken {
        gateway_url: Some(gw.trim_end_matches('/').to_string()),
        key: key.to_string(),
    })
}

/// Return just the authenticating key of `raw` (the `<key>` of an `lpe1`
/// token, or `raw` itself). Used by central so an operator who pastes the
/// whole token into `X-API-Key` still authenticates. Malformed `lpe1` input
/// yields `None`.
pub fn key_of(raw: &str) -> Option<String> {
    parse(raw).ok().map(|t| t.key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let t = encode("https://central.example.com/", "agk_abc123");
        assert!(t.starts_with("lpe1."));
        assert!(is_lpe1(&t));
        let p = parse(&t).unwrap();
        assert_eq!(
            p.gateway_url.as_deref(),
            Some("https://central.example.com")
        );
        assert_eq!(p.key, "agk_abc123");
        assert_eq!(key_of(&t).as_deref(), Some("agk_abc123"));
    }

    #[test]
    fn bare_key_is_legacy() {
        let p = parse("  agk_legacy ").unwrap();
        assert_eq!(p.gateway_url, None);
        assert_eq!(p.key, "agk_legacy");
        assert!(!is_lpe1("agk_legacy"));
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(parse(""), Err(EnrolTokenError::Empty));
        assert_eq!(parse("lpe1.onlyone"), Err(EnrolTokenError::Shape));
        assert_eq!(parse("lpe1..key"), Err(EnrolTokenError::Shape));
        let gw = URL_SAFE_NO_PAD.encode("https://x");
        assert_eq!(
            parse(&format!("lpe1.{gw}.")),
            Err(EnrolTokenError::EmptyKey)
        );
        assert_eq!(parse("lpe1.!!!.key"), Err(EnrolTokenError::GatewayEncoding));
        let ftp = URL_SAFE_NO_PAD.encode("ftp://x");
        assert_eq!(
            parse(&format!("lpe1.{ftp}.key")),
            Err(EnrolTokenError::GatewayUrl)
        );
        let ws = URL_SAFE_NO_PAD.encode("https://x y");
        assert_eq!(
            parse(&format!("lpe1.{ws}.key")),
            Err(EnrolTokenError::GatewayUrl)
        );
        assert_eq!(key_of("lpe1.bad"), None);
    }

    #[test]
    fn http_gateway_allowed_for_dev() {
        let t = encode("http://127.0.0.1:7071", "k");
        assert_eq!(
            parse(&t).unwrap().gateway_url.as_deref(),
            Some("http://127.0.0.1:7071")
        );
    }
}
