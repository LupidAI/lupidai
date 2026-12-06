-- Sprint fix: clean up non-IP values (e.g. "api", "localhost") stored in
-- sessions.source_ip that cause false-positive SessionHijackDetected alerts.
-- Only valid IPv4 (dotted-decimal) and IPv6 (colon-hex) patterns are preserved.
UPDATE sessions
SET source_ip = NULL
WHERE source_ip IS NOT NULL
  AND source_ip != 'unknown'
  AND source_ip !~ '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
  AND source_ip !~ '^[0-9a-fA-F:]+$';
