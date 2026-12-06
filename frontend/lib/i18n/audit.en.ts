/**
 * Audit UI translations — English.
 * Simple key→string map with optional variable interpolation ({key} → value).
 * Used throughout the audit log feature set.
 */

const STRINGS: Record<string, string> = {
  // ── Facet rail sections ────────────────────────────────────────────────────
  "audit.facet.section_event_types":    "Event Types",
  "audit.facet.section_agents":         "Agents",
  "audit.facet.section_outcomes":       "Outcomes",
  "audit.facet.section_risk_bands":     "Risk Bands",
  "audit.facet.section_users":          "Users",
  "audit.facet.section_trust":          "Trust Level",
  "audit.facet.section_resources":      "Resources",
  "audit.facet.section_sequence_range": "Sequence Range",
  "audit.facet.section_legal_hold":     "Legal Hold",
  "audit.facet.legal_hold_only_label":  "Legal hold only",
  "audit.facet.legal_hold_hint":        "Show only events under active legal holds.",
  "audit.facet.chip_remove_glyph":      "×",
  "audit.facet.clear_all_glyph":        "× clear",
  "audit.facet.risk_band_pct":          "{label}%",
  "audit.facet.legal_hold_only_lower":  "legal hold only",
  "audit.facet.legal_hold_hint_long":   "Show only events marked under an active legal hold",

  // ── Command bar ────────────────────────────────────────────────────────────
  "audit.command_bar.search_placeholder": "Search stored events… (curl, agent:id, type:llm_call, risk:>0.7)",
  "audit.command_bar.search_title":       "Words are searched on the server across every stored event's fields (type, tool, resource, outcome, actor, agent ID, user email and event detail). Agent display names and encrypted event detail are not searchable. agent:, type:, outcome:, risk:, after:/before: filter the loaded page.",
  "audit.command_bar.search_aria":        "Search audit events",
  "audit.command_bar.search_aria_label":  "Search audit events",
  "audit.command_bar.density_label":      "Density",
  "audit.command_bar.density_title":      "Row density",
  "audit.command_bar.live_sse":           "Live (SSE)",
  "audit.command_bar.polling_fallback":   "Polling",
  "audit.command_bar.disconnected":       "Disconnected",
  "audit.command_bar.verify_integrity":   "Verify",
  "audit.command_bar.verify_title":       "Verify hash-chain integrity",
  "audit.command_bar.verifying":          "Verifying…",
  "audit.command_bar.export_csv":         "Export CSV",
  "audit.command_bar.export_title":       "Export audit events as CSV",
  "audit.command_bar.exporting":          "Exporting…",

  // ── Active filter chips ────────────────────────────────────────────────────
  "audit.active_filters.clear_all":        "Clear all",
  "audit.active_filters.clear_all_aria":   "Clear all active filters",
  "audit.active_filters.chip_event_type":  "type: {value}",
  "audit.active_filters.chip_agent":       "agent: {value}",
  "audit.active_filters.chip_outcome":     "outcome: {value}",
  "audit.active_filters.chip_decision_source": "plane: {value}",
  "audit.active_filters.chip_risk":        "risk: {value}",
  "audit.active_filters.chip_user":        "user: {value}",
  "audit.active_filters.chip_trust":       "trust: {value}",
  "audit.active_filters.chip_resource":    "resource: {value}",
  "audit.active_filters.chip_agent_user":  "user id: {value}",
  "audit.active_filters.chip_session":     "session: {value}",
  "audit.active_filters.chip_mcp_server":  "mcp: {value}",
  "audit.active_filters.chip_user_tier":   "tier: {value}",
  "audit.active_filters.chip_sequence":    "seq: {min}–{max}",
  "audit.active_filters.chip_legal_hold":  "Legal hold",
  "audit.active_filters.chip_date_range":  "{from} → {to}",
  "audit.active_filters.dismiss_aria":     "Remove filter: {label}",

  // ── Event list ─────────────────────────────────────────────────────────────
  "audit.list.aria_label":       "Audit event list",
  "audit.list.column_time":      "Time",
  "audit.list.column_event":     "Event",
  "audit.list.column_resource":  "Resource",
  "audit.list.column_risk":      "Risk",
  "audit.list.empty_no_match":   "No events match the current filters.",
  "audit.list.empty_failed":     "Failed to load audit events.",
  "audit.list.triage_label":     "Triage",

  // ── Event row ──────────────────────────────────────────────────────────────
  "audit.row.legal_hold_tooltip": "Under legal hold",
  "audit.row.legal_hold_aria":    "Event under active legal hold",
  "audit.row.trace_badge_aria":   "Open trace {traceId}",
  "audit.row.trace_badge_title":  "View all events in this trace",
  "audit.row.no_risk_dash":       "—",
  "audit.row.trace_id_ellipsis":  "…",

  // ── Search chip (token pill) ───────────────────────────────────────────────
  "audit.search_chip.dismiss_aria":  "Remove {field}:{value} filter",
  "audit.search_chip.dismiss_title": "Remove this search filter",

  // ── Time collapse group ────────────────────────────────────────────────────
  "audit.time_collapse.collapse_prefix": "Collapsed",
  "audit.time_collapse.events_suffix":   "events",
  "audit.time_collapse.glyph_up":        "▲",
  "audit.time_collapse.glyph_right":     "▶",
  "audit.time_collapse.collapse_label":  "collapse {count} {label} events",
  "audit.time_collapse.count_label":     "{count} × {label}",
  "audit.time_collapse.avg_risk":        "avg risk {pct}%",

  // ── Detail panel ──────────────────────────────────────────────────────────
  "audit.detail.no_event_selected":       "Select an event to view details",
  "audit.detail.no_fields":               "No detail fields.",
  "audit.detail.label_action":            "Action",
  "audit.detail.label_actor":             "Actor",
  "audit.detail.label_age_days":          "Age",
  "audit.detail.label_count_returned":    "Rows returned",
  "audit.detail.label_credential_type":   "Credential type",
  "audit.detail.label_endpoint_path":     "Endpoint",
  "audit.detail.label_event_count":       "Event count",
  "audit.detail.label_events_rewritten":  "Events rewritten",
  "audit.detail.label_filters":           "Filters",
  "audit.detail.label_framework":         "Framework",
  "audit.detail.label_input":             "Input",
  "audit.detail.label_latency_ms":        "Latency",
  "audit.detail.label_model":             "Model",
  "audit.detail.label_new_key_id":        "New key ID",
  "audit.detail.label_operator_email":    "Operator",
  "audit.detail.label_output":            "Output",
  "audit.detail.label_previous_key_id":   "Previous key ID",
  "audit.detail.label_prompt_sha256":     "Prompt SHA-256",
  "audit.detail.label_reason":            "Reason",
  "audit.detail.label_request_id":        "Request ID",
  "audit.detail.label_resource_id":       "Resource ID",
  "audit.detail.label_resource":          "Resource",
  "audit.detail.label_rotated_by":        "Rotated by",
  "audit.detail.label_rule":              "Rule",
  "audit.detail.label_tokens":            "Tokens",
  "audit.detail.label_tool":              "Tool",
  "audit.detail.label_trust":             "Trust",
  "audit.detail.label_user_id":           "User ID",
  "audit.detail.label_user":              "User",
  "audit.detail.label_agent_user_id":     "Canonical user",
  "audit.detail.label_mcp_server":        "MCP server",
  "audit.detail.header_raw_json":         "Raw JSON",
  "audit.detail.header_error":            "Error",
  "audit.detail.header_prompt_injection": "Prompt injection",
  "audit.detail.header_redacted":         "Redacted",
  "audit.detail.header_data_erased":      "Data erased",
  "audit.detail.header_emergency_revocation": "Emergency revocation",
  "audit.detail.chars_suffix":            "chars",
  "audit.detail.sub_by":                  "by",
  "audit.detail.sub_confidence":          "Confidence",
  "audit.detail.sub_phase":               "Phase",
  "audit.detail.sub_reason":              "Reason",
  "audit.detail.sub_rule":                "Matched rule",
  "audit.detail.sub_tokens_revoked":      "Tokens revoked",
  "audit.detail.legal_hold_banner_title": "Legal hold active",
  "audit.detail.legal_hold_banner_since": "since",
  "audit.detail.legal_hold_banner_aria":  "This event is under a legal hold",

  // ── Detail panel — inline glyphs + literal sub-labels (token migration) ────
  "audit.detail.glyph_allow":             "✓",
  "audit.detail.glyph_deny":              "✕",
  "audit.detail.glyph_flag":              "⚠",
  "audit.detail.glyph_neutral":           "·",
  "audit.detail.glyph_arrow":             "→",
  "audit.detail.glyph_nav_prev":          "↑",
  "audit.detail.glyph_nav_next":          "↓",
  "audit.detail.glyph_dash":              "—",
  "audit.detail.causality_sep":           " · ",
  "audit.detail.causality_current":       " · current",
  "audit.detail.generic_no_fields":       "no fields",
  "audit.detail.empty_no_event":          "no event selected",
  "audit.detail.identity_agent":          "agent",
  "audit.detail.identity_user_resource":  "USER · RESOURCE",
  "audit.detail.identity_http":           "HTTP",
  "audit.detail.legal_hold_eyebrow":      "legal hold · ",
  "audit.detail.approval_requested_header": "⏳ Approval requested",
  "audit.detail.approval_granted_eyebrow":  "approval granted",
  "audit.detail.approval_denied_eyebrow":   "approval denied",
  "audit.detail.llm_tool_blocked_header":   "🚫 Tool call blocked",
  "audit.detail.mcp_tool_denied_header":    "⛔ MCP tool denied",
  "audit.detail.capability_exceeded_header":"⚠ Capability exceeded",
  "audit.detail.sub_request_id_colon":    "Request ID: ",
  "audit.detail.sub_required_approvals":  "Required approvals: ",
  "audit.detail.sub_reason_plain":        "Reason",
  "audit.detail.sub_session_colon":       "Session: ",
  "audit.detail.sub_approved_by":         "Approved by · ",
  "audit.detail.sub_request_id_dot":      "Request ID · ",
  "audit.detail.sub_device_dot":          "Device · ",
  "audit.detail.sub_denied_by":           "Denied by · ",
  "audit.detail.sub_subject_colon":       "Subject: ",
  "audit.detail.sub_id_colon":            "ID: ",
  "audit.detail.sub_tool_colon":          "Tool: ",
  "audit.detail.sub_reason_colon":        "Reason: ",
  "audit.detail.sub_server_colon":        "Server: ",
  "audit.detail.sub_capability_colon":    "Capability: ",
  "audit.detail.sub_limit_colon":         "Limit: ",
  "audit.detail.sub_window_colon":        "Window: ",
  "audit.detail.window_seconds_suffix":   "seconds",
  "audit.detail.limit_separator":         " / ",

  // ── Governed-turn telemetry (ep1.v1 envelope) ─────────────────────────────
  "audit.detail.turn_provider":           "provider",
  "audit.detail.turn_latency":            "latency",
  "audit.detail.turn_tokens":             "tokens",
  "audit.detail.turn_cost":               "cost",
  "audit.detail.turn_dot_sep":            "·",
  "audit.detail.turn_response_header":    "Response",
  "audit.detail.turn_tools_header":       "Tool sequence",
  "audit.detail.turn_no_tools":           "no tools called",
  "audit.detail.turn_pii_masked_prefix":  "PII masked: ",
  "audit.detail.turn_no_response":        "no response captured",
  "audit.detail.prompt_messages_header":  "Request",
  "audit.detail.prompt_no_messages":      "no messages captured",
  "audit.detail.prompt_masked_marker":    "masked",
  "audit.detail.tokens_in_out":           "{in} in · {out} out",

  // ── Governed-by (policy context) block ────────────────────────────────────
  "audit.detail.governed_by_header":      "GOVERNED BY",
  "audit.detail.governed_plane_label":    "plane",
  "audit.detail.governed_revision_label": "revision",
  "audit.detail.governed_cache_hit":      "cache hit",
  "audit.detail.governed_hitl_grant":     "HITL grant",
  "audit.detail.governed_source_proxy":   "R22 PDP",
  "audit.detail.governed_source_inproc":  "SDK inline",
  "audit.detail.governed_source_mcp":     "MCP gateway",
  "audit.detail.label_customer":          "Customer",
  "audit.detail.label_tier":              "Tier",

  // ── Cost section ──────────────────────────────────────────────────────────
  "audit.detail.cost_section_empty":      "cost data available only for llm_call events",
  "audit.detail.cost_total_label":        "total cost",
  "audit.detail.cost_unpriced_badge":     "unpriced",
  "audit.detail.cost_input_tokens":       "input tokens",
  "audit.detail.cost_output_tokens":      "output tokens",
  "audit.detail.cost_model_label":        "model",
  "audit.detail.cost_total_prefix":       "total: ",
  "audit.detail.cost_tokens_suffix":      " tokens",
  "audit.detail.cost_unpriced_note":      "Model pricing not available. Cost shown as unpriced.",

  // ── Trace tree (detail panel) ─────────────────────────────────────────────
  "audit.detail.trace_no_context":        "no trace context",
  "audit.detail.trace_loading":           "loading…",
  "audit.detail.trace_no_events":         "no events found",
  "audit.detail.trace_prefix":            "trace ",
  "audit.detail.trace_id_ellipsis":       "…",
  "audit.detail.trace_count":             "({count} events)",
  "audit.detail.agent_id_ellipsis":       "…",

  // ── Audit detail sheet (components/audit-detail.tsx) ───────────────────────
  "audit.detail.label_input_length":      "Input length",
  "audit.detail.label_output_length":     "Output length",
  "audit.detail.chars_with_count":        "{count} chars",
  "audit.detail.eyebrow_data_subject_erased": "data subject erased",
  "audit.detail.sub_subject_type_colon":  "Subject type: ",
  "audit.detail.sub_rows_erased_colon":   "Rows erased: ",
  "audit.detail.sub_subject_hmac_colon":  "Subject HMAC: ",
  "audit.detail.eyebrow_retention_tier_applied": "retention tier applied",
  "audit.detail.sub_tier_colon":          "Tier: ",
  "audit.detail.sub_events_archived_colon": "Events archived: ",
  "audit.detail.sub_age_colon":           "Age: ",
  "audit.detail.hours_with_count":        "{count} hours",
  "audit.detail.eyebrow_capability_exceeded": "capability exceeded",
  "audit.detail.seconds_with_count":      "{count} seconds",
  "audit.detail.header_risk_breakdown":   "Risk Breakdown",
  "audit.detail.weighted_total":          "weighted total: {pct}%",
  "audit.detail.header_identity":         "Identity",
  "audit.detail.header_context":          "Context",
  "audit.detail.header_http_context":     "HTTP Context",
  "audit.detail.header_change":           "Change",
  "audit.detail.change_fields_prefix":    "— {fields}",
  "audit.detail.label_before":            "Before",
  "audit.detail.label_after":             "After",
  "audit.detail.header_tags":             "Tags",
  "audit.detail.header_risk_score":       "Risk Score",
  "audit.detail.header_detail":           "Detail",
  "audit.detail.ingested_at":             "(ingested {ts})",
  "audit.detail.tag_kv_sep":              ":",
  "audit.detail.ms_with_count":           "{count} ms",
  "audit.detail.pct_with_count":          "{count}%",

  // ── Critical-drop banner (compliance-critical audit-event loss) ─────────────
  "audit.critical_drop.aria":       "Compliance-critical audit events were dropped",
  "audit.critical_drop.title":      "Compliance-critical audit events dropped",
  "audit.critical_drop.body_one":   "{count} compliance-critical event (policy denials, approvals, …) was dropped because an audit subscriber fell behind — the audit trail may be incomplete. Investigate subscriber lag; the counter persists until the service is restarted.",
  "audit.critical_drop.body_other": "{count} compliance-critical events (policy denials, approvals, …) were dropped because an audit subscriber fell behind — the audit trail may be incomplete. Investigate subscriber lag; the counter persists until the service is restarted.",

  // ── Chain-integrity posture (SEC-2) ────────────────────────────────────────
  "audit.posture.label":            "Chain integrity",
  "audit.posture.verified":         "Verified",
  "audit.posture.broken":           "Chain broken",
  "audit.posture.unknown":          "Not yet verified",
  "audit.posture.verifying":        "Verifying…",
  "audit.posture.last_verified":    "· Last verified {when}",
  "audit.posture.clean_detail":     "{count} batches clean",
  "audit.posture.no_batches":       "No batches in range",
  "audit.posture.broken_title":     "Audit hash-chain is BROKEN",
  "audit.posture.broken_body":      "Integrity verification detected a break at batch {batch}: {detail}. The audit trail can no longer be trusted from that point forward. Investigate immediately.",

  "audit.detail.next_event_title":        "Next event",
  "audit.detail.previous_event_title":    "Previous event",

  // ── Prune dialog ───────────────────────────────────────────────────────────
  "audit.prune.dialog_title":     "Prune old audit events",
  "audit.prune.label_delete_prefix": "Delete events older than",
  "audit.prune.button_cancel":    "Cancel",
  "audit.prune.warning_min_days": "Minimum retention is 30 days",
  "audit.prune.trigger":          "Prune logs…",
  "audit.prune.description":      "Permanently delete events older than the specified number of days. This cannot be undone.",
  "audit.prune.days_suffix":      "days",
  "audit.prune.confirm":          "Prune Logs",

  // ── Audit shell (chrome: density, search chips, pagination, empty states) ──
  "audit.shell.density_label":    "density",
  "audit.detail.why_title": "Why",
  "audit.detail.why_blocked": "Blocked: {label}",
  "audit.detail.why_allowed": "Allowed: {label}",
  "audit.detail.why_never_allowed": " (never allowed)",
  "audit.detail.why_not_allowed_yet": " (not allowed yet)",
  "audit.detail.why_command": "Command (redacted)",
  "audit.detail.why_technical_detail": "Technical detail:",
  "audit.shell.include_simulated_label": "Show command tests",
  "audit.shell.include_simulated_title": "Include read-only \"Test a command\" runs. They never enforce anything and are hidden by default.",
  "audit.shell.tz_toggle_title": "Switch between local time and UTC",
  "audit.shell.tz_local": "Local",
  "audit.shell.time_convention": "Times in {zone} · hover a time for the other zone",
  "audit.shell.search_chip_field_sep": ":",
  "audit.shell.chip_remove_glyph": "×",
  "audit.shell.clear_time_filter": "clear · time filter",
  "audit.shell.retry":            "Retry",
  "audit.shell.clear_filters":    "Clear filters",
  "audit.shell.page_range":       "{from}–{to} of {total}",
  "audit.shell.live_paused":      "(live paused)",
  "audit.shell.prev_page":        "← Prev",
  "audit.shell.next_page":        "Next →",

  // ── Filter bar ────────────────────────────────────────────────────────────
  "audit.filter.clear_time_filter": "Clear time filter",

  // ── Compliance drawer (slide-over snapshot) ───────────────────────────────
  "audit.compliance_drawer.title":        "Compliance snapshot",
  "audit.compliance_drawer.subtitle":     "30-day governance posture",
  "audit.compliance_drawer.score_label":  "governance score",
  "audit.compliance_drawer.score_suffix": "/ 100 · grade {grade}",
  "audit.compliance_drawer.coverage_pct": "{pct}%",
  "audit.compliance_drawer.footer":       "Open /compliance for the full crosswalk view + evidence river.",

  // ── Evidence-pack wizard (stub dialog) ────────────────────────────────────
  "audit.evidence_pack.title":        "Export evidence pack",
  "audit.evidence_pack.eyebrow":      "Not yet wired in dashboard",
  "audit.evidence_pack.body_1":       "The wizard renders the request; the export job runs server-side via the audit-pack API.",
  "audit.evidence_pack.body_2":       "Until this UI lands, evidence packs are exportable directly via the API for the time range",
  "audit.evidence_pack.range_sep":    " – ",
  "audit.evidence_pack.range_colon":  ":",
  "audit.evidence_pack.endpoint":     "POST /api/v1/audit/evidence-packs",
  "audit.evidence_pack.close":        "Close",

  // ── Command bar + shortcut help ───────────────────────────────────────────
  "audit.command_bar.nav_hint":       "j/k · esc",
  "audit.shortcut_help.title":        "Keyboard Shortcuts",

  // ── Integrity section (detail panel integrity tab) ───────────────────────
  "audit.integrity.header":           "Hash Chain Integrity",
  "audit.integrity.event_id_label":   "Event ID: ",
  "audit.integrity.sequence_label":   "Sequence: ",
  "audit.integrity.verify_note":      "Full hash-chain verification available via the Verify action (V).",
  "audit.integrity.verify_action":    "Verify inclusion",
  "audit.integrity.verifying":        "Verifying…",
  "audit.integrity.proof_verified":   "Inclusion proof verified",
  "audit.integrity.proof_failed":     "PROOF FAILED",
  "audit.integrity.proof_unavailable":"Proof unavailable",
  "audit.integrity.merkle_root_label":"Merkle root: ",
  "audit.integrity.path_len_label":   "Inclusion path length: ",
  "audit.integrity.signing_key_label":"Signing key: ",
  "audit.integrity.batch_label":      "Batch: ",
  "audit.integrity.receipts_label":   "Anchor receipts",
  "audit.integrity.rekor_label":      "Rekor log index",
  "audit.integrity.s3_label":         "S3 object",
  "audit.integrity.copy":             "copy",
  "audit.integrity.copied":           "✓ copied",

  // ── Risk decomposition (detail panel) ─────────────────────────────────────
  "audit.risk_decomp.header":         "Risk breakdown",
  "audit.risk_decomp.pct":            "{pct}%",

  // ── Schema-v1 renderers (components/audit/detail/renderers.tsx) ───────────
  "audit.renderers.prompt_preview":       "Prompt preview",
  "audit.renderers.tool_call_blocked":    "Tool call blocked",
  "audit.renderers.mcp_tool_denied":      "MCP tool denied",
  "audit.renderers.approval_requested":   "Approval requested",
  "audit.renderers.approval_granted":     "Approval granted",
  "audit.renderers.approval_denied":      "Approval denied",
  "audit.renderers.credential_rotated":   "Credential rotated",
  "audit.renderers.state_arrow":          "→",
  "audit.renderers.emergency_revocation": "Emergency revocation",
  "audit.renderers.data_redacted":        "Sensitive data redacted",
  "audit.renderers.classes_label":        "Classes: ",
  "audit.renderers.fields_label":         "Fields: ",
  "audit.renderers.prompt_injection":     "Prompt injection detected",

  // ── Risk timeline (Recharts panel) ────────────────────────────────────────
  "audit.timeline.title":             "Risk timeline",
  "audit.timeline.events_count":      "{count} events",
  "audit.timeline.no_data":           "No data for selected range",
  // ENT-3 screen-reader data-table column headers (sr-only mirror of the chart).
  "audit.timeline.sr_col_bucket":     "Time bucket",
  "audit.timeline.sr_col_events":     "Events",
  "audit.timeline.sr_col_denies":     "Denies",
  "audit.timeline.sr_col_risk":       "Avg risk %",

  // ── Diagnostic panel (devices/audit empty-state four-probe) ───────────────
  "audit.diagnostic.eyebrow":             "diagnostic",
  "audit.diagnostic.what_to_check":       "what to check",
  "audit.diagnostic.api_unreachable_strong": "API unreachable.",
  "audit.diagnostic.api_unreachable_1":   "Confirm you're logged in and the BFF",
  "audit.diagnostic.code_operator_secret": "AGENTUM_OPERATOR_SECRET",
  "audit.diagnostic.api_unreachable_2":   "matches the backend's",
  "audit.diagnostic.code_operator_secret_hex": "AGENTUM_OPERATOR_SECRET_HEX",
  "audit.diagnostic.api_unreachable_3":   ".",
  "audit.diagnostic.no_chains_strong":    "No chains pinned for this tenant.",
  "audit.diagnostic.no_chains_1":         "Either no devices are enrolled, or device-side events landed under a different tenant. Compare distinct",
  "audit.diagnostic.code_tenant_id":      "tenant_id",
  "audit.diagnostic.no_chains_2":         "in ClickHouse",
  "audit.diagnostic.code_endpoint_audit_events": "endpoint_audit_events",
  "audit.diagnostic.no_chains_3":         "against your session tenant.",
  "audit.diagnostic.silent_strong":       "Devices enrolled but silent.",
  "audit.diagnostic.silent_1":            "Chains pinned at",
  "audit.diagnostic.code_last_seq":       "last_seq=0",
  "audit.diagnostic.silent_2":            "; no segments shipped. On the device run",
  "audit.diagnostic.code_journalctl":     "journalctl -u agentum-shield | grep -iE 'shipper|chain|R1[3-6]'",
  "audit.diagnostic.silent_3":            "for chain-pause or quarantine activity (R14/R15).",
  "audit.diagnostic.recent_empty_strong": "Recent window empty.",
  "audit.diagnostic.recent_empty_1":      "Chains exist and have shipped before, but nothing arrived in the last 15s poll. Normal idle state — send an LLM request through the device, or wait for the next poll.",
  "audit.diagnostic.stream_strong":       "Live stream {state}.",
  "audit.diagnostic.stream_state_lost":   "lost",
  "audit.diagnostic.stream_state_connecting": "not yet connected",
  "audit.diagnostic.stream_1":            "Polled history is unaffected; only realtime tailing is missing.",

  // ── Pressure map (timeline density strip) ─────────────────────────────────
  "audit.pressure_map.evt_count":     "{count} evt",
  "audit.pressure_map.deny_segment":  " · {count} deny",
  "audit.pressure_map.flag_segment":  " · {count} flag",
  "audit.pressure_map.time_segment":  " · {time}",
  "audit.pressure_map.empty":         "no timeline data",

  // ── Status rail (top info bar) ────────────────────────────────────────────
  "audit.status_rail.dot_sep":            "·",
  "audit.status_rail.evt_suffix":         " evt",
  "audit.status_rail.per_sec_suffix":     "/s",
  "audit.status_rail.ret_prefix":         "ret ",
  "audit.status_rail.ret_days_suffix":    "{days}d",
  "audit.status_rail.chain_prefix":       "chain ",
  "audit.status_rail.filter_one":         "{count} filter",
  "audit.status_rail.filter_many":        "{count} filters",
  "audit.status_rail.export":             "Export ↓",
  "audit.status_rail.compliance":         "Compliance",

  // ── Banners (silence / live-paused) ───────────────────────────────────────
  "audit.silence.filters_active_suffix": "— filters active",
  "audit.live.paused_prefix":            "Live updates paused — viewing page",
  "audit.live.paused_of":                "of",
  "audit.live.resume":                   "Resume live",

  // ── Triage strip ──────────────────────────────────────────────────────────
  "audit.triage.label":           "TRIAGE",
  "audit.triage.anomaly_one":     "anomaly",
  "audit.triage.anomaly_many":    "anomalies",
  "audit.triage.outcome_deny":    "deny",

  // ── Replay ────────────────────────────────────────────────────────────────
  "audit.replay.button":           "Replay session",
  "audit.replay.enabled_tooltip":  "Replay this session",
  "audit.replay.disabled_tooltip": "No session ID — cannot replay",

  // ── Cost tab ──────────────────────────────────────────────────────────────
  "audit.cost.model":         "Model",
  "audit.cost.input_tokens":  "Input tokens",
  "audit.cost.output_tokens": "Output tokens",
  "audit.cost.total_tokens":  "Total tokens",
  "audit.cost.total_cost":    "Estimated cost",
  "audit.cost.unpriced":      "Unpriced",
  "audit.cost.unpriced_note": "No pricing data for this model",
  "audit.cost.not_llm_call":  "Cost data is only available for LLM call events",

  // ── Trace tab ─────────────────────────────────────────────────────────────
  "audit.trace.loading":           "Loading trace…",
  "audit.trace.no_trace_context":  "No trace context on this event",
  "audit.trace.trace_id_label":    "Trace ID",
  "audit.trace.events_suffix":     "events",
  "audit.trace.no_events_found":   "No events found for this trace",
  "audit.trace.restricted":        "Trace fan-out requires tenant-level audit access (cross-workspace). Showing this event only.",

  // ── Cross-link to the device-first lens ──────────────────────────────────
  "audit.cross_link.view_as_devices":       "View as devices",
  "audit.cross_link.view_as_devices_title": "Pivot to the device-first lens at /endpoints?tab=activity",

  // ── Dimension-filter chip row (audit / alerts / sessions) ────────────────
  // Mounted above the event grid on every audit-style page. See
  // `components/audit/dimension-filter.tsx`. Strings here are consumed
  // verbatim — the `t()` lookup falls back to the raw key when missing,
  // which leaks the key string to the rendered UI.
  "audit.dimension_filter.add_filter":            "Add filter",
  "audit.dimension_filter.clear_all":             "Clear all",
  "audit.dimension_filter.save_view":             "Save view",
  "audit.dimension_filter.saved_views_label":     "Saved views",
  "audit.dimension_filter.detail_prefix":         "detail.",
  "audit.dimension_filter.detail_op":             " = ",
  "audit.dimension_filter.or_sep":                "OR",
  "audit.dimension_filter.popover_search":        "Search dimensions…",
  "audit.dimension_filter.popover_loading":       "Loading dimensions…",
  "audit.dimension_filter.popover_empty_no_dims": "No dimensions declared for this scope yet.",
  "audit.dimension_filter.popover_empty_search":  "No matches.",
  "audit.dimension_filter.popover_section_dim":   "Dimensions",
  "audit.dimension_filter.popover_section_free":  "Free-text",
  "audit.dimension_filter.popover_section_value": "Value",
  "audit.dimension_filter.popover_section_values":"Values",
  "audit.dimension_filter.free_text_placeholder": "detail.key = value",
  "audit.dimension_filter.apply":                 "Apply",
  "audit.dimension_filter.apply_with_count":      "Apply ({count})",
  "audit.dimension_filter.save_dialog_name":      "View name…",
  "audit.dimension_filter.save":                  "Save",
  "audit.dimension_filter.cancel":                "Cancel",

  // ── V01b — friendly server-error copy for `?dim[<k>]=<v>` rejections ────
  // Backend emits a stable `code` field plus a `Display`'d `error` string;
  // the FE renders the user-facing copy below and (in dev mode) appends
  // the raw code/message so a debugging operator can pin the failure.
  "audit.dimension_filter.error.not_materialized":
    "This dimension isn't enabled on your tenant yet. Install or update your agent schema to add it.",
  "audit.dimension_filter.error.unknown_dimension":
    "Unknown dimension. Check the chip's dimension name against your agent schema.",
  "audit.dimension_filter.error.too_many":
    "Too many dimension filters applied. The backend caps the per-request set at {limit}.",
  "audit.dimension_filter.error.generic":
    "Failed to apply the dimension filter. {detail}",
  "audit.dimension_filter.error.retry":           "Retry",

  // ── EV-FE-ALERT-RULES-SYSTEM-BADGE — system-rule affordances ─────────────
  // The alert-rules route tree is NOT under the audit i18n ESLint scope (see
  // eslint.config.mjs); these strings exist so callers can route through
  // `t()` if/when that scope expands. The list + edit pages currently inline
  // the same copy for parity with the rest of the alert-rules surface.
  "alert_rules.badge.system":                 "System",
  "alert_rules.delete.system_blocked_tooltip": "System rule — disable instead of deleting",
  "alert_rules.edit.system_banner_title":     "This is a system rule managed by Lupid.",
  "alert_rules.edit.system_banner_body":      "You can toggle enabled/disabled, but cannot change its name or predicate. Duplicate it to make a custom variant.",
}

/**
 * Look up a translation string by key.
 * Supports simple {variable} interpolation via an optional second argument.
 */
export function t(key: string, vars?: Record<string, string | number>): string {
  let str = STRINGS[key] ?? key
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replace(new RegExp(`\\{${k}\\}`, "g"), String(v))
    }
  }
  return str
}
