package admin

import (
	"context"

	"github.com/agentum/agentum-go/agentum"
)

// DataSubjectsAPI wraps POST /data-subjects/export — GDPR Article 15
// (right of access) / Article 20 (data portability).
//
// Sprint 2.5.3.2. The call returns everything Agentum holds about a named
// "user" or "agent" subject as a JSON bundle: audit events, sessions, HITL
// requests. The subject's plaintext identifier is never stored on the
// resulting audit trail — only its HMAC — so exporting does not re-introduce
// PII for the person exercising their right of access.
type DataSubjectsAPI struct {
	http *httpClient
}

// DataSubjectType is either "user" (email) or "agent" (UUID).
type DataSubjectType string

const (
	SubjectTypeUser  DataSubjectType = "user"
	SubjectTypeAgent DataSubjectType = "agent"
)

// DataSubjectExportRequest is the input to DataSubjectsAPI.Export.
type DataSubjectExportRequest struct {
	SubjectType DataSubjectType `json:"subject_type"`
	// SubjectID is the email (for user subjects) or agent UUID.
	SubjectID string `json:"subject_id"`
	// TenantID is SuperAdmin-only — cross-tenant export. Omit for own-tenant.
	TenantID string `json:"tenant_id,omitempty"`
}

// DataSubjectSession mirrors one row of the server's `sessions` export list.
type DataSubjectSession struct {
	SessionID string `json:"session_id"`
	AgentID   string `json:"agent_id"`
	SourceIP  string `json:"source_ip,omitempty"`
	StartedAt string `json:"started_at"`
	EndedAt   string `json:"ended_at,omitempty"`
	Status    string `json:"status"`
}

// DataSubjectHitlRequest mirrors one row of the server's `hitl_requests`
// export list.
type DataSubjectHitlRequest struct {
	RequestID   string `json:"request_id"`
	AgentID     string `json:"agent_id"`
	SessionID   string `json:"session_id,omitempty"`
	Tool        string `json:"tool"`
	Resource    string `json:"resource,omitempty"`
	Reason      string `json:"reason,omitempty"`
	RequestedAt string `json:"requested_at"`
	TimeoutAt   string `json:"timeout_at"`
	Status      string `json:"status"`
	DecidedBy   string `json:"decided_by,omitempty"`
	DecidedAt   string `json:"decided_at,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

// DataSubjectExportResponse is the full export bundle.
type DataSubjectExportResponse struct {
	SubjectType  DataSubjectType          `json:"subject_type"`
	SubjectHMAC  string                   `json:"subject_hmac"`
	TenantID     string                   `json:"tenant_id"`
	ExportedAt   string                   `json:"exported_at"`
	AuditEvents  []map[string]interface{} `json:"audit_events"`
	Sessions     []DataSubjectSession     `json:"sessions"`
	HitlRequests []DataSubjectHitlRequest `json:"hitl_requests"`
}

// Export returns all data Agentum holds about a subject. Returns an
// AgentumError for an empty or unknown SubjectType / empty SubjectID;
// server-side permission errors surface as AgentumPermissionError.
func (a *DataSubjectsAPI) Export(
	ctx context.Context, req DataSubjectExportRequest,
) (*DataSubjectExportResponse, error) {
	if req.SubjectType != SubjectTypeUser && req.SubjectType != SubjectTypeAgent {
		return nil, &agentum.AgentumError{
			Message: "DataSubjectsAPI.Export: subject_type must be \"user\" or \"agent\"",
		}
	}
	if req.SubjectID == "" {
		return nil, &agentum.AgentumError{
			Message: "DataSubjectsAPI.Export: subject_id is required",
		}
	}
	var raw DataSubjectExportResponse
	if err := a.http.post(ctx, "data-subjects/export", req, &raw); err != nil {
		return nil, err
	}
	return &raw, nil
}
