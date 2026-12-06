package admin

import (
	"context"
	"strings"

	"github.com/agentum/agentum-go/agentum"
)

// TenantClassificationsAPI is AdminClient's per-tenant custom field
// classification rule sub-surface (Sprint 2.5.2.2).
//
// Rules flow into the Stage-1 audit masking annotator alongside the
// built-in email / SSN / CC / phone scanner. Rule shapes (mirrors
// routes/tenant_classifications.rs):
//
//   - Pattern only                   → regex match anywhere inside detail.
//   - Pattern + FieldPaths           → regex match at the given paths only.
//   - FieldPaths only (Pattern "")   → always flag those paths.
//
// Masking mode per label is configured via the tenant's compliance
// overrides (by_label: {"PHI:MRN": "encrypt"}).
type TenantClassificationsAPI struct {
	http *httpClient
}

// ClassificationSensitivity enumerates the accepted sensitivity tiers.
type ClassificationSensitivity string

const (
	SensitivityPublic   ClassificationSensitivity = "public"
	SensitivityInternal ClassificationSensitivity = "internal"
	SensitivityPII      ClassificationSensitivity = "pii"
	SensitivityPHI      ClassificationSensitivity = "phi"
	SensitivityPCI      ClassificationSensitivity = "pci"
	SensitivitySecret   ClassificationSensitivity = "secret"
)

// ClassificationRecord is a server-normalised rule row.
type ClassificationRecord struct {
	ID          string                    `json:"id"`
	TenantID    string                    `json:"tenant_id"`
	Label       string                    `json:"label"`
	Pattern     *string                   `json:"pattern"`
	FieldPaths  []string                  `json:"field_paths"`
	Sensitivity ClassificationSensitivity `json:"sensitivity"`
	CreatedAt   string                    `json:"created_at"`
	UpdatedAt   string                    `json:"updated_at"`
}

// ClassificationMatch is one (field_path, labels, sensitivity) tuple from
// the /test dry-run.
type ClassificationMatch struct {
	FieldPath   string                    `json:"field_path"`
	Labels      []string                  `json:"labels"`
	Sensitivity ClassificationSensitivity `json:"sensitivity"`
}

// ListClassificationsResponse is the list() server response.
type ListClassificationsResponse struct {
	TenantID        string                 `json:"tenant_id"`
	Count           int                    `json:"count"`
	Classifications []ClassificationRecord `json:"classifications"`
}

// TestClassificationResponse is the /test server response.
type TestClassificationResponse struct {
	TenantID string                `json:"tenant_id"`
	Matches  []ClassificationMatch `json:"matches"`
}

// CreateClassificationInput is the request body for Create. Pattern and
// FieldPaths are the two ways to define a rule; at least one must be
// populated. Sensitivity defaults to "pii" server-side when empty.
type CreateClassificationInput struct {
	Label       string                    `json:"label"`
	Pattern     string                    `json:"pattern,omitempty"`
	FieldPaths  []string                  `json:"field_paths,omitempty"`
	Sensitivity ClassificationSensitivity `json:"sensitivity,omitempty"`
}

// UpdateClassificationInput captures a partial PATCH-style update. Only
// the pointer-typed fields that the caller explicitly sets get sent on
// the wire. Pass an empty string in Pattern (with ClearPattern=true) to
// explicitly clear a regex; passing Pattern="" alone is treated as "no
// change" to match the triple-state of the other SDKs.
type UpdateClassificationInput struct {
	Label        *string                    `json:"label,omitempty"`
	Pattern      *string                    `json:"pattern,omitempty"`
	FieldPaths   *[]string                  `json:"field_paths,omitempty"`
	Sensitivity  *ClassificationSensitivity `json:"sensitivity,omitempty"`
	ClearPattern bool                       `json:"-"`
}

// List returns every classification rule configured for tenantID.
func (a *TenantClassificationsAPI) List(
	ctx context.Context, tenantID string,
) (*ListClassificationsResponse, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.List: tenantID is required",
		}
	}
	var out ListClassificationsResponse
	if err := a.http.get(
		ctx,
		"admin/tenant-classifications/"+tenantID,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// Create inserts a new rule. Returns the server-side row (including the
// generated ID + timestamps).
func (a *TenantClassificationsAPI) Create(
	ctx context.Context, tenantID string, in CreateClassificationInput,
) (*ClassificationRecord, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Create: tenantID is required",
		}
	}
	if strings.TrimSpace(in.Label) == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Create: label is required",
		}
	}
	if in.Pattern == "" && len(in.FieldPaths) == 0 {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Create: rule requires either Pattern or non-empty FieldPaths",
		}
	}
	if err := validateSensitivity(in.Sensitivity); err != nil {
		return nil, err
	}
	var out ClassificationRecord
	if err := a.http.post(
		ctx,
		"admin/tenant-classifications/"+tenantID,
		in,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update is a partial update. Use In.ClearPattern to explicitly clear the
// regex (server will null the column). Fields not set on In are omitted
// from the wire body (server keeps them unchanged).
func (a *TenantClassificationsAPI) Update(
	ctx context.Context, tenantID, ruleID string, in UpdateClassificationInput,
) (*ClassificationRecord, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Update: tenantID is required",
		}
	}
	if strings.TrimSpace(ruleID) == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Update: ruleID is required",
		}
	}
	if in.Sensitivity != nil {
		if err := validateSensitivity(*in.Sensitivity); err != nil {
			return nil, err
		}
	}
	body := map[string]interface{}{}
	if in.Label != nil {
		body["label"] = *in.Label
	}
	if in.ClearPattern {
		body["pattern"] = nil
	} else if in.Pattern != nil {
		body["pattern"] = *in.Pattern
	}
	if in.FieldPaths != nil {
		body["field_paths"] = *in.FieldPaths
	}
	if in.Sensitivity != nil {
		body["sensitivity"] = string(*in.Sensitivity)
	}
	var out ClassificationRecord
	if err := a.http.put(
		ctx,
		"admin/tenant-classifications/"+tenantID+"/"+ruleID,
		body,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete removes a rule. Returns nil on success, AgentumNotFoundError if
// the rule doesn't exist, AgentumPermissionError on cross-tenant writes.
func (a *TenantClassificationsAPI) Delete(
	ctx context.Context, tenantID, ruleID string,
) error {
	if strings.TrimSpace(tenantID) == "" {
		return &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Delete: tenantID is required",
		}
	}
	if strings.TrimSpace(ruleID) == "" {
		return &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Delete: ruleID is required",
		}
	}
	var ignored interface{}
	return a.http.delete(
		ctx,
		"admin/tenant-classifications/"+tenantID+"/"+ruleID,
		&ignored,
	)
}

// Test runs a dry-run against the tenant's current rule set (plus the
// built-in PII scanner) and returns per-field label hits + effective
// sensitivity. detail is typically a map[string]interface{} mirroring
// the detail body of an audit event.
func (a *TenantClassificationsAPI) Test(
	ctx context.Context, tenantID string, detail interface{},
) (*TestClassificationResponse, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantClassificationsAPI.Test: tenantID is required",
		}
	}
	var out TestClassificationResponse
	if err := a.http.post(
		ctx,
		"admin/tenant-classifications/"+tenantID+"/test",
		map[string]interface{}{"detail": detail},
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

func validateSensitivity(s ClassificationSensitivity) error {
	if s == "" {
		return nil
	}
	switch s {
	case SensitivityPublic,
		SensitivityInternal,
		SensitivityPII,
		SensitivityPHI,
		SensitivityPCI,
		SensitivitySecret:
		return nil
	default:
		return &agentum.AgentumError{
			Message: "unknown sensitivity '" + string(s) +
				"' — accepted: public / internal / pii / phi / pci / secret",
		}
	}
}
