package admin

import (
	"context"

	"github.com/agentum/agentum-go/agentum"
)

// TenantAuditKeysAPI is AdminClient's per-tenant audit key rotation
// sub-surface (Sprint 2.5.1.2).
//
// Wraps: POST /admin/tenant-audit-keys/:tenant_id/rotate.
//
// Rotation regenerates the tenant's HMAC salt and DEK; historical audit
// rows keep the HMACs they were stored with. Only new events go through
// the new salt. SuperAdmin only.
type TenantAuditKeysAPI struct {
	http *httpClient
}

// RotateTenantAuditKeysResponse is the normalised server response.
type RotateTenantAuditKeysResponse struct {
	TenantID   string `json:"tenant_id"`
	DekVersion int    `json:"dek_version"`
	RotatedAt  string `json:"rotated_at"`
}

// Rotate regenerates the HMAC salt + DEK for tenantID. Returns the new
// monotonic DekVersion and RotatedAt timestamp.
func (a *TenantAuditKeysAPI) Rotate(
	ctx context.Context, tenantID string,
) (*RotateTenantAuditKeysResponse, error) {
	if tenantID == "" {
		return nil, &agentum.AgentumError{
			Message: "TenantAuditKeysAPI.Rotate: tenantID is required",
		}
	}
	var raw RotateTenantAuditKeysResponse
	if err := a.http.post(
		ctx, "admin/tenant-audit-keys/"+tenantID+"/rotate", map[string]interface{}{}, &raw,
	); err != nil {
		return nil, err
	}
	return &raw, nil
}
