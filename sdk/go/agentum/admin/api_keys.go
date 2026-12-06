package admin

import (
	"context"
	"encoding/json"

	"github.com/agentum/agentum-go/agentum"
)

// APIKeysAPI is AdminClient's tenant-plane API-key sub-surface.
//
// Wraps: POST /tenant/api-keys, GET /tenant/api-keys,
// DELETE /tenant/api-keys/:id, POST /tenant/api-keys/:id/rotate.
// The legacy /admin/api-keys paths remain as a back-compat alias on the
// server; new SDK code calls the canonical tenant-plane paths.
//
// The server emits snake-case field names (plaintext_key, new_key_id,
// new_key_plaintext, old_key_id, old_key_grace_until); the SDK normalises
// them to the stable cross-SDK contract (Plaintext, NewKeyID, …).
type APIKeysAPI struct {
	http *httpClient
}

type rawMintResponse struct {
	ID           string `json:"id"`
	TenantID     string `json:"tenant_id"`
	Email        string `json:"email"`
	Role         string `json:"role"`
	AgentScope   string `json:"agent_scope,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	CreatedAt    string `json:"created_at"`
	PlaintextKey string `json:"plaintext_key"`
}

type rawRotateResponse struct {
	NewKeyID         string `json:"new_key_id"`
	NewKeyPlaintext  string `json:"new_key_plaintext"`
	OldKeyID         string `json:"old_key_id"`
	OldKeyGraceUntil string `json:"old_key_grace_until"`
}

// Mint creates a new API key. The plaintext is returned exactly once —
// store it in a secrets manager immediately.
func (a *APIKeysAPI) Mint(ctx context.Context, req MintApiKeyRequest) (*MintApiKeyResponse, error) {
	var raw rawMintResponse
	if err := a.http.post(ctx, "tenant/api-keys", req, &raw); err != nil {
		return nil, err
	}
	return &MintApiKeyResponse{
		ID:         raw.ID,
		Plaintext:  raw.PlaintextKey,
		TenantID:   raw.TenantID,
		Email:      raw.Email,
		Role:       raw.Role,
		AgentScope: raw.AgentScope,
		ExpiresAt:  raw.ExpiresAt,
		CreatedAt:  raw.CreatedAt,
	}, nil
}

// Revoke revokes an API key. Idempotent on an already-revoked key.
func (a *APIKeysAPI) Revoke(ctx context.Context, id string) error {
	return a.http.delete(ctx, "tenant/api-keys/"+id, nil)
}

// Rotate mints a new plaintext for an existing key and starts a grace
// window (default 24h server-side) during which both the old and new
// keys authenticate. Pass graceSeconds > 0 to override the default.
func (a *APIKeysAPI) Rotate(ctx context.Context, id string, graceSeconds int) (*RotateApiKeyResponse, error) {
	var body interface{} = map[string]interface{}{}
	if graceSeconds > 0 {
		body = map[string]int{"grace_seconds": graceSeconds}
	}
	var raw rawRotateResponse
	if err := a.http.post(ctx, "tenant/api-keys/"+id+"/rotate", body, &raw); err != nil {
		return nil, err
	}
	return &RotateApiKeyResponse{
		NewKeyID:      raw.NewKeyID,
		NewPlaintext:  raw.NewKeyPlaintext,
		OldKeyID:      raw.OldKeyID,
		OldGraceUntil: raw.OldKeyGraceUntil,
	}, nil
}

// List returns API keys visible to the caller. SuperAdmins see every
// tenant; tenant Admins see their own tenant only. The server has been
// seen to emit both the raw-array and `{"keys":[...], "total":N}` shapes —
// both are handled.
func (a *APIKeysAPI) List(ctx context.Context) ([]ApiKeyMetadata, error) {
	var raw json.RawMessage
	if err := a.http.get(ctx, "tenant/api-keys", &raw); err != nil {
		return nil, err
	}
	var arr []ApiKeyMetadata
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var wrapper struct {
		Keys  []ApiKeyMetadata `json:"keys"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, &agentum.AgentumError{Message: "decode api-keys list: " + err.Error()}
	}
	return wrapper.Keys, nil
}
