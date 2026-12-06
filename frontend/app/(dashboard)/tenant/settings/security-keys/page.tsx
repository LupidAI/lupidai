/**
 * Operator security keys (WebAuthn / passkeys) settings page.
 *
 * CAPSTONE-WEBAUTHN — the per-operator enrollment surface for client-attested
 * revision signing. Although it lives under `/tenant/settings/*` for IA
 * consistency, the credentials it manages are OPERATOR-scoped (bound to the
 * caller's operator identity, not the tenant). The interactive ceremony +
 * list/revoke logic lives in the client component.
 */
import { WebauthnKeys } from "@/components/settings/webauthn-keys"

export default function SecurityKeysSettingsPage() {
  return (
    <div data-testid="tenant-settings-security-keys">
      <WebauthnKeys />
    </div>
  )
}
