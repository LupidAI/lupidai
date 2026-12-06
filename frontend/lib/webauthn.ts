/**
 * WebAuthn browser-ceremony helpers (CAPSTONE-WEBAUTHN-CLIENT-ATTESTED, frontend).
 *
 * The browser WebAuthn API exchanges binary fields (challenge, credential ids,
 * authenticatorData, signature, …) as `ArrayBuffer`s, but the backend
 * (axum/serde) and the JSON transport speak **base64url** (no padding). This
 * module is the single place that converts between the two so the two ceremony
 * call sites — the approve dialog/panel (assertion) and the security-keys
 * settings page (registration) — stay byte-consistent with the Rust verifier.
 *
 * No new dependency: the native `btoa`/`atob` + `Uint8Array` are sufficient.
 * Strict TS, no `any` — we narrow `unknown` at the WebAuthn API boundary.
 */

// ── base64url <-> ArrayBuffer ────────────────────────────────────────────────

/** Encode an ArrayBuffer (or view) as an unpadded base64url string. */
export function bufferToBase64Url(buffer: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buffer instanceof ArrayBuffer
      ? new Uint8Array(buffer)
      : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
  let binary = ""
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

/** Decode an unpadded (or padded) base64url string into an ArrayBuffer. */
export function base64UrlToBuffer(value: string): ArrayBuffer {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/")
  const padded =
    normalized.length % 4 === 0
      ? normalized
      : normalized + "=".repeat(4 - (normalized.length % 4))
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes.buffer
}

// ── Wire shapes (base64url-encoded variants of the DOM option dictionaries) ──
//
// These mirror the W3C `PublicKeyCredential*OptionsJSON` shapes the server
// mints: every binary field arrives as a base64url string and is rehydrated to
// an ArrayBuffer before being handed to `navigator.credentials.*`. Kept minimal
// (only the fields the ceremony needs) and tolerant of unknown extra fields the
// backend may add.

interface PublicKeyCredentialDescriptorJSON {
  id: string
  type?: string
  transports?: string[]
}

export interface PublicKeyCredentialRequestOptionsJSON {
  challenge: string
  timeout?: number
  rpId?: string
  allowCredentials?: PublicKeyCredentialDescriptorJSON[]
  userVerification?: UserVerificationRequirement
  // Forward-compat: ignore any extra keys the backend includes.
  [key: string]: unknown
}

interface PublicKeyCredentialUserEntityJSON {
  id: string
  name: string
  displayName: string
}

interface PublicKeyCredentialRpEntityJSON {
  id?: string
  name: string
}

interface PublicKeyCredentialParametersJSON {
  type: string
  alg: number
}

export interface PublicKeyCredentialCreationOptionsJSON {
  challenge: string
  rp: PublicKeyCredentialRpEntityJSON
  user: PublicKeyCredentialUserEntityJSON
  pubKeyCredParams: PublicKeyCredentialParametersJSON[]
  timeout?: number
  excludeCredentials?: PublicKeyCredentialDescriptorJSON[]
  authenticatorSelection?: AuthenticatorSelectionCriteria
  attestation?: AttestationConveyancePreference
  // Forward-compat: ignore any extra keys.
  [key: string]: unknown
}

/**
 * Serialized `navigator.credentials.get()` result — the assertion the backend
 * verifies against the stored COSE public key. Posted inside the approve body.
 */
export interface SerializedAssertion {
  id: string
  rawId: string
  type: string
  response: {
    authenticatorData: string
    clientDataJSON: string
    signature: string
    userHandle: string | null
  }
  clientExtensionResults: AuthenticationExtensionsClientOutputs
}

/**
 * Serialized `navigator.credentials.create()` result — the attestation the
 * backend parses to extract credential id + COSE public key on registration.
 */
export interface SerializedAttestation {
  id: string
  rawId: string
  type: string
  response: {
    clientDataJSON: string
    attestationObject: string
    transports: string[]
  }
  clientExtensionResults: AuthenticationExtensionsClientOutputs
}

// ── Option rehydration (JSON wire → DOM dictionary) ──────────────────────────

function descriptorToDom(
  d: PublicKeyCredentialDescriptorJSON,
): PublicKeyCredentialDescriptor {
  return {
    id: base64UrlToBuffer(d.id),
    type: "public-key",
    transports: d.transports as AuthenticatorTransport[] | undefined,
  }
}

/** Rehydrate server-minted assertion options into the DOM dictionary. */
export function toRequestOptions(
  json: PublicKeyCredentialRequestOptionsJSON,
): PublicKeyCredentialRequestOptions {
  return {
    challenge: base64UrlToBuffer(json.challenge),
    timeout: json.timeout,
    rpId: json.rpId,
    userVerification: json.userVerification,
    allowCredentials: json.allowCredentials?.map(descriptorToDom),
  }
}

/** Rehydrate server-minted registration options into the DOM dictionary. */
export function toCreationOptions(
  json: PublicKeyCredentialCreationOptionsJSON,
): PublicKeyCredentialCreationOptions {
  return {
    challenge: base64UrlToBuffer(json.challenge),
    rp: { id: json.rp.id, name: json.rp.name },
    user: {
      id: base64UrlToBuffer(json.user.id),
      name: json.user.name,
      displayName: json.user.displayName,
    },
    pubKeyCredParams: json.pubKeyCredParams.map((p) => ({
      type: "public-key",
      alg: p.alg,
    })),
    timeout: json.timeout,
    excludeCredentials: json.excludeCredentials?.map(descriptorToDom),
    authenticatorSelection: json.authenticatorSelection,
    attestation: json.attestation,
  }
}

// ── Result serialization (DOM credential → JSON wire) ────────────────────────

/** Serialize a `navigator.credentials.get()` PublicKeyCredential for the wire. */
export function serializeAssertion(
  credential: PublicKeyCredential,
): SerializedAssertion {
  const response = credential.response as AuthenticatorAssertionResponse
  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: bufferToBase64Url(response.authenticatorData),
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      signature: bufferToBase64Url(response.signature),
      userHandle: response.userHandle
        ? bufferToBase64Url(response.userHandle)
        : null,
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  }
}

/** Serialize a `navigator.credentials.create()` PublicKeyCredential for the wire. */
export function serializeAttestation(
  credential: PublicKeyCredential,
): SerializedAttestation {
  const response = credential.response as AuthenticatorAttestationResponse
  const transports =
    typeof response.getTransports === "function" ? response.getTransports() : []
  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      attestationObject: bufferToBase64Url(response.attestationObject),
      transports,
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  }
}

// ── Ceremony drivers (thin wrappers over the WebAuthn API) ──────────────────

/** True iff this browser exposes the WebAuthn credentials API. */
export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    !!navigator.credentials
  )
}

/**
 * Run the assertion ceremony (`navigator.credentials.get`) against
 * server-minted options and return the serialized assertion.
 *
 * Throws a friendly Error when WebAuthn is unsupported or the user
 * cancels/no-authenticator (DOMException) — callers surface it inline.
 */
export async function runAssertionCeremony(
  options: PublicKeyCredentialRequestOptionsJSON,
): Promise<SerializedAssertion> {
  if (!isWebAuthnSupported()) {
    throw new Error("This browser does not support WebAuthn security keys.")
  }
  const credential = await navigator.credentials.get({
    publicKey: toRequestOptions(options),
  })
  if (!credential) {
    throw new Error("No assertion was returned by the authenticator.")
  }
  return serializeAssertion(credential as PublicKeyCredential)
}

/**
 * Run the registration ceremony (`navigator.credentials.create`) against
 * server-minted options and return the serialized attestation.
 */
export async function runRegistrationCeremony(
  options: PublicKeyCredentialCreationOptionsJSON,
): Promise<SerializedAttestation> {
  if (!isWebAuthnSupported()) {
    throw new Error("This browser does not support WebAuthn security keys.")
  }
  const credential = await navigator.credentials.create({
    publicKey: toCreationOptions(options),
  })
  if (!credential) {
    throw new Error("No credential was created by the authenticator.")
  }
  return serializeAttestation(credential as PublicKeyCredential)
}
