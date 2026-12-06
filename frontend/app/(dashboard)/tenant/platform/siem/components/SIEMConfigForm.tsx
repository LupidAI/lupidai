"use client"

import { useState, useEffect, useMemo } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Save, Zap, Loader2 } from "lucide-react"
import { BrandIcon } from "@/components/brand/brand-icon"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"

const BACKENDS = [
  { value: "splunk_hec", label: "Splunk HEC" },
  { value: "sentinel_cef", label: "Microsoft Sentinel (CEF over syslog)" },
  { value: "sentinel_dcr", label: "Microsoft Sentinel (Logs Ingestion API / DCR)" },
  { value: "elastic_ecs", label: "Elastic / ELK (ECS)" },
  { value: "wazuh", label: "Wazuh (JSON + local_rules.xml)" },
  { value: "ocsf", label: "OCSF" },
  { value: "structured_json", label: "Structured JSON (generic webhook)" },
] as const

// Values match the backend's TriggerType serde rename ("snake_case") and the
// JSON shape stored in siem_config.enabled_triggers.
const TRIGGER_OPTIONS = [
  { value: "policy_deny", label: "Policy Deny" },
  { value: "risk_threshold", label: "Risk Threshold" },
  { value: "lifecycle", label: "Lifecycle" },
  { value: "compliance_critical", label: "Compliance-Critical" },
] as const

function parseTriggers(raw: string | undefined | null): string[] {
  if (!raw) return ["policy_deny", "risk_threshold", "lifecycle"]
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((t): t is string => typeof t === "string") : []
  } catch {
    return []
  }
}

export function SIEMConfigForm() {
  const qc = useQueryClient()

  const { data, isLoading } = useQuery({
    queryKey: ["siem-config"],
    queryFn: () => api.tenant.siem.getConfig(),
  })

  const config = data?.config ?? null

  const [backend, setBackend] = useState<string>("splunk_hec")
  const [endpointUrl, setEndpointUrl] = useState("")
  const [authToken, setAuthToken] = useState("")
  const [enabled, setEnabled] = useState(false)
  const [triggers, setTriggers] = useState<string[]>(["policy_deny", "risk_threshold", "lifecycle"])
  const [riskThreshold, setRiskThreshold] = useState(0.7)

  // Wire shape is selected exclusively by the `backend` value:
  // `structured_json` → Agentum v1 flat envelope, `elastic_ecs` → ECS
  // dotted fields. There is one source of truth at the dispatcher.

  // Sentinel DCR direct ingestion (Logs Ingestion API + DCR immutable ID +
  // AAD client_credentials). All six are required together; the dispatcher
  // skips routing to DCR unless every field is set.
  const [sentinelDceHost, setSentinelDceHost] = useState("")
  const [sentinelDcrImmutableId, setSentinelDcrImmutableId] = useState("")
  const [sentinelStreamName, setSentinelStreamName] = useState("")
  const [sentinelAadTenantId, setSentinelAadTenantId] = useState("")
  const [sentinelAadClientId, setSentinelAadClientId] = useState("")
  const [sentinelAadClientSecret, setSentinelAadClientSecret] = useState("")

  useEffect(() => {
    if (!config) return
    setBackend(config.backend ?? "splunk_hec")
    setEndpointUrl(config.endpoint_url ?? "")
    setEnabled(config.enabled ?? false)
    setTriggers(parseTriggers(config.enabled_triggers))
    setRiskThreshold(config.risk_threshold ?? 0.7)
    setSentinelDceHost(config.sentinel_dce_host ?? "")
    setSentinelDcrImmutableId(config.sentinel_dcr_immutable_id ?? "")
    setSentinelStreamName(config.sentinel_stream_name ?? "")
    setSentinelAadTenantId(config.sentinel_aad_tenant_id ?? "")
    setSentinelAadClientId(config.sentinel_aad_client_id ?? "")
    // secret never echoed back; placeholder shown via the "configured" flag
  }, [config])

  const sentinelSecretConfigured = config?.sentinel_aad_client_secret_configured ?? false
  const isSentinelDcr = backend === "sentinel_dcr"
  const isWazuh = backend === "wazuh"

  // Endpoint is required for every backend EXCEPT Sentinel DCR (which builds
  // its URL from DCE host + DCR id + stream).
  const endpointPlaceholder = useMemo(() => {
    switch (backend) {
      case "splunk_hec":
        return "https://splunk.example.com:8088/services/collector"
      case "sentinel_cef":
        return "tcp://sentinel-cef-forwarder.internal:514"
      case "sentinel_dcr":
        return "(unused — DCR endpoint built from DCE host + DCR ID + stream)"
      case "elastic_ecs":
        return "https://elastic.internal:9200/agentum-events/_doc"
      case "wazuh":
        return "https://wazuh-bridge.internal/"
      case "ocsf":
        return "https://your-ocsf-collector.example.com/events"
      default:
        return "https://your-siem.example.com/api/events"
    }
  }, [backend])

  const saveMutation = useMutation({
    mutationFn: () => {
      const dcrFields = isSentinelDcr
        ? {
            sentinel_dce_host: sentinelDceHost || undefined,
            sentinel_dcr_immutable_id: sentinelDcrImmutableId || undefined,
            sentinel_stream_name: sentinelStreamName || undefined,
            sentinel_aad_tenant_id: sentinelAadTenantId || undefined,
            sentinel_aad_client_id: sentinelAadClientId || undefined,
            sentinel_aad_client_secret: sentinelAadClientSecret || undefined,
          }
        : {}
      return api.tenant.siem.updateConfig({
        backend,
        endpoint_url: endpointUrl,
        auth_token: authToken || undefined,
        enabled,
        enabled_triggers: triggers,
        risk_threshold: riskThreshold,
        ...dcrFields,
      })
    },
    onSuccess: () => {
      toast.success("SIEM configuration saved")
      qc.invalidateQueries({ queryKey: ["siem-config"] })
      qc.invalidateQueries({ queryKey: ["siem-status"] })
      setAuthToken("")
      setSentinelAadClientSecret("")
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const testMutation = useMutation({
    mutationFn: () => api.tenant.siem.test(),
    onSuccess: (res) => {
      if (res.ok) {
        toast.success(res.message ?? `Connection OK (${res.latency_ms ?? "?"}ms)`)
      } else {
        toast.error(res.message ?? "Connection test failed")
      }
    },
    onError: (e: Error) => toast.error(e.message),
  })

  function toggleTrigger(value: string) {
    setTriggers((prev) =>
      prev.includes(value) ? prev.filter((t) => t !== value) : [...prev, value]
    )
  }

  if (isLoading) {
    return (
      <section className="border border-border bg-card">
        <header className="px-4 py-2.5 border-b border-border space-y-1">
          <Skeleton className="h-3 w-24" />
          <Skeleton className="h-3 w-64" />
        </header>
        <div className="px-4 py-4 space-y-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      </section>
    )
  }

  const saveDisabled =
    saveMutation.isPending ||
    (!isSentinelDcr && !endpointUrl) ||
    (isSentinelDcr &&
      (!sentinelDceHost ||
        !sentinelDcrImmutableId ||
        !sentinelStreamName ||
        !sentinelAadTenantId ||
        !sentinelAadClientId ||
        (!sentinelSecretConfigured && !sentinelAadClientSecret)))

  return (
    <section className="border border-border bg-card">
      <header className="px-4 py-2.5 border-b border-border">
        <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          configuration
        </div>
        <p className="text-meta text-fg-secondary mt-0.5">
          Backend, endpoint, and credentials. Changes take effect on Save; in-flight events are not retried under the old config.
        </p>
      </header>
      <div className="px-4 py-4 space-y-5">
        {/* Enable/Disable */}
        <div className="flex items-center justify-between">
          <div>
            <Label className="text-sm font-medium">Enable SIEM Integration</Label>
            <p className="text-xs text-muted-foreground mt-0.5">
              When disabled, no events are forwarded.
            </p>
          </div>
          <Switch checked={enabled} onCheckedChange={setEnabled} />
        </div>

        {/* Backend */}
        <div className="space-y-1.5">
          <Label className="text-sm">Backend</Label>
          <Select value={backend} onValueChange={(v) => v && setBackend(v)}>
            <SelectTrigger>
              <SelectValue placeholder="Select SIEM backend" />
            </SelectTrigger>
            <SelectContent>
              {BACKENDS.map((b) => (
                <SelectItem key={b.value} value={b.value}>
                  <span className="inline-flex items-center gap-2">
                    <BrandIcon name={b.value} size={14} className="shrink-0" />
                    {b.label}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {isWazuh && (
            <p className="text-xs text-muted-foreground">
              Wazuh has no native HTTP listener. Point at a file-bridge that writes JSON lines into
              <code className="mx-1 px-1 bg-muted rounded">/var/log/agentum/events.json</code>; rules in
              <code className="mx-1 px-1 bg-muted rounded">local_rules.xml</code> match
              <code className="mx-1 px-1 bg-muted rounded">agentum.category</code>. See
              docs/integrations/wazuh.md.
            </p>
          )}
        </div>

        {/* Endpoint URL — hidden for Sentinel DCR (URL is built from DCR fields) */}
        {!isSentinelDcr && (
          <div className="space-y-1.5">
            <Label className="text-sm">Endpoint URL</Label>
            <Input
              type="url"
              placeholder={endpointPlaceholder}
              value={endpointUrl}
              onChange={(e) => setEndpointUrl(e.target.value)}
            />
          </div>
        )}

        {/* Sentinel DCR fields */}
        {isSentinelDcr && (
          <div className="space-y-3 border border-border rounded p-3 bg-muted/20">
            <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
              microsoft sentinel — logs ingestion api
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label className="text-sm">DCE host</Label>
                <Input
                  placeholder="my-dce.eastus-1.ingest.monitor.azure.com"
                  value={sentinelDceHost}
                  onChange={(e) => setSentinelDceHost(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-sm">DCR immutable ID</Label>
                <Input
                  placeholder="dcr-abc123..."
                  value={sentinelDcrImmutableId}
                  onChange={(e) => setSentinelDcrImmutableId(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-sm">Stream name</Label>
                <Input
                  placeholder="Custom-AgentumEvents_CL"
                  value={sentinelStreamName}
                  onChange={(e) => setSentinelStreamName(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-sm">AAD tenant ID</Label>
                <Input
                  placeholder="00000000-0000-0000-0000-000000000000"
                  value={sentinelAadTenantId}
                  onChange={(e) => setSentinelAadTenantId(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-sm">AAD client ID</Label>
                <Input
                  placeholder="App registration application (client) ID"
                  value={sentinelAadClientId}
                  onChange={(e) => setSentinelAadClientId(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-sm">AAD client secret</Label>
                <Input
                  type="password"
                  placeholder={
                    sentinelSecretConfigured
                      ? "******** (set, enter to replace)"
                      : "Client secret value"
                  }
                  value={sentinelAadClientSecret}
                  onChange={(e) => setSentinelAadClientSecret(e.target.value)}
                />
              </div>
            </div>
            <p className="text-xs text-muted-foreground">
              All six fields are required. The dispatcher only routes to Sentinel DCR when every
              one is set; otherwise the test handler returns &quot;config not found&quot;.
            </p>
          </div>
        )}

        {/* Auth Token — used for Splunk HEC token, OCSF/JSON bearer, Wazuh HMAC bridge */}
        {!isSentinelDcr && (
          <div className="space-y-1.5">
            <Label className="text-sm">
              Auth Token{" "}
              <span className="text-muted-foreground font-normal">
                {backend === "splunk_hec"
                  ? "(Splunk HEC token)"
                  : backend === "wazuh"
                  ? "(HMAC secret — shared with bridge AGENTUM_WAZUH_HMAC)"
                  : "(bearer / API key)"}
              </span>
            </Label>
            <Input
              type="password"
              placeholder={
                config?.id && backend !== "structured_json"
                  ? "******** (set, enter to replace)"
                  : "Enter auth token"
              }
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">Token will be stored encrypted (AES-GCM, tenant-bound AAD).</p>
          </div>
        )}

        {/* Triggers */}
        <div className="space-y-2">
          <Label className="text-sm">Event Triggers</Label>
          <div className="flex flex-wrap gap-3">
            {TRIGGER_OPTIONS.map((t) => (
              <label
                key={t.value}
                className="flex items-center gap-2 cursor-pointer select-none"
              >
                <input
                  type="checkbox"
                  checked={triggers.includes(t.value)}
                  onChange={() => toggleTrigger(t.value)}
                  className="h-4 w-4 rounded border-border text-primary focus:ring-primary/50"
                />
                <span className="text-sm">{t.label}</span>
              </label>
            ))}
          </div>
        </div>

        {/* Risk Threshold */}
        <div className="space-y-1.5">
          <Label className="text-sm">
            Risk Threshold{" "}
            <span className="text-muted-foreground font-normal">
              ({riskThreshold.toFixed(2)})
            </span>
          </Label>
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={0}
              max={1}
              step={0.01}
              value={riskThreshold}
              onChange={(e) => setRiskThreshold(parseFloat(e.target.value))}
              className="flex-1 h-2 rounded-lg appearance-none cursor-pointer accent-primary bg-muted"
            />
            <Input
              type="number"
              min={0}
              max={1}
              step={0.01}
              value={riskThreshold}
              onChange={(e) => {
                const v = parseFloat(e.target.value)
                if (!isNaN(v) && v >= 0 && v <= 1) setRiskThreshold(v)
              }}
              className="w-20 text-center tabular-nums"
            />
          </div>
          <p className="text-xs text-muted-foreground">
            Events with a risk score at or above this value trigger a SIEM export.
          </p>
        </div>

        {/* Actions */}
        <div className="flex items-center gap-3 pt-2 border-t border-border">
          <Button
            onClick={() => saveMutation.mutate()}
            disabled={saveDisabled}
          >
            {saveMutation.isPending ? (
              <Loader2 className="h-4 w-4 mr-1.5 animate-spin" />
            ) : (
              <Save className="h-4 w-4 mr-1.5" />
            )}
            Save Configuration
          </Button>
          <Button
            variant="outline"
            onClick={() => testMutation.mutate()}
            disabled={testMutation.isPending || (!endpointUrl && !isSentinelDcr)}
          >
            {testMutation.isPending ? (
              <Loader2 className="h-4 w-4 mr-1.5 animate-spin" />
            ) : (
              <Zap className="h-4 w-4 mr-1.5" />
            )}
            Test Connection
          </Button>
        </div>
      </div>
    </section>
  )
}
