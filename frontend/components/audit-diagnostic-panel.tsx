import { Activity, RadioTower, Server, ShieldAlert, ShieldCheck } from "lucide-react"
import { cn } from "@/lib/utils"
import type { EndpointDeviceSummary } from "@/lib/types"
import { t } from "@/lib/i18n/audit.en"

// Replaces the generic "nothing here" empty-state on /devices/audit with a
// four-probe diagnostic so operators can tell which failure mode they're in
// (API broken / tenant mismatch / no devices / silent devices / stream lost)
// without leaving the page.

type SseStatus = "idle" | "live" | "error"

export interface AuditDiagnosticPanelProps {
  title: string
  description: string
  devices: EndpointDeviceSummary[] | undefined
  sseStatus: SseStatus
  recentRowCount: number
  /** True iff round-trips for recent + devices both succeeded. */
  apiHealthy: boolean
}

export function AuditDiagnosticPanel(props: AuditDiagnosticPanelProps) {
  const { title, description, devices, sseStatus, recentRowCount, apiHealthy } = props
  const chainCount = devices?.length ?? 0
  const silentChains = (devices ?? []).filter(d => (d.last_seq ?? 0) === 0).length
  const liveChains = chainCount - silentChains

  return (
    <div className="flex-1 flex items-center justify-center p-8">
      <div className="max-w-lg w-full flex flex-col gap-4">
        <div className="text-center">
          <div className="flex items-center justify-center gap-1.5 text-eyebrow uppercase tracking-[0.04em] text-muted-foreground mb-2">
            <Activity className="h-3 w-3" aria-hidden strokeWidth={1.75} />
            {t("audit.diagnostic.eyebrow")}
          </div>
          <p className="text-body font-medium text-fg-secondary">{title}</p>
          <p className="text-body text-muted-foreground max-w-md mx-auto mt-1">
            {description}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2">
          <Probe
            ok={apiHealthy}
            label="API"
            okText="reachable"
            errText="unreachable / 401"
            icon={Server}
          />
          <Probe
            ok={chainCount > 0}
            label="Chains pinned"
            okText={`${chainCount}`}
            errText="none for tenant"
            icon={ShieldCheck}
          />
          <Probe
            ok={chainCount === 0 ? apiHealthy : liveChains > 0}
            warn={chainCount > 0 && liveChains === 0}
            label="Devices active"
            okText={chainCount === 0 ? "n/a" : `${liveChains} / ${chainCount}`}
            errText={`${silentChains} silent`}
            icon={ShieldAlert}
          />
          <Probe
            ok={sseStatus === "live"}
            warn={sseStatus === "idle"}
            label="Live stream"
            okText="connected"
            errText={sseStatus === "error" ? "stream lost" : "connecting"}
            icon={RadioTower}
          />
        </div>

        <details className="rounded-md border border-border bg-card">
          <summary className="cursor-pointer px-3 py-2 text-eyebrow uppercase tracking-[0.04em] text-muted-foreground select-none">
            {t("audit.diagnostic.what_to_check")}
          </summary>
          <div className="px-3 py-2 border-t border-border space-y-2 text-meta text-muted-foreground">
            {!apiHealthy && (
              <p>
                <strong className="text-fg-secondary">{t("audit.diagnostic.api_unreachable_strong")}</strong>{" "}
                {t("audit.diagnostic.api_unreachable_1")}{" "}
                <code className="font-mono">{t("audit.diagnostic.code_operator_secret")}</code>{" "}
                {t("audit.diagnostic.api_unreachable_2")}{" "}
                <code className="font-mono">{t("audit.diagnostic.code_operator_secret_hex")}</code>{t("audit.diagnostic.api_unreachable_3")}
              </p>
            )}
            {apiHealthy && chainCount === 0 && (
              <p>
                <strong className="text-fg-secondary">{t("audit.diagnostic.no_chains_strong")}</strong>{" "}
                {t("audit.diagnostic.no_chains_1")}{" "}
                <code className="font-mono">{t("audit.diagnostic.code_tenant_id")}</code> {t("audit.diagnostic.no_chains_2")}{" "}
                <code className="font-mono">{t("audit.diagnostic.code_endpoint_audit_events")}</code>{" "}
                {t("audit.diagnostic.no_chains_3")}
              </p>
            )}
            {apiHealthy && chainCount > 0 && silentChains === chainCount && (
              <p>
                <strong className="text-fg-secondary">{t("audit.diagnostic.silent_strong")}</strong>{" "}
                {t("audit.diagnostic.silent_1")} <code className="font-mono">{t("audit.diagnostic.code_last_seq")}</code>{t("audit.diagnostic.silent_2")}{" "}
                <code className="font-mono">{t("audit.diagnostic.code_journalctl")}</code>{" "}
                {t("audit.diagnostic.silent_3")}
              </p>
            )}
            {apiHealthy &&
              chainCount > 0 &&
              silentChains < chainCount &&
              recentRowCount === 0 && (
                <p>
                  <strong className="text-fg-secondary">{t("audit.diagnostic.recent_empty_strong")}</strong>{" "}
                  {t("audit.diagnostic.recent_empty_1")}
                </p>
              )}
            {sseStatus !== "live" && (
              <p>
                <strong className="text-fg-secondary">
                  {t("audit.diagnostic.stream_strong", {
                    state: sseStatus === "error"
                      ? t("audit.diagnostic.stream_state_lost")
                      : t("audit.diagnostic.stream_state_connecting"),
                  })}
                </strong>{" "}
                {t("audit.diagnostic.stream_1")}
              </p>
            )}
          </div>
        </details>
      </div>
    </div>
  )
}

function Probe(props: {
  ok: boolean
  warn?: boolean
  label: string
  okText: string
  errText: string
  icon: React.ComponentType<{ className?: string }>
}) {
  const { ok, warn, label, okText, errText, icon: Icon } = props
  const tone = warn
    ? "bg-amber-500/8 text-amber-700 dark:text-amber-400 border-amber-500/30"
    : ok
      ? "bg-emerald-500/8 text-emerald-700 dark:text-emerald-400 border-emerald-500/30"
      : "bg-rose-500/8 text-rose-700 dark:text-rose-400 border-rose-500/30"
  return (
    <div className={cn("rounded-md border px-3 py-2", tone)}>
      <div className="flex items-center gap-1.5 text-eyebrow uppercase tracking-[0.04em]">
        <Icon className="size-3" />
        {label}
      </div>
      <div className="text-sm mt-0.5 font-medium tabular-nums">
        {ok ? okText : errText}
      </div>
    </div>
  )
}
