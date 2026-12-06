"use client"

import { PageOpener } from "@/components/page-opener"
import { SIEMConfigForm } from "./components/SIEMConfigForm"
import { DeliveryStatus } from "./components/DeliveryStatus"
import { DeadLetterQueue } from "./components/DeadLetterQueue"

export default function SIEMSettingsPage() {
  return (
    <div className="space-y-6">
      <PageOpener
        eyebrow={["platform", "event forwarding"]}
        title="SIEM forwarder"
        description="Audit events stream to a configured Splunk / Elastic / S3 sink.  Failed deliveries are spooled to the dead-letter queue and retried with exponential backoff."
      />

      <SIEMConfigForm />

      <div>
        <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground mb-3">
          Delivery metrics
        </div>
        <DeliveryStatus />
      </div>

      <DeadLetterQueue />
    </div>
  )
}
