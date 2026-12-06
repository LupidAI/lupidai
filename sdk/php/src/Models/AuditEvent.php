<?php

declare(strict_types=1);

namespace Agentum\Models;

final class AuditEvent
{
    public function __construct(
        public readonly string  $eventId,
        public readonly string  $eventType,
        public readonly string  $ts,
        public readonly ?string $agentId,
        public readonly ?string $sessionId,
        public readonly ?string $outcome,
        public readonly float   $riskScore,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            eventId:   $data['event_id']   ?? '',
            eventType: $data['event_type'] ?? '',
            ts:        $data['ts']         ?? '',
            agentId:   $data['agent_id']   ?? null,
            sessionId: $data['session_id'] ?? null,
            outcome:   $data['outcome']    ?? null,
            riskScore: (float) ($data['risk_score'] ?? 0.0),
        );
    }
}
