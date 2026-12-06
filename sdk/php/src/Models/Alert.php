<?php

declare(strict_types=1);

namespace Agentum\Models;

final class Alert
{
    public function __construct(
        public readonly string  $alertId,
        public readonly ?string $agentId,
        public readonly string  $alertType,
        public readonly string  $severity,
        public readonly string  $title,
        public readonly bool    $acked,
        public readonly ?string $ackedBy,
        public readonly string  $ts,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            alertId:   $data['alert_id']   ?? '',
            agentId:   $data['agent_id']   ?? null,
            alertType: $data['alert_type'] ?? '',
            severity:  $data['severity']   ?? '',
            title:     $data['title']      ?? '',
            acked:     (bool) ($data['acked'] ?? false),
            ackedBy:   $data['acked_by']   ?? null,
            ts:        $data['ts']         ?? '',
        );
    }
}
