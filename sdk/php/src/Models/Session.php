<?php

declare(strict_types=1);

namespace Agentum\Models;

final class Session
{
    public function __construct(
        public readonly string  $sessionId,
        public readonly string  $agentId,
        public readonly string  $jwt,
        public readonly string  $startedAt,
        public readonly ?string $endedAt,
        public readonly string  $status,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            sessionId: $data['session_id'] ?? '',
            agentId:   $data['agent_id']   ?? '',
            jwt:       $data['jwt']        ?? '',
            startedAt: $data['started_at'] ?? '',
            endedAt:   $data['ended_at']   ?? null,
            status:    $data['status']     ?? '',
        );
    }
}
