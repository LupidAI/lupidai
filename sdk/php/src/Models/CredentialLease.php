<?php

declare(strict_types=1);

namespace Agentum\Models;

final class CredentialLease
{
    public function __construct(
        public readonly string $leaseId,
        public readonly string $agentId,
        public readonly string $serviceName,
        public readonly string $value,
        public readonly string $expiresAt,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            leaseId:     $data['lease_id']     ?? '',
            agentId:     $data['agent_id']     ?? '',
            serviceName: $data['service_name'] ?? '',
            value:       $data['value']        ?? '',
            expiresAt:   $data['expires_at']   ?? '',
        );
    }
}
