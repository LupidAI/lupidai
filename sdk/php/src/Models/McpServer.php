<?php

declare(strict_types=1);

namespace Agentum\Models;

final class McpServer
{
    public function __construct(
        public readonly string  $serverId,
        public readonly string  $name,
        public readonly string  $url,
        public readonly string  $status,
        public readonly ?string $registeredAt,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            serverId:     $data['server_id']     ?? '',
            name:         $data['name']          ?? '',
            url:          $data['url']           ?? '',
            status:       $data['status']        ?? '',
            registeredAt: $data['registered_at'] ?? null,
        );
    }
}
