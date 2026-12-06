<?php

declare(strict_types=1);

namespace Agentum\Models;

final class ShadowAgent
{
    public function __construct(
        public readonly string  $shadowId,
        public readonly ?string $sourceIp,
        public readonly ?string $detectedFramework,
        public readonly ?string $endpoint,
        public readonly string  $firstSeen,
        public readonly string  $lastSeen,
        public readonly int     $requestCount,
        public readonly bool    $promoted,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            shadowId:          $data['shadow_id']          ?? '',
            sourceIp:          $data['source_ip']          ?? null,
            detectedFramework: $data['detected_framework'] ?? null,
            endpoint:          $data['endpoint']           ?? null,
            firstSeen:         $data['first_seen']         ?? '',
            lastSeen:          $data['last_seen']          ?? '',
            requestCount:      (int) ($data['request_count'] ?? 0),
            promoted:          (bool) ($data['promoted'] ?? false),
        );
    }
}
