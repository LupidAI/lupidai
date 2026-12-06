<?php

declare(strict_types=1);

namespace Agentum\Models;

final class Agent
{
    public function __construct(
        public readonly string $agentId,
        public readonly string $name,
        public readonly string $ownerEmail,
        public readonly string $purpose,
        public readonly string $framework,
        public readonly string $status,
        public readonly string $trustLevel,
        public readonly array  $declaredTools,
        public readonly array  $dataClasses,
        public readonly ?string $ownerTeam,
        public readonly string  $createdAt,
        public readonly string  $updatedAt,
        public readonly ?string $lastActive,
    ) {}

    public static function fromArray(array $data): self
    {
        return new self(
            agentId:      $data['agent_id']       ?? '',
            name:         $data['name']            ?? '',
            ownerEmail:   $data['owner_email']     ?? '',
            purpose:      $data['purpose']         ?? '',
            framework:    $data['framework']       ?? '',
            status:       $data['status']          ?? '',
            trustLevel:   $data['trust_level']     ?? 'medium',
            declaredTools:$data['declared_tools']  ?? [],
            dataClasses:  $data['data_classes']    ?? [],
            ownerTeam:    $data['owner_team']      ?? null,
            createdAt:    $data['created_at']      ?? '',
            updatedAt:    $data['updated_at']      ?? '',
            lastActive:   $data['last_active']     ?? null,
        );
    }
}
