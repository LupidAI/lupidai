<?php

declare(strict_types=1);

namespace Agentum\Exceptions;

class AgentumNotFoundException extends AgentumException
{
    public function __construct(string $resource, mixed $responseBody = null, ?\Throwable $previous = null)
    {
        parent::__construct("Resource not found: {$resource}", 404, $responseBody, $previous);
    }
}
