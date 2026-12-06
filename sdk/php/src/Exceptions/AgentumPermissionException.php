<?php

declare(strict_types=1);

namespace Agentum\Exceptions;

class AgentumPermissionException extends AgentumException
{
    public function __construct(string $message = 'Forbidden', mixed $responseBody = null, ?\Throwable $previous = null)
    {
        parent::__construct($message, 403, $responseBody, $previous);
    }
}
