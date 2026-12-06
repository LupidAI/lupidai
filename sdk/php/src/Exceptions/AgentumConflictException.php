<?php

declare(strict_types=1);

namespace Agentum\Exceptions;

class AgentumConflictException extends AgentumException
{
    public function __construct(string $message = 'Conflict', mixed $responseBody = null, ?\Throwable $previous = null)
    {
        parent::__construct($message, 409, $responseBody, $previous);
    }
}
