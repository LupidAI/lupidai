<?php

declare(strict_types=1);

namespace Agentum\Exceptions;

class AgentumAuthException extends AgentumException
{
    public function __construct(string $message = 'Unauthorized', mixed $responseBody = null, ?\Throwable $previous = null)
    {
        parent::__construct($message, 401, $responseBody, $previous);
    }
}
