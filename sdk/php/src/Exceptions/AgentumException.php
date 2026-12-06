<?php

declare(strict_types=1);

namespace Agentum\Exceptions;

use RuntimeException;

/**
 * Base exception for all Agentum SDK errors.
 */
class AgentumException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $statusCode = 0,
        public readonly mixed $responseBody = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $statusCode, $previous);
    }
}
