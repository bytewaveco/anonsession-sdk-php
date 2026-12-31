<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Structured exception thrown by AnonSession HTTP clients, JWKS verification, Proof-of-Work solving, and webhooks.
 */
final class AnonSessionException extends \RuntimeException
{
    /**
     * HTTP status code associated with the error (for example 401, 403, 409, 429, 501).
     */
    public readonly int $status;

    /**
     * Machine-readable AnonSession error code (for example 'challenge_required', 'token_expired').
     */
    public readonly string $errorCode;

    /**
     * Optional upstream request identifier from X-Request-Id / Request-Id response headers.
     */
    public readonly ?string $requestId;

    /**
     * Optional Retry-After delay in seconds when provided by a 429 or 503 response.
     */
    public readonly ?int $retryAfter;

    /**
     * Creates a structured AnonSessionException.
     *
     * @param int $status HTTP status code associated with the failure.
     * @param string $errorCode Machine-readable AnonSession error code.
     * @param string $message Human-readable description of the failure.
     * @param ?string $requestId Optional upstream request identifier.
     * @param ?int $retryAfter Optional Retry-After delay in seconds.
     * @param ?\Throwable $previous Optional underlying exception cause.
     */
    public function __construct(
        int $status,
        string $errorCode,
        string $message,
        ?string $requestId = null,
        ?int $retryAfter = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $status, $previous);
        $this->status = $status;
        $this->errorCode = $errorCode;
        $this->requestId = $requestId;
        $this->retryAfter = $retryAfter;
    }
}
