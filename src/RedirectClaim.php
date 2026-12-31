<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Response payload returned by POST /v1/claims/redirect.
 */
final readonly class RedirectClaim
{
    /**
     * Creates a RedirectClaim value object.
     *
     * @param string $ticketId Claim ticket identifier (clm_...).
     * @param string $state Opaque OAuth state parameter bound to the caller's anonymous refresh session.
     * @param int $expiresAt Ticket expiry Unix timestamp in seconds.
     */
    public function __construct(
        public string $ticketId,
        public string $state,
        public int $expiresAt,
    ) {
    }

    /**
     * Hydrates a RedirectClaim from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from POST /v1/claims/redirect.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data): self
    {
        $ticketId = $data['ticket_id'] ?? null;
        $state = $data['state'] ?? null;
        $expiresAt = $data['expires_at'] ?? null;

        if (!is_string($ticketId) || !is_string($state) || !is_int($expiresAt)) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid RedirectClaim response payload');
        }

        return new self($ticketId, $state, $expiresAt);
    }
}
