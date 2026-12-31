<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Response payload returned by POST /v1/claims/deferred.
 */
final readonly class DeferredClaim
{
    /**
     * Creates a DeferredClaim value object.
     *
     * @param string $ticketId Claim ticket identifier (clm_...).
     * @param string $deferredToken One-time deferred claim token (dct_...) suitable for receipt emails or SMS links.
     * @param int $expiresAt Token expiry Unix timestamp in seconds.
     */
    public function __construct(
        public string $ticketId,
        public string $deferredToken,
        public int $expiresAt,
    ) {
    }

    /**
     * Hydrates a DeferredClaim from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from POST /v1/claims/deferred.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data): self
    {
        $ticketId = $data['ticket_id'] ?? null;
        $deferredToken = $data['deferred_token'] ?? null;
        $expiresAt = $data['expires_at'] ?? null;

        if (!is_string($ticketId) || !is_string($deferredToken) || !is_int($expiresAt)) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid DeferredClaim response payload');
        }

        return new self($ticketId, $deferredToken, $expiresAt);
    }
}
