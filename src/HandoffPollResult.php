<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Response payload returned by POST /v1/claims/handoff/poll.
 */
final readonly class HandoffPollResult
{
    /**
     * Creates a HandoffPollResult value object.
     *
     * @param 'pending'|'redeemed'|'expired' $status Current status of the PKCE handoff ticket.
     * @param ?ClaimOutcome $claim Completed ClaimOutcome once $status is 'redeemed', otherwise null.
     */
    public function __construct(
        public string $status,
        public ?ClaimOutcome $claim,
    ) {
    }

    /**
     * Hydrates a HandoffPollResult from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from POST /v1/claims/handoff/poll.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data): self
    {
        $status = $data['status'] ?? null;
        if ($status !== 'pending' && $status !== 'redeemed' && $status !== 'expired') {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid HandoffPollResult status');
        }

        $rawClaim = $data['claim'] ?? null;
        $claim = null;
        if (is_array($rawClaim)) {
            /** @var array<string, mixed> $rawClaim */
            $claim = ClaimOutcome::fromArray($rawClaim);
        }

        return new self($status, $claim);
    }
}
