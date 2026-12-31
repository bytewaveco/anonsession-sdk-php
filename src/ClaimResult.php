<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Normalized result returned by AnonSessionServer::claim().
 */
final readonly class ClaimResult
{
    /**
     * Creates a ClaimResult value object.
     *
     * @param 'promoted'|'merged' $outcome 'promoted' when a brand-new account adopts the guest principal; 'merged' when linking into an existing account.
     * @param string $principalId Canonical surviving principal identifier (prn_...).
     * @param ?string $mergedFromPrincipalId Guest principal identifier whose rows should be re-parented on merge, or null.
     * @param string $provider Auth provider slug.
     * @param string $userId User identifier in your auth system.
     * @param array<string, mixed> $context Parsed server-controlled JSON context originally attached to the claimed principal.
     * @param bool $shouldWriteExternalId True when the host app may persist $principalId to the provider's external_id.
     * @param bool $idempotentReplay True when this response is an idempotent replay of an already-completed claim.
     * @param ?string $clearCookieHeader Set-Cookie header clearing as_refresh on browser redirect/embedded claims, or null.
     * @param ClaimOutcome $raw Underlying API ClaimOutcome payload.
     */
    public function __construct(
        public string $outcome,
        public string $principalId,
        public ?string $mergedFromPrincipalId,
        public string $provider,
        public string $userId,
        public array $context,
        public bool $shouldWriteExternalId,
        public bool $idempotentReplay,
        public ?string $clearCookieHeader,
        public ClaimOutcome $raw,
    ) {
    }
}
