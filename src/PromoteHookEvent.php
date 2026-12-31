<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Event payload passed to the onPromote hook when a brand-new account adopts an anonymous principal.
 */
final readonly class PromoteHookEvent
{
    /**
     * Creates a PromoteHookEvent value object.
     *
     * @param string $principalId Canonical principal identifier promoted onto the new account (prn_...).
     * @param string $provider Auth provider slug supplied during the claim.
     * @param string $userId User identifier in your auth system.
     * @param array<string, mixed> $context Server-controlled JSON context originally attached to the anonymous principal.
     * @param bool $shouldWriteExternalId True when the host app may optionally persist $principalId to the provider's external_id.
     * @param ClaimOutcome $outcome Full ClaimOutcome returned by AnonSession.
     */
    public function __construct(
        public string $principalId,
        public string $provider,
        public string $userId,
        public array $context,
        public bool $shouldWriteExternalId,
        public ClaimOutcome $outcome,
    ) {
    }
}
