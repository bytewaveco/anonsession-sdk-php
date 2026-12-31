<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Event payload passed to the onMerge hook when a guest principal merges into an existing account.
 */
final readonly class MergeHookEvent
{
    /**
     * Creates a MergeHookEvent value object.
     *
     * @param string $fromPrincipalId Anonymous principal identifier whose rows should be re-parented (prn_...).
     * @param string $toPrincipalId Existing account's canonical surviving principal identifier (prn_...).
     * @param string $provider Auth provider slug supplied during the claim.
     * @param string $userId User identifier in your auth system.
     * @param array<string, mixed> $context Server-controlled JSON context originally attached to the merged anonymous principal.
     * @param ClaimOutcome $outcome Full ClaimOutcome returned by AnonSession.
     */
    public function __construct(
        public string $fromPrincipalId,
        public string $toPrincipalId,
        public string $provider,
        public string $userId,
        public array $context,
        public ClaimOutcome $outcome,
    ) {
    }
}
