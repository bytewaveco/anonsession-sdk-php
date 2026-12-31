<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Wire payload representing the atomic outcome of claiming an anonymous principal into an auth provider account.
 */
final readonly class ClaimOutcome
{
    /**
     * Creates a ClaimOutcome value object.
     *
     * @param 'promoted'|'merged' $outcome 'promoted' when a new account adopts the guest principal; 'merged' when linking into an existing account.
     * @param string $principalId Canonical surviving principal identifier (prn_...).
     * @param ?string $mergedFromPrincipalId Previous anonymous principal identifier when $outcome is 'merged', or null.
     * @param string $provider Auth provider slug (for example 'workos', 'clerk', 'twitch').
     * @param string $providerUserId User identifier assigned by the upstream auth provider.
     * @param string $contextJson Raw JSON string of server-controlled context attached to the claimed principal.
     * @param bool $shouldWriteExternalId True when the host backend may persist $principalId to the provider's external_id.
     * @param bool $idempotentReplay True when this response is an idempotent replay of an already-completed claim.
     */
    public function __construct(
        public string $outcome,
        public string $principalId,
        public ?string $mergedFromPrincipalId,
        public string $provider,
        public string $providerUserId,
        public string $contextJson,
        public bool $shouldWriteExternalId,
        public bool $idempotentReplay,
    ) {
    }

    /**
     * Hydrates a ClaimOutcome from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from /v1/claims/complete, /v1/claims/handoff/poll, or webhooks.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data): self
    {
        $outcome = $data['outcome'] ?? null;
        $principalId = $data['principal_id'] ?? null;
        $provider = $data['provider'] ?? null;
        $providerUserId = $data['provider_user_id'] ?? null;

        if (
            ($outcome !== 'promoted' && $outcome !== 'merged')
            || !is_string($principalId)
            || !is_string($provider)
            || !is_string($providerUserId)
        ) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid ClaimOutcome response payload');
        }

        $mergedFrom = is_string($data['merged_from_principal_id'] ?? null) && $data['merged_from_principal_id'] !== ''
            ? $data['merged_from_principal_id']
            : null;
        $contextJson = is_string($data['context_json'] ?? null) ? $data['context_json'] : '{}';
        $shouldWriteExternalId = ($data['should_write_external_id'] ?? false) === true;
        $idempotentReplay = ($data['idempotent_replay'] ?? false) === true;

        return new self(
            outcome: $outcome,
            principalId: $principalId,
            mergedFromPrincipalId: $mergedFrom,
            provider: $provider,
            providerUserId: $providerUserId,
            contextJson: $contextJson,
            shouldWriteExternalId: $shouldWriteExternalId,
            idempotentReplay: $idempotentReplay,
        );
    }
}
