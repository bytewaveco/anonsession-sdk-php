<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Response payload returned by POST /v1/principals/resolve.
 */
final readonly class ProviderResolveResult
{
    /**
     * Creates a ProviderResolveResult value object.
     *
     * @param bool $found True when a provider_links mapping exists for (provider, provider_user_id).
     * @param ?string $principalId Canonical principal identifier (prn_...) when $found is true, otherwise null.
     * @param bool $externalIdSynced Whether external_id write-back has been recorded as synced.
     */
    public function __construct(
        public bool $found,
        public ?string $principalId,
        public bool $externalIdSynced,
    ) {
    }

    /**
     * Hydrates a ProviderResolveResult from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from POST /v1/principals/resolve.
     * @return self
     */
    public static function fromArray(array $data): self
    {
        $found = ($data['found'] ?? false) === true;
        $principalId = is_string($data['principal_id'] ?? null) && $data['principal_id'] !== ''
            ? $data['principal_id']
            : null;
        $externalIdSynced = ($data['external_id_synced'] ?? false) === true;

        return new self($found, $principalId, $externalIdSynced);
    }
}
