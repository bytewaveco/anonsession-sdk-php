<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Server-side principal record returned by GET /v1/principals/:id and PATCH /v1/principals/:id/context.
 */
final readonly class Principal
{
    /**
     * Creates a Principal value object.
     *
     * @param string $id Canonical principal identifier (prn_...).
     * @param string $projectId Owning project identifier (prj_...).
     * @param string $status Lifecycle status ('active', 'claimed', 'merged', 'expired', or 'revoked').
     * @param ?string $mergedIntoId Target canonical principal identifier if status is 'merged', otherwise null.
     * @param string $contextJson Raw JSON string of server-controlled context.
     * @param array<string, mixed> $context Parsed server-controlled JSON context object.
     * @param int $createdAt Creation Unix timestamp in seconds.
     * @param int $lastSeenAt Last-seen Unix timestamp in seconds.
     * @param int $expiresAt Expiry Unix timestamp in seconds for unclaimed anonymous principals.
     * @param ?int $claimedAt Claim Unix timestamp in seconds, or null if unclaimed.
     */
    public function __construct(
        public string $id,
        public string $projectId,
        public string $status,
        public ?string $mergedIntoId,
        public string $contextJson,
        public array $context,
        public int $createdAt,
        public int $lastSeenAt,
        public int $expiresAt,
        public ?int $claimedAt,
    ) {
    }

    /**
     * Hydrates a Principal from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from the principals API.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data): self
    {
        $id = $data['id'] ?? null;
        $projectId = $data['project_id'] ?? null;
        $status = $data['status'] ?? null;
        $createdAt = $data['created_at'] ?? null;
        $lastSeenAt = $data['last_seen_at'] ?? null;
        $expiresAt = $data['expires_at'] ?? null;

        if (
            !is_string($id)
            || !is_string($projectId)
            || !is_string($status)
            || !is_int($createdAt)
            || !is_int($lastSeenAt)
            || !is_int($expiresAt)
        ) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid Principal response payload');
        }

        $mergedIntoId = is_string($data['merged_into_id'] ?? null) ? $data['merged_into_id'] : null;
        $contextJson = is_string($data['context_json'] ?? null) ? $data['context_json'] : '{}';
        $claimedAt = is_int($data['claimed_at'] ?? null) ? $data['claimed_at'] : null;

        return new self(
            id: $id,
            projectId: $projectId,
            status: $status,
            mergedIntoId: $mergedIntoId,
            contextJson: $contextJson,
            context: AnonHttpClient::parseContextJson($contextJson),
            createdAt: $createdAt,
            lastSeenAt: $lastSeenAt,
            expiresAt: $expiresAt,
            claimedAt: $claimedAt,
        );
    }
}
