<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
 */
final readonly class VerifiedSession
{
    /**
     * Session discriminator ('anonymous').
     */
    public string $kind;

    /**
     * Always true for verified anonymous sessions.
     */
    public bool $isAnonymous;

    /**
     * Creates a VerifiedSession value object.
     *
     * @param string $principalId Stable canonical principal identifier (prn_...).
     * @param array<string, mixed> $context Server-controlled immutable context object embedded in the JWT (ctx).
     * @param int $expiresAt Token expiration Unix timestamp in seconds.
     * @param AnonJwtClaims $claims Full verified anonymous JWT claims.
     */
    public function __construct(
        public string $principalId,
        public array $context,
        public int $expiresAt,
        public AnonJwtClaims $claims,
    ) {
        $this->kind = 'anonymous';
        $this->isAnonymous = true;
    }
}
