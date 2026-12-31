<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Unified session returned by AnonSessionServer::resolve() and AnonSessionServer::resolveHeaders().
 */
final readonly class ResolveResult
{
    /**
     * Creates a ResolveResult value object.
     *
     * @param 'authenticated'|'anonymous' $kind Resolved session kind.
     * @param string $principalId Canonical surviving principal ID (prn_... when anonymous or linked, or provider user ID when unlinked).
     * @param bool $isAnonymous True when $kind is 'anonymous'; false when $kind is 'authenticated'.
     * @param bool $principalLinked True when an authenticated session resolved to a linked AnonSession prn_... principal.
     * @param ?string $provider Provider slug for authenticated sessions, or null for anonymous sessions.
     * @param ?string $userId Upstream user ID for authenticated sessions, or null for anonymous sessions.
     * @param ?string $orgId Active organization ID for authenticated sessions, if supplied.
     * @param ?string $email User email address for authenticated sessions, if supplied.
     * @param array<string, mixed> $context JWT context object for anonymous sessions (empty array for authenticated sessions).
     * @param ?int $expiresAt Token expiration Unix timestamp in seconds for anonymous sessions, or null.
     * @param ?AnonJwtClaims $claims Verified JWT claims for anonymous sessions, or null.
     * @param ?VerifiedSession $verifiedSession Underlying VerifiedSession for anonymous sessions, or null.
     */
    public function __construct(
        public string $kind,
        public string $principalId,
        public bool $isAnonymous,
        public bool $principalLinked = false,
        public ?string $provider = null,
        public ?string $userId = null,
        public ?string $orgId = null,
        public ?string $email = null,
        public array $context = [],
        public ?int $expiresAt = null,
        public ?AnonJwtClaims $claims = null,
        public ?VerifiedSession $verifiedSession = null,
    ) {
    }

    /**
     * Constructs an anonymous ResolveResult from a VerifiedSession.
     *
     * @param VerifiedSession $session Locally verified anonymous session.
     * @return self
     */
    public static function anonymous(VerifiedSession $session): self
    {
        return new self(
            kind: 'anonymous',
            principalId: $session->principalId,
            isAnonymous: true,
            principalLinked: false,
            context: $session->context,
            expiresAt: $session->expiresAt,
            claims: $session->claims,
            verifiedSession: $session,
        );
    }

    /**
     * Constructs an authenticated ResolveResult paired with its canonical principal ID.
     *
     * @param string $principalId Canonical surviving principal ID.
     * @param bool $principalLinked True when resolved to an AnonSession prn_... identifier.
     * @param AuthenticatedUser $user Upstream authenticated user details.
     * @return self
     */
    public static function authenticated(
        string $principalId,
        bool $principalLinked,
        AuthenticatedUser $user,
    ): self {
        return new self(
            kind: 'authenticated',
            principalId: $principalId,
            isAnonymous: false,
            principalLinked: $principalLinked,
            provider: $user->provider,
            userId: $user->userId,
            orgId: $user->orgId,
            email: $user->email,
        );
    }
}
