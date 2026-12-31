<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Auth0, Laravel Sanctum, Symfony Security, etc.).
 */
final readonly class AuthenticatedUser
{
    /**
     * Creates an AuthenticatedUser input object.
     *
     * @param string $provider Stable provider slug stored in provider_links (for example 'workos', 'clerk', 'auth0', 'custom').
     * @param string $userId User identifier assigned by your auth system.
     * @param ?string $externalId Optional canonical prn_... principal ID already stored on your provider's external_id field.
     * @param ?string $email Optional user email address (used for deferred claim verification when $emailVerified is true).
     * @param bool $emailVerified Whether your auth provider verified ownership of $email.
     * @param ?string $orgId Optional active organization identifier carried through on the resolved session.
     */
    public function __construct(
        public string $provider,
        public string $userId,
        public ?string $externalId = null,
        public ?string $email = null,
        public bool $emailVerified = false,
        public ?string $orgId = null,
    ) {
    }
}
