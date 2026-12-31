<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Top-level metadata constants for the official AnonSession PHP SDK.
 */
final class AnonSession
{
    /**
     * Current SDK package version.
     */
    public const VERSION = '0.3.4';

    /**
     * Default hosted AnonSession API base URL.
     */
    public const DEFAULT_BASE_URL = 'https://api.anonsession.com';

    /**
     * Signing algorithms accepted by AnonSession JWKS verification.
     *
     * @var list<string>
     */
    public const ALLOWED_SIGNING_ALGS = [
        'ES256',
        'ML-DSA-44',
        'ML-DSA-65',
        'RS256',
    ];

    /**
     * Bearer refresh-token transport mode.
     */
    public const TRANSPORT_BEARER = 'bearer';

    /**
     * HttpOnly cookie refresh-token transport mode.
     */
    public const TRANSPORT_COOKIE = 'cookie';

    /**
     * Claim mode for same-browser OAuth redirect flows.
     */
    public const CLAIM_MODE_REDIRECT = 'redirect';

    /**
     * Claim mode for embedded modal / same-page signup flows.
     */
    public const CLAIM_MODE_EMBEDDED = 'embedded';

    /**
     * Claim mode for cross-context PKCE handoff flows.
     */
    public const CLAIM_MODE_HANDOFF = 'handoff';

    /**
     * Claim mode for deferred email / SMS receipt links.
     */
    public const CLAIM_MODE_DEFERRED = 'deferred';

    /**
     * Webhook event emitted when a new account adopts an anonymous principal.
     */
    public const WEBHOOK_EVENT_PROMOTED = 'principal.promoted';

    /**
     * Webhook event emitted when a guest principal merges into an existing account.
     */
    public const WEBHOOK_EVENT_MERGED = 'principal.merged';

    /**
     * Webhook event emitted when unclaimed anonymous principals expire.
     */
    public const WEBHOOK_EVENT_EXPIRED = 'principal.expired';
}
