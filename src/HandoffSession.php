<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Active PKCE cross-context handoff returned by AnonSessionClient::startHandoff().
 */
final readonly class HandoffSession
{
    /**
     * Creates a HandoffSession value object.
     *
     * @param string $handoffId Handoff ticket identifier (clm_...) passed to POST /v1/claims/handoff/poll.
     * @param string $claimCode Human-enterable claim code (XXXX-YYYY) for browser confirmation.
     * @param string $handoffSecret High-entropy client-side PKCE secret retained locally for polling.
     * @param int $expiresAt Handoff expiry Unix timestamp in seconds.
     */
    public function __construct(
        public string $handoffId,
        public string $claimCode,
        public string $handoffSecret,
        public int $expiresAt,
    ) {
    }
}
