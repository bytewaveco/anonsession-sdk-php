<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Verified AnonSession webhook event returned by Webhook::verifyWebhookRequest() and Webhook::handleWebhook().
 */
final readonly class WebhookEvent
{
    /**
     * Creates a WebhookEvent value object.
     *
     * @param 'principal.promoted'|'principal.merged'|'principal.expired' $type Verified event type from X-AnonSession-Event.
     * @param ?string $deliveryId Unique delivery identifier from X-AnonSession-Delivery (evt_...), if present.
     * @param ?string $principalId Canonical promoted/surviving principal identifier (prn_...) for promoted/merged events.
     * @param ?string $mergedFromPrincipalId Guest principal identifier whose rows should be re-parented on principal.merged events.
     * @param ?string $provider Auth provider slug for promoted/merged events.
     * @param ?string $userId Upstream provider user identifier for promoted/merged events.
     * @param array<string, mixed> $context Parsed server-controlled JSON context for promoted/merged events.
     * @param bool $shouldWriteExternalId True when the host app may persist $principalId to the provider's external_id.
     * @param list<string> $principalIds Expired anonymous principal identifiers for principal.expired events.
     * @param ?ClaimOutcome $raw Underlying ClaimOutcome payload for promoted/merged events, or null for expired events.
     */
    public function __construct(
        public string $type,
        public ?string $deliveryId = null,
        public ?string $principalId = null,
        public ?string $mergedFromPrincipalId = null,
        public ?string $provider = null,
        public ?string $userId = null,
        public array $context = [],
        public bool $shouldWriteExternalId = false,
        public array $principalIds = [],
        public ?ClaimOutcome $raw = null,
    ) {
    }
}
