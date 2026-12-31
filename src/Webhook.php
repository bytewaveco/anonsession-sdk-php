<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Constant-time HMAC-SHA256 webhook signature verification and typed event dispatch.
 */
final class Webhook
{
    /**
     * Default replay-protection window in seconds (+/- 5 minutes).
     */
    public const DEFAULT_TOLERANCE_SECONDS = 300;

    /**
     * Verifies an X-AnonSession-Signature header (t=<unix>,v1=<hex>) using constant-time HMAC-SHA256.
     *
     * Applies replay-window validation (default +/- 300 seconds) and computes HMAC-SHA256 over "{$t}.{$rawBody}".
     *
     * @param string $secret Project webhook signing secret (whsec_...).
     * @param string $header Raw value of the incoming X-AnonSession-Signature HTTP header.
     * @param string $rawBody Exact raw request body string received over the wire before JSON parsing.
     * @param int $toleranceSeconds Maximum allowed timestamp drift in seconds (default: 300).
     * @param ?int $nowSec Optional Unix timestamp override in seconds (primarily for deterministic tests).
     * @return bool True when the timestamp is within tolerance and the signature matches in constant time.
     */
    public static function verifyWebhookSignature(
        string $secret,
        string $header,
        string $rawBody,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSec = null,
    ): bool {
        $now = $nowSec ?? time();
        $timestamp = null;
        $sigHex = null;

        foreach (explode(',', $header) as $part) {
            $trimmed = trim($part);
            if (str_starts_with($trimmed, 't=')) {
                $rawTs = substr($trimmed, 2);
                if (preg_match('/^-?\d+$/', $rawTs) === 1) {
                    $timestamp = (int) $rawTs;
                }
            } elseif (str_starts_with($trimmed, 'v1=')) {
                $sigHex = substr($trimmed, 3);
            }
        }

        if ($timestamp === null || $sigHex === null || $sigHex === '') {
            return false;
        }

        if (!Policy::isWebhookTimestampValid($timestamp, $now, $toleranceSeconds)) {
            return false;
        }

        $expectedHex = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $secret);

        return hash_equals($expectedHex, strtolower($sigHex));
    }

    /**
     * Verifies an incoming webhook's signature, headers, and JSON body and returns the typed WebhookEvent.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param string $rawBody Exact raw HTTP request body string received over the wire.
     * @param string $secret Project webhook signing secret (whsec_...).
     * @param int $toleranceSeconds Maximum allowed timestamp drift in seconds (default: 300).
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return WebhookEvent
     * @throws AnonSessionException With status 401 on invalid/missing signature or 400 on unknown/malformed event payload.
     */
    public static function verifyWebhookRequest(
        array $headers,
        string $rawBody,
        string $secret,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSec = null,
    ): WebhookEvent {
        $signature = AnonHttpClient::getHeaderFromMap($headers, 'x-anonsession-signature') ?? '';
        $eventType = AnonHttpClient::getHeaderFromMap($headers, 'x-anonsession-event') ?? '';
        $deliveryId = AnonHttpClient::getHeaderFromMap($headers, 'x-anonsession-delivery');

        if (!self::verifyWebhookSignature($secret, $signature, $rawBody, $toleranceSeconds, $nowSec)) {
            throw new AnonSessionException(
                401,
                'invalid_webhook_signature',
                'X-AnonSession-Signature verification failed',
            );
        }

        $trimmed = ltrim($rawBody);
        if ($trimmed === '' || $trimmed[0] !== '{') {
            throw new AnonSessionException(
                400,
                'invalid_webhook_payload',
                'Webhook body must be a valid JSON object',
            );
        }

        try {
            $parsed = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new AnonSessionException(
                400,
                'invalid_webhook_payload',
                'Webhook body is not valid JSON',
                previous: $e,
            );
        }

        if (!is_array($parsed)) {
            throw new AnonSessionException(
                400,
                'invalid_webhook_payload',
                'Webhook body must be a JSON object',
            );
        }

        if ($eventType === AnonSession::WEBHOOK_EVENT_EXPIRED) {
            $principalIds = [];
            $rawIds = $parsed['principal_ids'] ?? null;
            if (is_array($rawIds)) {
                foreach ($rawIds as $item) {
                    if (is_string($item)) {
                        $principalIds[] = $item;
                    }
                }
            }

            return new WebhookEvent(
                type: AnonSession::WEBHOOK_EVENT_EXPIRED,
                deliveryId: $deliveryId,
                principalIds: $principalIds,
            );
        }

        if (
            $eventType === AnonSession::WEBHOOK_EVENT_PROMOTED
            || $eventType === AnonSession::WEBHOOK_EVENT_MERGED
        ) {
            $principalId = $parsed['principal_id'] ?? null;
            $provider = $parsed['provider'] ?? null;
            $providerUserId = $parsed['provider_user_id'] ?? null;

            if (
                !is_string($principalId)
                || $principalId === ''
                || !is_string($provider)
                || $provider === ''
                || !is_string($providerUserId)
                || $providerUserId === ''
            ) {
                throw new AnonSessionException(
                    400,
                    'invalid_webhook_payload',
                    "Malformed {$eventType} webhook payload",
                );
            }

            $contextJson = is_string($parsed['context_json'] ?? null) ? $parsed['context_json'] : '{}';
            $mergedFrom = is_string($parsed['merged_from_principal_id'] ?? null) && $parsed['merged_from_principal_id'] !== ''
                ? $parsed['merged_from_principal_id']
                : null;
            $shouldWriteExternalId = ($parsed['should_write_external_id'] ?? false) === true;
            $idempotentReplay = ($parsed['idempotent_replay'] ?? false) === true;

            $outcomeKind = $eventType === AnonSession::WEBHOOK_EVENT_MERGED ? 'merged' : 'promoted';
            $rawOutcome = new ClaimOutcome(
                outcome: $outcomeKind,
                principalId: $principalId,
                mergedFromPrincipalId: $mergedFrom,
                provider: $provider,
                providerUserId: $providerUserId,
                contextJson: $contextJson,
                shouldWriteExternalId: $shouldWriteExternalId,
                idempotentReplay: $idempotentReplay,
            );

            if ($eventType === AnonSession::WEBHOOK_EVENT_MERGED) {
                if ($mergedFrom === null) {
                    throw new AnonSessionException(
                        400,
                        'invalid_webhook_payload',
                        'principal.merged payload missing merged_from_principal_id',
                    );
                }

                return new WebhookEvent(
                    type: AnonSession::WEBHOOK_EVENT_MERGED,
                    deliveryId: $deliveryId,
                    principalId: $principalId,
                    mergedFromPrincipalId: $mergedFrom,
                    provider: $provider,
                    userId: $providerUserId,
                    context: AnonHttpClient::parseContextJson($contextJson),
                    raw: $rawOutcome,
                );
            }

            return new WebhookEvent(
                type: AnonSession::WEBHOOK_EVENT_PROMOTED,
                deliveryId: $deliveryId,
                principalId: $principalId,
                provider: $provider,
                userId: $providerUserId,
                context: AnonHttpClient::parseContextJson($contextJson),
                shouldWriteExternalId: $shouldWriteExternalId,
                raw: $rawOutcome,
            );
        }

        $label = $eventType !== '' ? $eventType : '(missing)';

        throw new AnonSessionException(
            400,
            'unknown_webhook_event',
            "Unsupported X-AnonSession-Event header: {$label}",
        );
    }

    /**
     * Verifies an incoming webhook request and dispatches it to matching typed callbacks.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param string $rawBody Exact raw HTTP request body string received over the wire.
     * @param string $secret Project webhook signing secret (whsec_...).
     * @param ?callable(WebhookEvent): void $onPromoted Handler invoked for principal.promoted events.
     * @param ?callable(WebhookEvent): void $onMerged Handler invoked for principal.merged events.
     * @param ?callable(WebhookEvent): void $onExpired Handler invoked for principal.expired events.
     * @param ?callable(WebhookEvent): void $onEvent Catch-all handler invoked after any specific handler.
     * @param int $toleranceSeconds Maximum allowed timestamp drift in seconds (default: 300).
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return WebhookEvent Verified webhook event after handlers complete.
     * @throws AnonSessionException When signature verification fails or the payload is malformed.
     */
    public static function handleWebhook(
        array $headers,
        string $rawBody,
        string $secret,
        ?callable $onPromoted = null,
        ?callable $onMerged = null,
        ?callable $onExpired = null,
        ?callable $onEvent = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSec = null,
    ): WebhookEvent {
        $event = self::verifyWebhookRequest($headers, $rawBody, $secret, $toleranceSeconds, $nowSec);

        if ($event->type === AnonSession::WEBHOOK_EVENT_PROMOTED && $onPromoted !== null) {
            $onPromoted($event);
        } elseif ($event->type === AnonSession::WEBHOOK_EVENT_MERGED && $onMerged !== null) {
            $onMerged($event);
        } elseif ($event->type === AnonSession::WEBHOOK_EVENT_EXPIRED && $onExpired !== null) {
            $onExpired($event);
        }

        if ($onEvent !== null) {
            $onEvent($event);
        }

        return $event;
    }
}
