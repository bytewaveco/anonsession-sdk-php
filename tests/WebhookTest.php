<?php

declare(strict_types=1);

namespace AnonSession\Tests;

use AnonSession\AnonSession;
use AnonSession\AnonSessionException;
use AnonSession\Webhook;
use AnonSession\WebhookEvent;
use PHPUnit\Framework\TestCase;

final class WebhookTest extends TestCase
{
    private const SECRET = 'whsec_test_secret_12345';

    public function testVerifyWebhookSignatureValidAndCaseInsensitiveHex(): void
    {
        $now = 1_700_000_000;
        $body = '{"principal_ids":["prn_1"]}';
        $sig = hash_hmac('sha256', "{$now}.{$body}", self::SECRET);

        self::assertTrue(Webhook::verifyWebhookSignature(self::SECRET, "t={$now},v1={$sig}", $body, 300, $now));
        self::assertTrue(Webhook::verifyWebhookSignature(self::SECRET, "t={$now}, v1=" . strtoupper($sig), $body, 300, $now + 300));
        self::assertTrue(Webhook::verifyWebhookSignature(self::SECRET, "t={$now},v1={$sig}", $body, 300, $now - 300));
    }

    public function testVerifyWebhookSignatureRejectsReplayTamperingAndBadFormat(): void
    {
        $now = 1_700_000_000;
        $body = '{"principal_ids":["prn_1"]}';
        $sig = hash_hmac('sha256', "{$now}.{$body}", self::SECRET);

        // Outside +/- 300s replay window
        self::assertFalse(Webhook::verifyWebhookSignature(self::SECRET, "t={$now},v1={$sig}", $body, 300, $now + 301));
        self::assertFalse(Webhook::verifyWebhookSignature(self::SECRET, "t={$now},v1={$sig}", $body, 300, $now - 301));

        // Tampered body or secret
        self::assertFalse(Webhook::verifyWebhookSignature(self::SECRET, "t={$now},v1={$sig}", $body . ' ', 300, $now));
        self::assertFalse(Webhook::verifyWebhookSignature('whsec_wrong', "t={$now},v1={$sig}", $body, 300, $now));

        // Malformed headers
        self::assertFalse(Webhook::verifyWebhookSignature(self::SECRET, 'v1=' . $sig, $body, 300, $now));
        self::assertFalse(Webhook::verifyWebhookSignature(self::SECRET, "t={$now}", $body, 300, $now));
        self::assertFalse(Webhook::verifyWebhookSignature(self::SECRET, '', $body, 300, $now));
    }

    public function testHandleWebhookDispatchesPromotedMergedAndExpiredEvents(): void
    {
        $now = 1_700_000_000;
        $seen = [];

        // 1. principal.promoted
        $promotedBody = json_encode([
            'principal_id' => 'prn_new',
            'provider' => 'workos',
            'provider_user_id' => 'usr_1',
            'context_json' => '{"plan":"starter"}',
            'should_write_external_id' => true,
            'idempotent_replay' => false,
        ], JSON_THROW_ON_ERROR);
        $promotedSig = hash_hmac('sha256', "{$now}.{$promotedBody}", self::SECRET);

        $ev1 = Webhook::handleWebhook(
            headers: [
                'X-AnonSession-Signature' => "t={$now},v1={$promotedSig}",
                'X-AnonSession-Event' => AnonSession::WEBHOOK_EVENT_PROMOTED,
                'X-AnonSession-Delivery' => 'evt_1',
            ],
            rawBody: $promotedBody,
            secret: self::SECRET,
            onPromoted: static function (WebhookEvent $event) use (&$seen): void {
                $seen[] = 'promoted:' . ($event->principalId ?? '');
            },
            onEvent: static function (WebhookEvent $event) use (&$seen): void {
                $seen[] = 'all:' . $event->type;
            },
            nowSec: $now,
        );
        self::assertSame('principal.promoted', $ev1->type);
        self::assertSame('evt_1', $ev1->deliveryId);
        self::assertSame(['plan' => 'starter'], $ev1->context);
        self::assertTrue($ev1->shouldWriteExternalId);

        // 2. principal.merged
        $mergedBody = json_encode([
            'principal_id' => 'prn_existing',
            'merged_from_principal_id' => 'prn_guest',
            'provider' => 'clerk',
            'provider_user_id' => 'usr_2',
            'context_json' => '{"cart":3}',
            'should_write_external_id' => false,
            'idempotent_replay' => false,
        ], JSON_THROW_ON_ERROR);
        $mergedSig = hash_hmac('sha256', "{$now}.{$mergedBody}", self::SECRET);

        $ev2 = Webhook::handleWebhook(
            headers: [
                'x-anonsession-signature' => ["t={$now},v1={$mergedSig}"],
                'x-anonsession-event' => [AnonSession::WEBHOOK_EVENT_MERGED],
                'x-anonsession-delivery' => ['evt_2'],
            ],
            rawBody: $mergedBody,
            secret: self::SECRET,
            onMerged: static function (WebhookEvent $event) use (&$seen): void {
                $seen[] = 'merged:' . ($event->mergedFromPrincipalId ?? '') . '->' . ($event->principalId ?? '');
            },
            nowSec: $now,
        );
        self::assertSame('principal.merged', $ev2->type);
        self::assertSame('prn_guest', $ev2->mergedFromPrincipalId);
        self::assertSame('prn_existing', $ev2->principalId);

        // 3. principal.expired
        $expiredBody = json_encode([
            'principal_ids' => ['prn_old_1', 'prn_old_2'],
        ], JSON_THROW_ON_ERROR);
        $expiredSig = hash_hmac('sha256', "{$now}.{$expiredBody}", self::SECRET);

        $ev3 = Webhook::handleWebhook(
            headers: [
                'X-AnonSession-Signature' => "t={$now},v1={$expiredSig}",
                'X-AnonSession-Event' => AnonSession::WEBHOOK_EVENT_EXPIRED,
                'X-AnonSession-Delivery' => 'evt_3',
            ],
            rawBody: $expiredBody,
            secret: self::SECRET,
            onExpired: static function (WebhookEvent $event) use (&$seen): void {
                $seen[] = 'expired:' . implode(',', $event->principalIds);
            },
            nowSec: $now,
        );
        self::assertSame(['prn_old_1', 'prn_old_2'], $ev3->principalIds);

        self::assertSame([
            'promoted:prn_new',
            'all:principal.promoted',
            'merged:prn_guest->prn_existing',
            'expired:prn_old_1,prn_old_2',
        ], $seen);
    }

    public function testVerifyWebhookRequestRejectsBadSignatureAndUnknownEvent(): void
    {
        $now = 1_700_000_000;
        $body = '{}';

        try {
            Webhook::verifyWebhookRequest(
                headers: [
                    'X-AnonSession-Signature' => "t={$now},v1=deadbeef",
                    'X-AnonSession-Event' => 'principal.expired',
                ],
                rawBody: $body,
                secret: self::SECRET,
                nowSec: $now,
            );
            self::fail('Expected invalid_webhook_signature');
        } catch (AnonSessionException $e) {
            self::assertSame(401, $e->status);
            self::assertSame('invalid_webhook_signature', $e->errorCode);
        }

        $sig = hash_hmac('sha256', "{$now}.{$body}", self::SECRET);

        try {
            Webhook::verifyWebhookRequest(
                headers: [
                    'X-AnonSession-Signature' => "t={$now},v1={$sig}",
                    'X-AnonSession-Event' => 'principal.unknown',
                ],
                rawBody: $body,
                secret: self::SECRET,
                nowSec: $now,
            );
            self::fail('Expected unknown_webhook_event');
        } catch (AnonSessionException $e) {
            self::assertSame(400, $e->status);
            self::assertSame('unknown_webhook_event', $e->errorCode);
        }
    }
}
