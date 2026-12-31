<?php

declare(strict_types=1);

namespace AnonSession\Tests;

use AnonSession\AnonSession;
use AnonSession\AnonSessionException;
use AnonSession\AnonSessionServer;
use AnonSession\AuthenticatedUser;
use AnonSession\HttpResponse;
use AnonSession\MergeHookEvent;
use AnonSession\PromoteHookEvent;
use AnonSession\Tests\Support\JwtTestHelper;
use AnonSession\Tests\Support\MockHttpTransport;
use AnonSession\Tests\Support\RecordedRequest;
use AnonSession\WebhookEvent;
use PHPUnit\Framework\TestCase;

final class AnonSessionServerTest extends TestCase
{
    private const BASE_URL = 'https://api.example.test';
    private const PROJECT_ID = 'prj_srv';
    private const ISSUER = 'https://api.example.test/v1/projects/prj_srv';

    public function testVerifyHeadersResolvePrecedencePrnSkipAndLinkCacheWithStaleFallback(): void
    {
        $now = 1_700_000_000.0;
        $es = JwtTestHelper::generateEs256KeyPair('kid_srv_1');
        /** @var bool $resolveShouldFail */
        $resolveShouldFail = false;

        $transport = new MockHttpTransport(
            static function (RecordedRequest $req) use ($es, &$resolveShouldFail): HttpResponse {
                if (str_contains($req->url, '/.well-known/jwks.json')) {
                    return MockHttpTransport::jsonResponse(['keys' => [$es['jwk']]]);
                }
                if (str_ends_with($req->url, '/v1/principals/resolve')) {
                    if ($resolveShouldFail) {
                        return MockHttpTransport::jsonResponse(
                            ['error' => ['code' => 'unavailable', 'message' => 'Down']],
                            503,
                        );
                    }

                    return MockHttpTransport::jsonResponse([
                        'found' => true,
                        'principal_id' => 'prn_linked_from_graph',
                        'external_id_synced' => true,
                    ]);
                }

                return new HttpResponse(404, [], '');
            },
        );

        $server = new AnonSessionServer(
            projectId: self::PROJECT_ID,
            secretKey: 'sk_test_secret',
            baseUrl: self::BASE_URL,
            httpTransport: $transport,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        $anonJwt = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_srv_1'],
            [
                'iss' => self::ISSUER,
                'sub' => 'prn_guest_42',
                'aud' => self::PROJECT_ID,
                'iat' => (int) $now - 5,
                'exp' => (int) $now + 600,
                'jti' => 'tok_1',
                'anon' => true,
                'sid' => 'rfs_1',
                'ctx' => ['utm' => 'launch'],
            ],
            $es['privateKey'],
        );

        // 1. Standalone verifyHeaders + resolve for anonymous request
        $verified = $server->verifyHeaders(['Authorization' => "Bearer {$anonJwt}"]);
        self::assertNotNull($verified);
        self::assertSame('prn_guest_42', $verified->principalId);
        self::assertSame(['utm' => 'launch'], $verified->context);

        $anonResolved = $server->resolve(['Authorization' => "Bearer {$anonJwt}"]);
        self::assertNotNull($anonResolved);
        self::assertSame('anonymous', $anonResolved->kind);
        self::assertTrue($anonResolved->isAnonymous);
        self::assertSame('prn_guest_42', $anonResolved->principalId);

        // Missing/invalid Authorization returns null
        self::assertNull($server->verifyHeaders([]));
        self::assertNull($server->verifyHeaders(['Authorization' => 'Bearer invalid.jwt.token']));

        // 2. Authenticated user with prn_ externalId takes precedence AND skips /v1/principals/resolve
        $beforeCount = count($transport->requests);
        $authPrn = $server->resolveHeaders(
            ['Authorization' => "Bearer {$anonJwt}"],
            new AuthenticatedUser(
                provider: 'workos',
                userId: 'usr_100',
                externalId: 'prn_from_external_id',
                email: 'u@example.com',
                emailVerified: true,
                orgId: 'org_9',
            ),
        );
        self::assertNotNull($authPrn);
        self::assertSame('authenticated', $authPrn->kind);
        self::assertFalse($authPrn->isAnonymous);
        self::assertTrue($authPrn->principalLinked);
        self::assertSame('prn_from_external_id', $authPrn->principalId);
        self::assertSame('org_9', $authPrn->orgId);
        self::assertCount($beforeCount, $transport->requests);

        // 3. Authenticated user without prn_ externalId calls /v1/principals/resolve, caches for 60s
        $authGraph = $server->resolve(
            [],
            new AuthenticatedUser(
                provider: 'clerk',
                userId: 'usr_200',
                externalId: 'legacy_non_prn_id',
            ),
        );
        self::assertNotNull($authGraph);
        self::assertSame('prn_linked_from_graph', $authGraph->principalId);
        self::assertTrue($authGraph->principalLinked);
        self::assertCount($beforeCount + 1, $transport->requests);

        // Second call within 60s hits link cache (no extra HTTP request)
        $now += 30.0;
        $authCached = $server->resolve([], new AuthenticatedUser(provider: 'clerk', userId: 'usr_200'));
        self::assertNotNull($authCached);
        self::assertSame('prn_linked_from_graph', $authCached->principalId);
        self::assertCount($beforeCount + 1, $transport->requests);

        // Past 60s with upstream error -> serves stale cached link cleanly
        $now += 40.0;
        $resolveShouldFail = true;
        $authStale = $server->resolve([], new AuthenticatedUser(provider: 'clerk', userId: 'usr_200'));
        self::assertNotNull($authStale);
        self::assertSame('prn_linked_from_graph', $authStale->principalId);
        self::assertCount($beforeCount + 2, $transport->requests);
    }

    public function testClaimAllFourModesCookieIsolationHooksAndReplayRecovery(): void
    {
        $now = 1_700_000_000.0;
        $claimResponse = [
            'outcome' => 'promoted',
            'principal_id' => 'prn_promoted_1',
            'merged_from_principal_id' => null,
            'provider' => 'workos',
            'provider_user_id' => 'usr_1',
            'context_json' => '{"draft":"abc"}',
            'should_write_external_id' => true,
            'idempotent_replay' => false,
        ];

        $transport = new MockHttpTransport(
            static function (RecordedRequest $req) use (&$claimResponse, $now): HttpResponse {
                if (str_ends_with($req->url, '/v1/claims/redirect')) {
                    return MockHttpTransport::jsonResponse(
                        ['ticket_id' => 'clm_red_1', 'state' => 'state_xyz', 'expires_at' => (int) $now + 600],
                        200,
                        ['Set-Cookie' => ['as_refresh=server_must_never_store; HttpOnly']],
                    );
                }
                if (str_ends_with($req->url, '/v1/claims/deferred')) {
                    return MockHttpTransport::jsonResponse([
                        'ticket_id' => 'clm_def_1',
                        'deferred_token' => 'dct_token_1',
                        'expires_at' => (int) $now + 86_400,
                    ]);
                }
                if (str_ends_with($req->url, '/v1/claims/complete')) {
                    return MockHttpTransport::jsonResponse(
                        $claimResponse,
                        200,
                        ['Set-Cookie' => ['as_refresh=; Max-Age=0; Path=/']],
                    );
                }

                return new HttpResponse(404, [], '');
            },
        );

        /** @var list<PromoteHookEvent> $promotedEvents */
        $promotedEvents = [];
        /** @var list<MergeHookEvent> $mergedEvents */
        $mergedEvents = [];

        $server = new AnonSessionServer(
            projectId: self::PROJECT_ID,
            secretKey: 'sk_test_secret',
            baseUrl: self::BASE_URL,
            onPromote: static function (PromoteHookEvent $ev) use (&$promotedEvents): void {
                $promotedEvents[] = $ev;
            },
            onMerge: static function (MergeHookEvent $ev) use (&$mergedEvents): void {
                $mergedEvents[] = $ev;
            },
            httpTransport: $transport,
            clock: static fn (): float => $now,
        );

        // Cookie isolation on startRedirectClaim: extract ONLY as_refresh into JSON body; NEVER forward Cookie header
        $redirect = $server->startRedirectClaim([
            'Cookie' => 'session_id=secret_app_cookie; as_refresh=asr_visitor_1; csrf=tok123',
        ]);
        self::assertSame('state_xyz', $redirect->state);
        self::assertNull($transport->lastRequest()->getHeader('Cookie'));
        $startRedirectBody = $transport->lastRequest()->jsonBody();
        self::assertSame(['refresh_token' => 'asr_visitor_1'], $startRedirectBody);

        // Flow A: redirect claim (promoted) — also verifies server never replays previous Set-Cookie
        $resRedirect = $server->claim(
            user: new AuthenticatedUser(provider: 'workos', userId: 'usr_1'),
            headers: ['Cookie' => 'other=do_not_forward; as_refresh=asr_visitor_1'],
            state: 'state_xyz',
        );
        self::assertSame('promoted', $resRedirect->outcome);
        self::assertSame('prn_promoted_1', $resRedirect->principalId);
        self::assertSame(['draft' => 'abc'], $resRedirect->context);
        self::assertSame('as_refresh=; Max-Age=0; Path=/', $resRedirect->clearCookieHeader);
        self::assertNull($transport->lastRequest()->getHeader('Cookie'));
        $redirectBody = $transport->lastRequest()->jsonBody();
        self::assertSame('redirect', $redirectBody['mode']);
        self::assertSame('state_xyz', $redirectBody['state']);
        self::assertSame('asr_visitor_1', $redirectBody['refresh_token']);
        self::assertCount(1, $promotedEvents);

        // Flow B: embedded claim (merged)
        $claimResponse = [
            'outcome' => 'merged',
            'principal_id' => 'prn_existing_acct',
            'merged_from_principal_id' => 'prn_guest_old',
            'provider' => 'clerk',
            'provider_user_id' => 'usr_2',
            'context_json' => '{"items":2}',
            'should_write_external_id' => false,
            'idempotent_replay' => false,
        ];
        $resEmbedded = $server->claim(
            user: new AuthenticatedUser(provider: 'clerk', userId: 'usr_2', externalId: 'prn_existing_acct'),
            headers: ['Cookie' => 'as_refresh=asr_embedded_2; secret=nope'],
        );
        self::assertSame('merged', $resEmbedded->outcome);
        self::assertSame('prn_guest_old', $resEmbedded->mergedFromPrincipalId);
        self::assertNull($transport->lastRequest()->getHeader('Cookie'));
        $embeddedBody = $transport->lastRequest()->jsonBody();
        self::assertSame('embedded', $embeddedBody['mode']);
        self::assertSame('asr_embedded_2', $embeddedBody['refresh_token']);
        self::assertTrue($embeddedBody['provider_had_external_id']);
        self::assertCount(1, $mergedEvents);
        self::assertSame('prn_guest_old', $mergedEvents[0]->fromPrincipalId);
        self::assertSame('prn_existing_acct', $mergedEvents[0]->toPrincipalId);

        // Flow C: handoff claim
        $server->claim(
            user: new AuthenticatedUser(provider: 'clerk', userId: 'usr_2'),
            claimCode: 'WXYZ-1234',
        );
        $handoffBody = $transport->lastRequest()->jsonBody();
        self::assertSame('handoff', $handoffBody['mode']);
        self::assertSame('WXYZ-1234', $handoffBody['claim_code']);

        // Flow D: deferred claim — canSendVerifiedEmail guard!
        $deferred = $server->createDeferredClaim('prn_guest_9', ttlSeconds: 86_400, expectedEmail: 'buyer@example.com');
        self::assertSame('dct_token_1', $deferred->deferredToken);

        // Unverified email MUST NOT be sent
        $server->claim(
            user: new AuthenticatedUser(
                provider: 'workos',
                userId: 'usr_3',
                email: 'buyer@example.com',
                emailVerified: false,
            ),
            deferredToken: 'dct_token_1',
        );
        $unverifiedBody = $transport->lastRequest()->jsonBody();
        self::assertSame('deferred', $unverifiedBody['mode']);
        self::assertArrayNotHasKey('verified_email', $unverifiedBody);

        // Verified email IS sent
        $server->claim(
            user: new AuthenticatedUser(
                provider: 'workos',
                userId: 'usr_3',
                email: 'buyer@example.com',
                emailVerified: true,
            ),
            deferredToken: 'dct_token_1',
            skipEmailCheck: true,
        );
        $verifiedBody = $transport->lastRequest()->jsonBody();
        self::assertSame('buyer@example.com', $verifiedBody['verified_email']);
        self::assertTrue($verifiedBody['skip_email_check']);

        // Replay recovery: hooks run on idempotent_replay === true by default
        $claimResponse['idempotent_replay'] = true;
        $mergeCountBefore = count($mergedEvents);
        $server->claim(
            user: new AuthenticatedUser(provider: 'clerk', userId: 'usr_2'),
            claimCode: 'WXYZ-1234',
        );
        self::assertCount($mergeCountBefore + 1, $mergedEvents);

        // When runHooksOnReplay is false, hooks are skipped on replay
        /** @var int $skippedHookCount */
        $skippedHookCount = 0;
        $noReplayServer = new AnonSessionServer(
            projectId: self::PROJECT_ID,
            secretKey: 'sk_test_secret',
            baseUrl: self::BASE_URL,
            onMerge: static function (MergeHookEvent $_ev) use (&$skippedHookCount): void {
                $skippedHookCount++;
            },
            runHooksOnReplay: false,
            httpTransport: $transport,
        );
        $noReplayServer->claim(
            user: new AuthenticatedUser(provider: 'clerk', userId: 'usr_2'),
            claimCode: 'WXYZ-1234',
        );
        self::assertSame(0, $skippedHookCount);
    }

    public function testManagementEndpointsAndServerWebhooks(): void
    {
        $now = 1_700_000_000;
        $transport = new MockHttpTransport(
            static function (RecordedRequest $req) use ($now): HttpResponse {
                if ($req->method === 'POST' && str_ends_with($req->url, '/v1/sessions')) {
                    return MockHttpTransport::jsonResponse(
                        [
                            'principal_id' => 'prn_srv_minted',
                            'access_token' => 'jwt_srv_minted',
                            'refresh_token' => 'asr_srv_minted',
                            'token_type' => 'Bearer',
                            'expires_in' => 900,
                            'expires_at' => $now + 900,
                            'alg' => 'ES256',
                            'deduped' => true,
                        ],
                        200,
                        ['Set-Cookie' => ['as_refresh=asr_srv_cookie; HttpOnly']],
                    );
                }
                if ($req->method === 'PATCH' && str_ends_with($req->url, '/v1/principals/prn_srv_minted/context')) {
                    return MockHttpTransport::jsonResponse([
                        'id' => 'prn_srv_minted',
                        'project_id' => self::PROJECT_ID,
                        'status' => 'active',
                        'merged_into_id' => null,
                        'context_json' => '{"tier":"pro"}',
                        'created_at' => $now - 60,
                        'last_seen_at' => $now,
                        'expires_at' => $now + 3600,
                        'claimed_at' => null,
                    ]);
                }
                if ($req->method === 'GET' && str_ends_with($req->url, '/v1/principals/prn_srv_minted')) {
                    return MockHttpTransport::jsonResponse([
                        'id' => 'prn_srv_minted',
                        'project_id' => self::PROJECT_ID,
                        'status' => 'active',
                        'merged_into_id' => null,
                        'context_json' => '{"tier":"pro"}',
                        'created_at' => $now - 60,
                        'last_seen_at' => $now,
                        'expires_at' => $now + 3600,
                        'claimed_at' => null,
                    ]);
                }
                if ($req->method === 'POST' && str_ends_with($req->url, '/v1/principals/prn_srv_minted/revoke')) {
                    return new HttpResponse(204, [], '');
                }

                return new HttpResponse(404, [], '');
            },
        );

        $server = new AnonSessionServer(
            projectId: self::PROJECT_ID,
            secretKey: 'sk_test_secret',
            baseUrl: self::BASE_URL,
            webhookSecret: 'whsec_server_123',
            httpTransport: $transport,
        );

        $minted = $server->mintSession(
            transport: AnonSession::TRANSPORT_COOKIE,
            context: ['source' => 'twitch'],
            dedupeKey: 'twitch:42',
        );
        self::assertSame('prn_srv_minted', $minted->principalId);
        self::assertTrue($minted->deduped);
        self::assertSame('as_refresh=asr_srv_cookie; HttpOnly', $minted->setCookie);

        // Next server call MUST NOT replay the Set-Cookie from mintSession
        $updated = $server->updateContext('prn_srv_minted', ['tier' => 'pro']);
        self::assertSame(['tier' => 'pro'], $updated->context);
        self::assertNull($transport->lastRequest()->getHeader('Cookie'));

        $fetched = $server->getPrincipal('prn_srv_minted');
        self::assertSame('active', $fetched->status);

        $server->revokePrincipal('prn_srv_minted');
        self::assertSame('POST', $transport->lastRequest()->method);

        // Server webhook verification & dispatch
        $body = json_encode(['principal_ids' => ['prn_exp_1']], JSON_THROW_ON_ERROR);
        $sig = hash_hmac('sha256', "{$now}.{$body}", 'whsec_server_123');
        $headers = [
            'X-AnonSession-Signature' => "t={$now},v1={$sig}",
            'X-AnonSession-Event' => AnonSession::WEBHOOK_EVENT_EXPIRED,
            'X-AnonSession-Delivery' => 'evt_srv_1',
        ];

        $verified = $server->verifyWebhook($headers, $body, nowSec: $now);
        self::assertSame(['prn_exp_1'], $verified->principalIds);

        /** @var bool $dispatched */
        $dispatched = false;
        $server->handleWebhook(
            headers: $headers,
            rawBody: $body,
            onExpired: static function (WebhookEvent $ev) use (&$dispatched): void {
                $dispatched = $ev->principalIds === ['prn_exp_1'];
            },
            nowSec: $now,
        );
        self::assertTrue($dispatched);

        // Missing webhook secret throws 500 missing_webhook_secret
        $noSecretServer = new AnonSessionServer(
            projectId: self::PROJECT_ID,
            secretKey: 'sk_test_secret',
            baseUrl: self::BASE_URL,
            httpTransport: $transport,
        );
        try {
            $noSecretServer->verifyWebhook($headers, $body, nowSec: $now);
            self::fail('Expected 500 missing_webhook_secret');
        } catch (AnonSessionException $e) {
            self::assertSame(500, $e->status);
            self::assertSame('missing_webhook_secret', $e->errorCode);
        }
    }
}
