<?php

declare(strict_types=1);

namespace AnonSession\Tests;

use AnonSession\AnonSession;
use AnonSession\AnonSessionClient;
use AnonSession\AnonSessionException;
use AnonSession\HttpResponse;
use AnonSession\MemoryTokenStorage;
use AnonSession\Pow;
use AnonSession\Tests\Support\MockHttpTransport;
use AnonSession\Tests\Support\RecordedRequest;
use PHPUnit\Framework\TestCase;

final class AnonSessionClientTest extends TestCase
{
    public function testEnsureSessionAutoPowAndTurnstileAndMintEndpoint(): void
    {
        $now = 1_700_000_000;
        $storage = new MemoryTokenStorage();

        // 1. autoPow flow on 403 challenge_required
        $powTransport = new MockHttpTransport(
            static function (RecordedRequest $req) use ($now): HttpResponse {
                if (str_ends_with($req->url, '/v1/challenges/pow')) {
                    return MockHttpTransport::jsonResponse([
                        'challenge' => 'chg_test_1',
                        'difficulty' => 8,
                        'algorithm' => 'sha256-leading-zero-bits',
                        'expires_at' => $now + 120,
                    ]);
                }

                $body = $req->jsonBody();
                if (!isset($body['pow_nonce'])) {
                    return MockHttpTransport::jsonResponse(
                        ['error' => ['code' => 'challenge_required', 'message' => 'Solve PoW']],
                        403,
                        ['X-Request-Id' => ['req_pow_1']],
                    );
                }

                $nonce = is_string($body['pow_nonce']) ? $body['pow_nonce'] : '';
                $challenge = is_string($body['pow_challenge'] ?? null) ? $body['pow_challenge'] : '';
                $bits = Pow::countLeadingZeroBits(hash('sha256', "{$challenge}:{$nonce}", true));
                self::assertGreaterThanOrEqual(8, $bits);

                return MockHttpTransport::jsonResponse([
                    'principal_id' => 'prn_pow_user',
                    'access_token' => 'jwt_pow_1',
                    'refresh_token' => 'asr_pow_1',
                    'token_type' => 'Bearer',
                    'expires_in' => 900,
                    'expires_at' => $now + 900,
                    'alg' => 'ES256',
                    'deduped' => false,
                ]);
            },
        );

        $client = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            storage: $storage,
            httpTransport: $powTransport,
            clock: static fn (): int => $now,
        );

        $sess = $client->ensureSession();
        self::assertSame('prn_pow_user', $sess->principalId);
        self::assertSame('jwt_pow_1', $sess->accessToken);
        self::assertSame('asr_pow_1', $storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));
        self::assertCount(3, $powTransport->requests);

        // Cached within leeway -> zero extra requests
        self::assertSame('jwt_pow_1', $client->getAccessToken());
        self::assertCount(3, $powTransport->requests);

        // 2. Turnstile token disables autoPow retry
        $turnstileTransport = new MockHttpTransport(
            static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse(
                ['error' => ['code' => 'challenge_required', 'message' => 'Bad turnstile']],
                403,
            ),
        );
        $turnstileClient = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            getTurnstileToken: static fn (): string => 'cf_turnstile_tok',
            httpTransport: $turnstileTransport,
            clock: static fn (): int => $now,
        );
        try {
            $turnstileClient->ensureSession();
            self::fail('Expected 403 challenge_required without autoPow retry');
        } catch (AnonSessionException $e) {
            self::assertSame(403, $e->status);
            self::assertSame('challenge_required', $e->errorCode);
        }
        self::assertCount(1, $turnstileTransport->requests);
        self::assertSame('cf_turnstile_tok', $turnstileTransport->requests[0]->jsonBody()['turnstile_token']);

        // 3. mintEndpoint sends POST without Authorization: Bearer pk_...
        $proxyTransport = new MockHttpTransport(
            static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse([
                'principal_id' => 'prn_proxy',
                'access_token' => 'jwt_proxy',
                'refresh_token' => 'asr_proxy',
                'token_type' => 'Bearer',
                'expires_in' => 900,
                'expires_at' => $now + 900,
                'alg' => 'ES256',
                'deduped' => false,
            ]),
        );
        $proxyClient = new AnonSessionClient(
            publishableKey: 'pk_test',
            mintEndpoint: 'https://app.example.test/api/anon/mint',
            httpTransport: $proxyTransport,
            clock: static fn (): int => $now,
        );
        self::assertSame('prn_proxy', $proxyClient->ensureSession()->principalId);
        self::assertSame('https://app.example.test/api/anon/mint', $proxyTransport->requests[0]->url);
        self::assertNull($proxyTransport->requests[0]->getHeader('Authorization'));
    }

    public function testRefreshPreservesIdentityOnTransientErrorsAndFallsBackOnlyOnDefinitive401(): void
    {
        $now = 1_700_000_000;
        $storage = new MemoryTokenStorage();
        $storage->setItem(AnonSessionClient::DEFAULT_STORAGE_KEY, 'asr_existing');

        $nextResponse = static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse(
            ['error' => ['code' => 'rate_limited', 'message' => 'Slow down']],
            429,
            ['X-Request-Id' => ['req_429'], 'Retry-After' => ['12']],
        );

        $transport = new MockHttpTransport(
            static function (RecordedRequest $req) use (&$nextResponse): HttpResponse {
                return $nextResponse($req);
            },
        );

        $client = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            storage: $storage,
            httpTransport: $transport,
            clock: static fn (): int => $now,
        );

        // 429 must NOT clear stored refresh token or mint a replacement identity
        try {
            $client->ensureSession();
            self::fail('Expected 429 rate_limited');
        } catch (AnonSessionException $e) {
            self::assertSame(429, $e->status);
            self::assertSame('rate_limited', $e->errorCode);
            self::assertSame('req_429', $e->requestId);
            self::assertSame(12, $e->retryAfter);
        }
        self::assertSame('asr_existing', $storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));
        self::assertCount(1, $transport->requests);

        // 503 network/server outage must NOT replace identity either
        $nextResponse = static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse(
            ['error' => ['code' => 'internal_error', 'message' => 'Unavailable']],
            503,
        );
        try {
            $client->ensureSession();
            self::fail('Expected 503');
        } catch (AnonSessionException $e) {
            self::assertSame(503, $e->status);
        }
        self::assertSame('asr_existing', $storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));

        // Definitive 401 refresh_token_expired clears old token and falls through to mint
        $nextResponse = static function (RecordedRequest $req) use ($now): HttpResponse {
            if (str_ends_with($req->url, '/v1/sessions/refresh')) {
                return MockHttpTransport::jsonResponse(
                    ['error' => ['code' => 'refresh_token_expired', 'message' => 'Expired']],
                    401,
                );
            }

            return MockHttpTransport::jsonResponse([
                'principal_id' => 'prn_replacement',
                'access_token' => 'jwt_replacement',
                'refresh_token' => 'asr_replacement',
                'token_type' => 'Bearer',
                'expires_in' => 900,
                'expires_at' => $now + 900,
                'alg' => 'ES256',
                'deduped' => false,
            ]);
        };

        $sess = $client->ensureSession();
        self::assertSame('prn_replacement', $sess->principalId);
        self::assertSame('asr_replacement', $storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));
    }

    public function testCookieTransportIsolationAndPersistence(): void
    {
        $now = 1_700_000_000;

        // Cookie client 1 stores its own Set-Cookie and replays it on refresh
        $transport1 = new MockHttpTransport(
            static function (RecordedRequest $req) use (&$now): HttpResponse {
                if (str_ends_with($req->url, '/v1/sessions/refresh')) {
                    if ($req->getHeader('Cookie') === null) {
                        return MockHttpTransport::jsonResponse(
                            ['error' => ['code' => 'missing_refresh_token', 'message' => 'No cookie']],
                            401,
                        );
                    }

                    return MockHttpTransport::jsonResponse(
                        [
                            'principal_id' => 'prn_cookie_1',
                            'access_token' => 'jwt_cookie_refreshed',
                            'token_type' => 'Bearer',
                            'expires_in' => 900,
                            'expires_at' => $now + 900,
                            'alg' => 'ES256',
                        ],
                        200,
                        ['Set-Cookie' => ['as_refresh=asr_cookie_v2; HttpOnly; Secure; Path=/']],
                    );
                }

                return MockHttpTransport::jsonResponse(
                    [
                        'principal_id' => 'prn_cookie_1',
                        'access_token' => 'jwt_cookie_v1',
                        'token_type' => 'Bearer',
                        'expires_in' => 900,
                        'expires_at' => $now + 900,
                        'alg' => 'ES256',
                        'deduped' => false,
                    ],
                    200,
                    ['Set-Cookie' => ['as_refresh=asr_cookie_v1; HttpOnly; Secure; Path=/']],
                );
            },
        );

        $cookieClient = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            transport: AnonSession::TRANSPORT_COOKIE,
            httpTransport: $transport1,
            clock: static function () use (&$now): int {
                return $now;
            },
        );

        $first = $cookieClient->ensureSession();
        self::assertSame('prn_cookie_1', $first->principalId);

        // Advance time to trigger refresh -> sends Cookie: as_refresh=asr_cookie_v1
        $now += 880;
        $refreshed = $cookieClient->ensureSession();
        self::assertSame('jwt_cookie_refreshed', $refreshed->accessToken);
        self::assertSame('as_refresh=asr_cookie_v1', $transport1->lastRequest()->getHeader('Cookie'));

        // Next refresh sends rotated cookie v2
        $now += 880;
        $cookieClient->ensureSession();
        self::assertSame('as_refresh=asr_cookie_v2', $transport1->lastRequest()->getHeader('Cookie'));

        // Reset clears in-memory cookie jar
        $cookieClient->reset();
        $cookieClient->ensureSession();
        // First call after reset is refresh with NO Cookie header -> 401 -> mint
        self::assertNull($transport1->requests[count($transport1->requests) - 2]->getHeader('Cookie'));

        // Bearer client NEVER persists Set-Cookie headers
        $bearerTransport = new MockHttpTransport(
            static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse(
                [
                    'principal_id' => 'prn_bearer',
                    'access_token' => 'jwt_bearer',
                    'refresh_token' => 'asr_bearer',
                    'token_type' => 'Bearer',
                    'expires_in' => 900,
                    'expires_at' => $now + 900,
                    'alg' => 'ES256',
                    'deduped' => false,
                ],
                200,
                ['Set-Cookie' => ['as_refresh=should_not_persist; HttpOnly']],
            ),
        );
        $bearerClient = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            transport: AnonSession::TRANSPORT_BEARER,
            httpTransport: $bearerTransport,
            clock: static function () use (&$now): int {
                return $now;
            },
        );
        $bearerClient->ensureSession();
        $bearerClient->refresh();
        self::assertNull($bearerTransport->lastRequest()->getHeader('Cookie'));
    }

    public function testHydrateClearsStaleRefreshTokenAndGenerationGuardsResetAndRevoke(): void
    {
        $now = 1_700_000_000;
        $storage = new MemoryTokenStorage();
        /** @var ?AnonSessionClient $clientRef */
        $clientRef = null;

        $transport = new MockHttpTransport(
            static function (RecordedRequest $req) use (&$clientRef, $now): HttpResponse {
                if (str_ends_with($req->url, '/v1/sessions/revoke')) {
                    return new HttpResponse(204, [], '');
                }

                // Simulate a reset() firing mid-flight during /v1/sessions
                if ($clientRef instanceof AnonSessionClient && str_ends_with($req->url, '/v1/sessions')) {
                    $clientRef->reset();
                }

                return MockHttpTransport::jsonResponse([
                    'principal_id' => 'prn_stale_inflight',
                    'access_token' => 'jwt_stale',
                    'refresh_token' => 'asr_stale',
                    'token_type' => 'Bearer',
                    'expires_in' => 900,
                    'expires_at' => $now + 900,
                    'alg' => 'ES256',
                    'deduped' => false,
                ]);
            },
        );

        $client = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            storage: $storage,
            httpTransport: $transport,
            clock: static fn (): int => $now,
        );
        $clientRef = $client;

        // Mid-flight reset increments generation so stale mint response must NOT overwrite client state or storage
        $client->ensureSession();
        self::assertNull($client->getPrincipalId());
        self::assertNull($storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));

        // Hydrate principal A with refresh token, then switch to principal B without replacement refresh token
        $client->hydrate('prn_A', 'jwt_A', $now + 900, 'asr_A');
        self::assertSame('asr_A', $storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));

        $client->hydrate('prn_B', 'jwt_B', $now + 900, null);
        self::assertSame('prn_B', $client->getPrincipalId());
        self::assertNull($storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));

        // Revoke clears local credentials
        $client->hydrate('prn_C', 'jwt_C', $now + 900, 'asr_C');
        $client->revoke();
        self::assertNull($client->getPrincipalId());
        self::assertNull($storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));
    }

    public function testPkceHandoffPollTerminalClaimedStateAndStaleHandoffGuard(): void
    {
        $now = 1_700_000_000;
        $storage = new MemoryTokenStorage();
        /** @var string $pollStatus */
        $pollStatus = 'pending';

        $transport = new MockHttpTransport(
            static function (RecordedRequest $req) use (&$pollStatus, $now): HttpResponse {
                if (str_ends_with($req->url, '/v1/sessions')) {
                    return MockHttpTransport::jsonResponse([
                        'principal_id' => 'prn_guest_1',
                        'access_token' => 'jwt_guest_1',
                        'refresh_token' => 'asr_guest_1',
                        'token_type' => 'Bearer',
                        'expires_in' => 900,
                        'expires_at' => $now + 900,
                        'alg' => 'ES256',
                        'deduped' => false,
                    ]);
                }
                if (str_ends_with($req->url, '/v1/claims/handoff')) {
                    return MockHttpTransport::jsonResponse([
                        'handoff_id' => 'clm_handoff_1',
                        'claim_code' => 'ABCD-EFGH',
                        'expires_at' => $now + 300,
                    ]);
                }
                if (str_ends_with($req->url, '/v1/claims/handoff/poll')) {
                    if ($pollStatus === 'pending') {
                        return MockHttpTransport::jsonResponse([
                            'status' => 'pending',
                            'claim' => null,
                        ]);
                    }

                    return MockHttpTransport::jsonResponse([
                        'status' => 'redeemed',
                        'claim' => [
                            'outcome' => 'merged',
                            'principal_id' => 'prn_canonical_user',
                            'merged_from_principal_id' => 'prn_guest_1',
                            'provider' => 'workos',
                            'provider_user_id' => 'usr_1',
                            'context_json' => '{}',
                            'should_write_external_id' => false,
                            'idempotent_replay' => false,
                        ],
                    ]);
                }

                return new HttpResponse(404, [], '');
            },
        );

        $client = new AnonSessionClient(
            publishableKey: 'pk_test',
            baseUrl: 'https://api.example.test',
            storage: $storage,
            httpTransport: $transport,
            clock: static fn (): int => $now,
        );

        $handoff = $client->startHandoff();
        self::assertSame('clm_handoff_1', $handoff->handoffId);
        self::assertSame('ABCD-EFGH', $handoff->claimCode);
        self::assertSame(64, strlen($handoff->handoffSecret));

        // Verify PKCE SHA-256 hex code_challenge sent on POST /v1/claims/handoff
        $handoffBody = $transport->lastRequest()->jsonBody();
        self::assertSame(hash('sha256', $handoff->handoffSecret), $handoffBody['code_challenge']);
        self::assertSame('asr_guest_1', $handoffBody['refresh_token']);

        // Pending poll keeps session active
        $pending = $client->pollHandoff($handoff);
        self::assertSame('pending', $pending->status);
        self::assertFalse($client->isClaimed());

        // Redeemed poll transitions to terminal claimed state and wipes refresh token
        $pollStatus = 'redeemed';
        $redeemed = $client->pollHandoff($handoff);
        self::assertSame('redeemed', $redeemed->status);
        self::assertTrue($client->isClaimed());
        self::assertSame('prn_canonical_user', $client->getPrincipalId());
        self::assertNotNull($client->getClaimOutcome());
        self::assertNull($storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));

        // Terminal claimed state blocks ensureSession() and refresh() with 409 session_already_claimed
        try {
            $client->ensureSession();
            self::fail('Expected 409 session_already_claimed');
        } catch (AnonSessionException $e) {
            self::assertSame(409, $e->status);
            self::assertSame('session_already_claimed', $e->errorCode);
        }

        // After reset(), polling a stale handoff from a prior generation must NOT clobber the fresh session
        $client->reset();
        $client->hydrate('prn_fresh_2', 'jwt_fresh_2', $now + 900, 'asr_fresh_2');
        $client->pollHandoff($handoff);
        self::assertFalse($client->isClaimed());
        self::assertSame('prn_fresh_2', $client->getPrincipalId());
        self::assertSame('asr_fresh_2', $storage->getItem(AnonSessionClient::DEFAULT_STORAGE_KEY));
    }
}
