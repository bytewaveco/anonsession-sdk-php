<?php

declare(strict_types=1);

namespace AnonSession\Tests;

use AnonSession\AnonSessionException;
use AnonSession\HttpResponse;
use AnonSession\JwkKey;
use AnonSession\JwksVerifier;
use AnonSession\Tests\Support\JwtTestHelper;
use AnonSession\Tests\Support\MockHttpTransport;
use AnonSession\Tests\Support\RecordedRequest;
use PHPUnit\Framework\TestCase;

final class JwksVerifierTest extends TestCase
{
    private const JWKS_URL = 'https://api.anonsession.com/v1/projects/prj_test/.well-known/jwks.json';
    private const ISSUER = 'https://api.anonsession.com/v1/projects/prj_test';

    public function testVerifiesRealOpenSslEs256AndRs256Jwts(): void
    {
        $now = 1_700_000_000;
        $es = JwtTestHelper::generateEs256KeyPair('kid_es_1');
        $rs = JwtTestHelper::generateRs256KeyPair('kid_rs_1');

        $transport = new MockHttpTransport(
            static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse([
                'keys' => [$es['jwk'], $rs['jwk']],
            ]),
        );

        $verifier = new JwksVerifier(
            jwksUrl: self::JWKS_URL,
            expectedIssuer: self::ISSUER,
            expectedAudience: 'prj_test',
            transport: $transport,
            clock: static fn (): float => (float) $now,
        );

        // ES256 with string aud
        $esToken = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_es_1', 'typ' => 'JWT'],
            [
                'iss' => self::ISSUER,
                'sub' => 'prn_es_user',
                'aud' => 'prj_test',
                'iat' => $now - 10,
                'exp' => $now + 300,
                'jti' => 'tok_es_1',
                'anon' => true,
                'sid' => 'rfs_1',
                'ctx' => ['role' => 'guest'],
            ],
            $es['privateKey'],
        );

        $esClaims = $verifier->verifyAnonToken($esToken, $now);
        self::assertSame('prn_es_user', $esClaims->sub);
        self::assertSame('tok_es_1', $esClaims->jti);
        self::assertSame(['role' => 'guest'], $esClaims->ctx);
        self::assertTrue($esClaims->anon);

        // RS256 with array aud
        $rsToken = JwtTestHelper::signRs256Jwt(
            ['alg' => 'RS256', 'kid' => 'kid_rs_1', 'typ' => 'JWT'],
            [
                'iss' => self::ISSUER,
                'sub' => 'prn_rs_user',
                'aud' => ['other_aud', 'prj_test'],
                'iat' => $now - 10,
                'nbf' => $now - 5,
                'exp' => $now + 300,
                'jti' => 'tok_rs_1',
                'anon' => true,
                'sid' => 'rfs_2',
                'ctx' => [],
            ],
            $rs['privateKey'],
        );

        $rsClaims = $verifier->verifyAnonToken($rsToken, $now);
        self::assertSame('prn_rs_user', $rsClaims->sub);
        self::assertSame(['other_aud', 'prj_test'], $rsClaims->aud);
        self::assertCount(1, $transport->requests);

        // Tampered payload fails signature verification
        $parts = explode('.', $esToken);
        $tamperedPayload = JwksVerifier::base64UrlEncode(json_encode([
            'iss' => self::ISSUER,
            'sub' => 'prn_attacker',
            'aud' => 'prj_test',
            'exp' => $now + 300,
            'anon' => true,
        ], JSON_THROW_ON_ERROR));

        try {
            $verifier->verifyAnonToken("{$parts[0]}.{$tamperedPayload}.{$parts[2]}", $now);
            self::fail('Expected invalid_signature');
        } catch (AnonSessionException $e) {
            self::assertSame(401, $e->status);
            self::assertSame('invalid_signature', $e->errorCode);
        }
    }

    public function testRejectsDisallowedAlgorithmsAndAlgMismatch(): void
    {
        $now = 1_700_000_000;
        $rs = JwtTestHelper::generateRs256KeyPair('kid_rs_only');

        $transport = new MockHttpTransport(
            static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse([
                'keys' => [$rs['jwk']],
            ]),
        );

        $verifier = new JwksVerifier(
            jwksUrl: self::JWKS_URL,
            transport: $transport,
            clock: static fn (): float => (float) $now,
        );

        foreach (['none', 'HS256', 'EdDSA'] as $badAlg) {
            $jwt = JwtTestHelper::buildJwtWithSignature(
                ['alg' => $badAlg, 'kid' => 'kid_rs_only'],
                ['sub' => 'prn_1', 'exp' => $now + 60, 'anon' => true],
                'sig',
            );

            try {
                $verifier->verifyAnonToken($jwt, $now);
                self::fail("Expected disallowed_alg for {$badAlg}");
            } catch (AnonSessionException $e) {
                self::assertSame(401, $e->status);
                self::assertSame('disallowed_alg', $e->errorCode);
            }
        }

        // Disallowed algorithms were rejected before any JWKS fetch
        self::assertCount(0, $transport->requests);

        // Header claims ES256 while JWK declares RS256 -> alg_mismatch
        $mismatchJwt = JwtTestHelper::buildJwtWithSignature(
            ['alg' => 'ES256', 'kid' => 'kid_rs_only'],
            ['sub' => 'prn_1', 'exp' => $now + 60, 'anon' => true],
            str_repeat("\x01", 64),
        );

        try {
            $verifier->verifyAnonToken($mismatchJwt, $now);
            self::fail('Expected alg_mismatch');
        } catch (AnonSessionException $e) {
            self::assertSame(401, $e->status);
            self::assertSame('alg_mismatch', $e->errorCode);
        }
    }

    public function testSupportsMlDsa44And65WithCustomVerifierAndRuntimeFallback(): void
    {
        $now = 1_700_000_000;
        $rawPub44 = str_repeat("\x44", 1312);
        $rawPub65 = str_repeat("\x65", 1952);

        $transport = new MockHttpTransport(
            static fn (RecordedRequest $_req): HttpResponse => MockHttpTransport::jsonResponse([
                'keys' => [
                    [
                        'kty' => 'AKP',
                        'kid' => 'kid_mldsa44',
                        'alg' => 'ML-DSA-44',
                        'use' => 'sig',
                        'pub' => JwksVerifier::base64UrlEncode($rawPub44),
                    ],
                    [
                        'kty' => 'AKP',
                        'kid' => 'kid_mldsa65',
                        'alg' => 'ML-DSA-65',
                        'use' => 'sig',
                        'pub' => JwksVerifier::base64UrlEncode($rawPub65),
                    ],
                ],
            ]),
        );

        $captured = [];
        $verifier = new JwksVerifier(
            jwksUrl: self::JWKS_URL,
            expectedIssuer: self::ISSUER,
            expectedAudience: 'prj_test',
            transport: $transport,
            verifyAlgorithm: static function (string $alg, JwkKey $jwk, string $signingInput, string $sig) use (&$captured): bool {
                $captured[] = [$alg, $jwk->kty, strlen(JwksVerifier::base64UrlDecode($jwk->pub ?? '')), $sig];

                return $sig === "valid_sig_{$alg}" && $signingInput !== '';
            },
            clock: static fn (): float => (float) $now,
        );

        $jwt44 = JwtTestHelper::buildJwtWithSignature(
            ['alg' => 'ML-DSA-44', 'kid' => 'kid_mldsa44'],
            ['iss' => self::ISSUER, 'sub' => 'prn_pq44', 'aud' => 'prj_test', 'exp' => $now + 60, 'anon' => true],
            'valid_sig_ML-DSA-44',
        );
        $jwt65 = JwtTestHelper::buildJwtWithSignature(
            ['alg' => 'ML-DSA-65', 'kid' => 'kid_mldsa65'],
            ['iss' => self::ISSUER, 'sub' => 'prn_pq65', 'aud' => 'prj_test', 'exp' => $now + 60, 'anon' => true],
            'valid_sig_ML-DSA-65',
        );

        self::assertSame('prn_pq44', $verifier->verifyAnonToken($jwt44, $now)->sub);
        self::assertSame('prn_pq65', $verifier->verifyAnonToken($jwt65, $now)->sub);
        self::assertSame([
            ['ML-DSA-44', 'AKP', 1312, 'valid_sig_ML-DSA-44'],
            ['ML-DSA-65', 'AKP', 1952, 'valid_sig_ML-DSA-65'],
        ], $captured);

        // Without a custom verifier, older OpenSSL runtimes throw 501 pqc_runtime_unsupported
        // (and OpenSSL 3.5+ natively rejects the synthetic signature with 401 invalid_signature).
        $nativeVerifier = new JwksVerifier(
            jwksUrl: self::JWKS_URL,
            transport: $transport,
            clock: static fn (): float => (float) $now,
        );

        try {
            $nativeVerifier->verifyAnonToken($jwt44, $now);
            self::fail('Expected ML-DSA verification failure without real OpenSSL 3.5+ signature');
        } catch (AnonSessionException $e) {
            self::assertContains($e->errorCode, ['pqc_runtime_unsupported', 'invalid_signature']);
            if ($e->errorCode === 'pqc_runtime_unsupported') {
                self::assertSame(501, $e->status);
            }
        }
    }

    public function testKeyRotationCooldownStaleFallbackAndFailureBackoff(): void
    {
        $now = 1_700_000_000.0;
        $key1 = JwtTestHelper::generateEs256KeyPair('kid_1');
        $key2 = JwtTestHelper::generateEs256KeyPair('kid_2');

        /** @var string $mode */
        $mode = 'key1';
        $transport = new MockHttpTransport(
            static function (RecordedRequest $_req) use (&$mode, $key1, $key2): HttpResponse {
                if ($mode === 'fail') {
                    return new HttpResponse(503, [], '{"error":{"code":"upstream_down","message":"down"}}');
                }
                if ($mode === 'both') {
                    return MockHttpTransport::jsonResponse(['keys' => [$key1['jwk'], $key2['jwk']]]);
                }

                return MockHttpTransport::jsonResponse(['keys' => [$key1['jwk']]]);
            },
        );

        $verifier = new JwksVerifier(
            jwksUrl: self::JWKS_URL,
            cacheTtlMs: 300_000,
            maxStaleMs: 3_600_000,
            kidMissCooldownMs: 30_000,
            failureBackoffMs: 30_000,
            transport: $transport,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        $token1 = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_1'],
            ['sub' => 'prn_1', 'exp' => (int) $now + 10_000, 'anon' => true],
            $key1['privateKey'],
        );
        $token2 = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_2'],
            ['sub' => 'prn_2', 'exp' => (int) $now + 10_000, 'anon' => true],
            $key2['privateKey'],
        );

        // Initial fetch caches kid_1
        self::assertSame('prn_1', $verifier->verifyAnonToken($token1)->sub);
        self::assertCount(1, $transport->requests);

        // Key rotation: unknown kid_2 triggers immediate forced refetch
        $mode = 'both';
        self::assertSame('prn_2', $verifier->verifyAnonToken($token2)->sub);
        self::assertCount(2, $transport->requests);

        // Another unknown kid within 30s cooldown does NOT trigger a refetch
        $unknownToken = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_unknown'],
            ['sub' => 'prn_3', 'exp' => (int) $now + 10_000, 'anon' => true],
            $key2['privateKey'],
        );
        try {
            $verifier->verifyAnonToken($unknownToken);
            self::fail('Expected unknown_kid');
        } catch (AnonSessionException $e) {
            self::assertSame('unknown_kid', $e->errorCode);
        }
        self::assertCount(2, $transport->requests);

        // Advance past cacheTtlMs (5m) while upstream is failing -> serves stale key1
        $now += 310.0;
        $mode = 'fail';
        self::assertSame('prn_1', $verifier->verifyAnonToken($token1)->sub);
        self::assertCount(3, $transport->requests);

        // Within failureBackoffMs (30s), does NOT hit upstream again
        $now += 10.0;
        self::assertSame('prn_1', $verifier->verifyAnonToken($token1)->sub);
        self::assertCount(3, $transport->requests);

        // After failureBackoffMs (30s), retries upstream once and still serves stale within maxStaleMs
        $now += 25.0;
        self::assertSame('prn_1', $verifier->verifyAnonToken($token1)->sub);
        self::assertCount(4, $transport->requests);

        // Past maxStaleMs (1h) with upstream failing -> fails with jwks_fetch_failed
        $now += 4_000.0;
        try {
            $verifier->verifyAnonToken($token1);
            self::fail('Expected jwks_fetch_failed past maxStaleMs');
        } catch (AnonSessionException $e) {
            self::assertSame(503, $e->status);
            self::assertSame('jwks_fetch_failed', $e->errorCode);
        }
    }

    public function testPeekUnverifiedJwtClaims(): void
    {
        $jwt = JwtTestHelper::buildJwtWithSignature(
            ['alg' => 'ES256', 'kid' => 'k1'],
            ['iss' => self::ISSUER, 'aud' => ['prj_test'], 'anon' => true],
            'sig',
        );

        $peek = JwksVerifier::peekUnverifiedJwtClaims($jwt);
        self::assertNotNull($peek);
        self::assertSame(self::ISSUER, $peek->iss);
        self::assertSame(['prj_test'], $peek->aud);
        self::assertTrue($peek->anon);

        self::assertNull(JwksVerifier::peekUnverifiedJwtClaims('not-a-jwt'));
    }

    public function testFailureBackoffIsRespectedOnUnknownKidWhenEligibleStaleKeysExist(): void
    {
        $now = 1_700_000_000.0;
        $key1 = JwtTestHelper::generateEs256KeyPair('kid_1');
        $key2 = JwtTestHelper::generateEs256KeyPair('kid_2');

        /** @var string $mode */
        $mode = 'key1';
        $transport = new MockHttpTransport(
            static function (RecordedRequest $_req) use (&$mode, $key1, $key2): HttpResponse {
                if ($mode === 'fail') {
                    return new HttpResponse(503, [], '{"error":{"code":"upstream_down","message":"down"}}');
                }
                if ($mode === 'both') {
                    return MockHttpTransport::jsonResponse(['keys' => [$key1['jwk'], $key2['jwk']]]);
                }

                return MockHttpTransport::jsonResponse(['keys' => [$key1['jwk']]]);
            },
        );

        $verifier = new JwksVerifier(
            jwksUrl: self::JWKS_URL,
            cacheTtlMs: 300_000,
            maxStaleMs: 3_600_000,
            kidMissCooldownMs: 30_000,
            failureBackoffMs: 30_000,
            transport: $transport,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        $token1 = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_1'],
            ['sub' => 'prn_1', 'exp' => (int) $now + 10_000, 'anon' => true],
            $key1['privateKey'],
        );
        $token2 = JwtTestHelper::signEs256Jwt(
            ['alg' => 'ES256', 'kid' => 'kid_2'],
            ['sub' => 'prn_2', 'exp' => (int) $now + 10_000, 'anon' => true],
            $key2['privateKey'],
        );

        // Initial fetch caches kid_1
        self::assertSame('prn_1', $verifier->verifyAnonToken($token1)->sub);
        self::assertCount(1, $transport->requests);

        // Advance past cacheTtlMs with upstream failing -> serves stale key1 and sets failureBackoff
        $now += 310.0;
        $mode = 'fail';
        self::assertSame('prn_1', $verifier->verifyAnonToken($token1)->sub);
        self::assertCount(2, $transport->requests);

        // Within failureBackoffMs (5s later), unknown kid_2 MUST NOT trigger a forced refresh
        $now += 5.0;
        try {
            $verifier->verifyAnonToken($token2);
            self::fail('Expected unknown_kid during failureBackoff');
        } catch (AnonSessionException $e) {
            self::assertSame('unknown_kid', $e->errorCode);
        }
        self::assertCount(2, $transport->requests);

        // Once failureBackoffMs elapses and upstream recovers, kid_2 triggers refresh and succeeds
        $now += 30.0;
        $mode = 'both';
        self::assertSame('prn_2', $verifier->verifyAnonToken($token2)->sub);
        self::assertCount(3, $transport->requests);
    }
}
