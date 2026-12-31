<?php

declare(strict_types=1);

namespace AnonSession\Tests;

use AnonSession\AnonSession;
use AnonSession\Policy;
use PHPUnit\Framework\TestCase;

final class PolicyTest extends TestCase
{
    public function testVersionConstantMatchesPackageRelease(): void
    {
        self::assertSame('0.3.2', AnonSession::VERSION);
    }

    public function testIsAllowedSigningAlgEnforcesStrictAllowlist(): void
    {
        self::assertTrue(Policy::isAllowedSigningAlg('ES256'));
        self::assertTrue(Policy::isAllowedSigningAlg('RS256'));
        self::assertTrue(Policy::isAllowedSigningAlg('ML-DSA-44'));
        self::assertTrue(Policy::isAllowedSigningAlg('ML-DSA-65'));

        self::assertFalse(Policy::isAllowedSigningAlg('none'));
        self::assertFalse(Policy::isAllowedSigningAlg('HS256'));
        self::assertFalse(Policy::isAllowedSigningAlg('EdDSA'));
        self::assertFalse(Policy::isAllowedSigningAlg('PS256'));
        self::assertFalse(Policy::isAllowedSigningAlg(''));
    }

    public function testValidateJwtHeaderPolicy(): void
    {
        self::assertTrue(Policy::validateJwtHeaderPolicy('ES256', 'kid_1', 'ES256')->ok);
        self::assertTrue(Policy::validateJwtHeaderPolicy('ML-DSA-65', 'kid_pq', null)->ok);

        $missingAlg = Policy::validateJwtHeaderPolicy(null, 'kid_1', null);
        self::assertFalse($missingAlg->ok);
        self::assertSame('missing_jwt_header', $missingAlg->code);

        $missingKid = Policy::validateJwtHeaderPolicy('ES256', '', null);
        self::assertFalse($missingKid->ok);
        self::assertSame('missing_jwt_header', $missingKid->code);

        $disallowed = Policy::validateJwtHeaderPolicy('HS256', 'kid_1', null);
        self::assertFalse($disallowed->ok);
        self::assertSame('disallowed_alg', $disallowed->code);

        $mismatch = Policy::validateJwtHeaderPolicy('ES256', 'kid_1', 'RS256');
        self::assertFalse($mismatch->ok);
        self::assertSame('alg_mismatch', $mismatch->code);
    }

    public function testValidateJwtClaimsPolicyCoversAllChecksAndClockLeeway(): void
    {
        $now = 1_700_000_000;

        $pass = Policy::validateJwtClaimsPolicy(
            exp: $now + 60,
            nbf: $now - 10,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: 'https://api.anonsession.com/v1/projects/prj_1',
            requireAudience: true,
            requireAnon: true,
            requireExp: true,
        );
        self::assertTrue($pass->ok);

        // Missing exp when required
        $missingExp = Policy::validateJwtClaimsPolicy(
            exp: null,
            nbf: null,
            iss: null,
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: true,
            requireExp: true,
        );
        self::assertSame('missing_exp', $missingExp->code);

        // Within clock tolerance passes; past tolerance fails
        $withinLeeway = Policy::validateJwtClaimsPolicy(
            exp: $now - 30,
            nbf: $now + 30,
            iss: null,
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: true,
            requireExp: true,
        );
        self::assertTrue($withinLeeway->ok);

        $expired = Policy::validateJwtClaimsPolicy(
            exp: $now - 31,
            nbf: null,
            iss: null,
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: false,
        );
        self::assertSame('token_expired', $expired->code);

        // Negative clock tolerance clamps to 0
        $clamped = Policy::validateJwtClaimsPolicy(
            exp: $now - 1,
            nbf: null,
            iss: null,
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: -100,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: false,
        );
        self::assertSame('token_expired', $clamped->code);

        $notYetValid = Policy::validateJwtClaimsPolicy(
            exp: $now + 60,
            nbf: $now + 31,
            iss: null,
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: false,
        );
        self::assertSame('token_not_yet_valid', $notYetValid->code);

        $badIss = Policy::validateJwtClaimsPolicy(
            exp: $now + 60,
            nbf: null,
            iss: 'https://wrong.example',
            audMatch: true,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: 'https://expected.example',
            requireAudience: false,
            requireAnon: false,
        );
        self::assertSame('invalid_issuer', $badIss->code);

        $badAud = Policy::validateJwtClaimsPolicy(
            exp: $now + 60,
            nbf: null,
            iss: null,
            audMatch: false,
            sub: 'prn_abc',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: true,
            requireAnon: false,
        );
        self::assertSame('invalid_audience', $badAud->code);

        $missingSub = Policy::validateJwtClaimsPolicy(
            exp: $now + 60,
            nbf: null,
            iss: null,
            audMatch: true,
            sub: '',
            anon: true,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: false,
        );
        self::assertSame('missing_subject', $missingSub->code);

        $notAnon = Policy::validateJwtClaimsPolicy(
            exp: $now + 60,
            nbf: null,
            iss: null,
            audMatch: true,
            sub: 'prn_abc',
            anon: false,
            nowSec: $now,
            clockToleranceSec: 30,
            expectedIssuer: null,
            requireAudience: false,
            requireAnon: true,
        );
        self::assertSame('not_anonymous', $notAnon->code);
    }

    public function testIsWebhookTimestampValid(): void
    {
        self::assertTrue(Policy::isWebhookTimestampValid(1_700_000_000, 1_700_000_300, 300));
        self::assertTrue(Policy::isWebhookTimestampValid(1_700_000_300, 1_700_000_000, 300));
        self::assertFalse(Policy::isWebhookTimestampValid(1_700_000_000, 1_700_000_301, 300));
        self::assertFalse(Policy::isWebhookTimestampValid(1_700_000_301, 1_700_000_000, 300));
        self::assertFalse(Policy::isWebhookTimestampValid(0, 0, 300));
        self::assertFalse(Policy::isWebhookTimestampValid(1_700_000_000, 1_700_000_000, -1));
    }

    public function testLeadingZeroBitsPredicates(): void
    {
        self::assertSame(8, Policy::leadingZeroBitsByte(0x00));
        self::assertSame(7, Policy::leadingZeroBitsByte(0x01));
        self::assertSame(6, Policy::leadingZeroBitsByte(0x02));
        self::assertSame(5, Policy::leadingZeroBitsByte(0x04));
        self::assertSame(4, Policy::leadingZeroBitsByte(0x08));
        self::assertSame(3, Policy::leadingZeroBitsByte(0x10));
        self::assertSame(2, Policy::leadingZeroBitsByte(0x20));
        self::assertSame(1, Policy::leadingZeroBitsByte(0x40));
        self::assertSame(0, Policy::leadingZeroBitsByte(0x80));
        self::assertSame(0, Policy::leadingZeroBitsByte(0xff));

        self::assertSame(0, Policy::leadingZeroBits4(0x80, 0x00, 0x00, 0x00));
        self::assertSame(12, Policy::leadingZeroBits4(0x00, 0x0f, 0xff, 0xff));
        self::assertSame(20, Policy::leadingZeroBits4(0x00, 0x00, 0x0f, 0xff));
        self::assertSame(32, Policy::leadingZeroBits4(0x00, 0x00, 0x00, 0x00));
    }

    public function testShouldRefreshAccessToken(): void
    {
        self::assertTrue(Policy::shouldRefreshAccessToken(false, 2000, 1000, 45));
        self::assertFalse(Policy::shouldRefreshAccessToken(true, 1046, 1000, 45));
        self::assertTrue(Policy::shouldRefreshAccessToken(true, 1045, 1000, 45));
        self::assertFalse(Policy::shouldRefreshAccessToken(true, 1001, 1000, -10));
        self::assertTrue(Policy::shouldRefreshAccessToken(true, 1000, 1000, -10));
    }

    public function testShouldRetryWithPow(): void
    {
        self::assertTrue(Policy::shouldRetryWithPow(true, false, 403, 'pow_required'));
        self::assertTrue(Policy::shouldRetryWithPow(true, false, 403, 'challenge_required'));
        self::assertFalse(Policy::shouldRetryWithPow(false, false, 403, 'pow_required'));
        self::assertFalse(Policy::shouldRetryWithPow(true, true, 403, 'challenge_required'));
        self::assertFalse(Policy::shouldRetryWithPow(true, false, 429, 'pow_required'));
        self::assertFalse(Policy::shouldRetryWithPow(true, false, 403, 'forbidden'));
    }

    public function testSelectSessionKind(): void
    {
        self::assertSame('authenticated', Policy::selectSessionKind(true, true));
        self::assertSame('authenticated', Policy::selectSessionKind(true, false));
        self::assertSame('anonymous', Policy::selectSessionKind(false, true));
        self::assertSame('none', Policy::selectSessionKind(false, false));
    }

    public function testIsDefinitiveRefreshAuthError(): void
    {
        $definitive = [
            'missing_refresh_token',
            'invalid_refresh_token',
            'refresh_token_expired',
            'refresh_token_revoked',
            'refresh_token_reused',
            'principal_not_active',
        ];
        foreach ($definitive as $code) {
            self::assertTrue(Policy::isDefinitiveRefreshAuthError(401, $code));
            self::assertFalse(Policy::isDefinitiveRefreshAuthError(500, $code));
        }

        self::assertFalse(Policy::isDefinitiveRefreshAuthError(401, 'unknown_401'));
        self::assertFalse(Policy::isDefinitiveRefreshAuthError(429, 'rate_limited'));
        self::assertFalse(Policy::isDefinitiveRefreshAuthError(503, 'network_error'));
    }

    public function testEmailAndPrincipalIdHelpers(): void
    {
        self::assertSame('a@example.com', Policy::extractVerifiedEmail('a@example.com', true));
        self::assertTrue(Policy::canSendVerifiedEmail('a@example.com', true));

        self::assertNull(Policy::extractVerifiedEmail('a@example.com', false));
        self::assertFalse(Policy::canSendVerifiedEmail('a@example.com', false));
        self::assertNull(Policy::extractVerifiedEmail('', true));
        self::assertNull(Policy::extractVerifiedEmail(null, true));

        self::assertTrue(Policy::isCanonicalPrincipalId('prn_0195abc'));
        self::assertFalse(Policy::isCanonicalPrincipalId('prn_'));
        self::assertFalse(Policy::isCanonicalPrincipalId('usr_123'));
        self::assertFalse(Policy::isCanonicalPrincipalId(null));

        self::assertSame(
            'prn_ext',
            Policy::resolveAuthenticatedPrincipalId('prn_ext', 'prn_link', 'usr_1'),
        );
        self::assertSame(
            'prn_link',
            Policy::resolveAuthenticatedPrincipalId('legacy_ext_99', 'prn_link', 'usr_1'),
        );
        self::assertSame(
            'usr_1',
            Policy::resolveAuthenticatedPrincipalId('legacy_ext_99', null, 'usr_1'),
        );
    }
}
