<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Pure static policy predicates matching the canonical AnonSession protocol specification.
 */
final class Policy
{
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
     * Definitive 401 refresh error codes indicating the anonymous session is permanently dead.
     *
     * @var list<string>
     */
    private const DEFINITIVE_REFRESH_ERROR_CODES = [
        'missing_refresh_token',
        'invalid_refresh_token',
        'refresh_token_expired',
        'refresh_token_revoked',
        'refresh_token_reused',
        'principal_not_active',
    ];

    /**
     * Checks whether a JWT header alg is in AnonSession's allowlist, preventing algorithm-confusion attacks.
     *
     * @param string $alg Algorithm identifier from the JWT header.
     * @return bool True if $alg is ES256, ML-DSA-44, ML-DSA-65, or RS256.
     */
    public static function isAllowedSigningAlg(string $alg): bool
    {
        return $alg === 'ES256'
            || $alg === 'ML-DSA-44'
            || $alg === 'ML-DSA-65'
            || $alg === 'RS256';
    }

    /**
     * Validates JWT header alg and kid presence, allowlist membership, and JWK algorithm agreement.
     *
     * @param ?string $headerAlg Algorithm field from the decoded JWT header.
     * @param ?string $headerKid Key ID field from the decoded JWT header.
     * @param ?string $jwkAlg Optional alg declared on the matched JWK entry.
     * @return PolicyResult Passing result when valid, or failing result with exact rejection code.
     */
    public static function validateJwtHeaderPolicy(
        ?string $headerAlg,
        ?string $headerKid,
        ?string $jwkAlg = null,
    ): PolicyResult {
        if ($headerAlg === null || $headerAlg === '' || $headerKid === null || $headerKid === '') {
            return PolicyResult::fail('missing_jwt_header');
        }

        if (!self::isAllowedSigningAlg($headerAlg)) {
            return PolicyResult::fail('disallowed_alg');
        }

        if ($jwkAlg !== null && $jwkAlg !== '' && $jwkAlg !== $headerAlg) {
            return PolicyResult::fail('alg_mismatch');
        }

        return PolicyResult::pass();
    }

    /**
     * Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
     *
     * @param ?int $exp Token expiry Unix timestamp in seconds, if present.
     * @param ?int $nbf Optional not-before Unix timestamp in seconds.
     * @param ?string $iss Token issuer (iss) claim.
     * @param bool $audMatch Pre-evaluated audience match result.
     * @param ?string $sub Subject (sub) claim carrying the principal ID.
     * @param ?bool $anon Anonymous session discriminator (anon) claim.
     * @param int $nowSec Current wall-clock Unix timestamp in seconds.
     * @param int $clockToleranceSec Allowed clock-skew leeway in seconds (negative values clamp to 0).
     * @param ?string $expectedIssuer Optional required issuer string.
     * @param bool $requireAudience Whether audience matching ($audMatch) is required.
     * @param bool $requireAnon Whether $anon === true is required.
     * @param bool $requireExp Whether a finite $exp claim is required.
     * @return PolicyResult Passing result when all policy checks succeed, or failing result for the first violation.
     */
    public static function validateJwtClaimsPolicy(
        ?int $exp,
        ?int $nbf,
        ?string $iss,
        bool $audMatch,
        ?string $sub,
        ?bool $anon,
        int $nowSec,
        int $clockToleranceSec,
        ?string $expectedIssuer,
        bool $requireAudience,
        bool $requireAnon,
        bool $requireExp = false,
    ): PolicyResult {
        $tolerance = $clockToleranceSec < 0 ? 0 : $clockToleranceSec;

        if ($requireExp && $exp === null) {
            return PolicyResult::fail('missing_exp');
        }

        if ($exp !== null && $exp + $tolerance < $nowSec) {
            return PolicyResult::fail('token_expired');
        }

        if ($nbf !== null && $nbf - $tolerance > $nowSec) {
            return PolicyResult::fail('token_not_yet_valid');
        }

        if ($expectedIssuer !== null && $expectedIssuer !== '' && $iss !== $expectedIssuer) {
            return PolicyResult::fail('invalid_issuer');
        }

        if ($requireAudience && !$audMatch) {
            return PolicyResult::fail('invalid_audience');
        }

        if ($sub === null || $sub === '') {
            return PolicyResult::fail('missing_subject');
        }

        if ($requireAnon && $anon !== true) {
            return PolicyResult::fail('not_anonymous');
        }

        return PolicyResult::pass();
    }

    /**
     * Checks whether an X-AnonSession-Signature webhook timestamp falls within the allowed replay window.
     *
     * @param int $timestamp Unix timestamp (seconds) parsed from the t= signature parameter.
     * @param int $nowSec Current wall-clock Unix timestamp in seconds.
     * @param int $toleranceSec Maximum permitted clock drift in seconds (must be non-negative).
     * @return bool True if $timestamp > 0, $toleranceSec >= 0, and |$nowSec - $timestamp| <= $toleranceSec.
     */
    public static function isWebhookTimestampValid(int $timestamp, int $nowSec, int $toleranceSec): bool
    {
        if ($timestamp <= 0 || $toleranceSec < 0) {
            return false;
        }

        return ($nowSec - $timestamp) <= $toleranceSec && ($timestamp - $nowSec) <= $toleranceSec;
    }

    /**
     * Counts the exact number of leading zero bits in a single unsigned byte (0..255).
     *
     * @param int $byte Unsigned byte value in the range 0..255.
     * @return int Number of leading zero bits (0..8).
     */
    public static function leadingZeroBitsByte(int $byte): int
    {
        $b = $byte & 0xff;
        if ($b === 0) {
            return 8;
        }
        if ($b < 2) {
            return 7;
        }
        if ($b < 4) {
            return 6;
        }
        if ($b < 8) {
            return 5;
        }
        if ($b < 16) {
            return 4;
        }
        if ($b < 32) {
            return 3;
        }
        if ($b < 64) {
            return 2;
        }
        if ($b < 128) {
            return 1;
        }

        return 0;
    }

    /**
     * Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
     *
     * @param int $b0 First digest byte (0..255).
     * @param int $b1 Second digest byte (0..255).
     * @param int $b2 Third digest byte (0..255).
     * @param int $b3 Fourth digest byte (0..255).
     * @return int Total leading zero bits across the 32-bit prefix (0..32).
     */
    public static function leadingZeroBits4(int $b0, int $b1, int $b2, int $b3): int
    {
        if (($b0 & 0xff) !== 0) {
            return self::leadingZeroBitsByte($b0);
        }
        if (($b1 & 0xff) !== 0) {
            return 8 + self::leadingZeroBitsByte($b1);
        }
        if (($b2 & 0xff) !== 0) {
            return 16 + self::leadingZeroBitsByte($b2);
        }

        return 24 + self::leadingZeroBitsByte($b3);
    }

    /**
     * Determines whether the client must refresh or mint a new Bearer access token before use.
     *
     * @param bool $hasToken True when an in-memory access token and principal ID are currently cached.
     * @param int $expiresAt Cached access token expiration Unix timestamp in seconds.
     * @param int $nowSec Current wall-clock Unix timestamp in seconds.
     * @param int $leewaySec Early-refresh buffer in seconds (negative values clamp to 0).
     * @return bool True when the client must refresh or mint a fresh session.
     */
    public static function shouldRefreshAccessToken(
        bool $hasToken,
        int $expiresAt,
        int $nowSec,
        int $leewaySec,
    ): bool {
        if (!$hasToken) {
            return true;
        }

        $safeLeeway = $leewaySec < 0 ? 0 : $leewaySec;

        return ($expiresAt - $safeLeeway) <= $nowSec;
    }

    /**
     * Determines whether AnonSessionClient should automatically fetch and solve a Proof-of-Work challenge.
     *
     * @param bool $autoPow Whether automatic Proof-of-Work solving is enabled on the client.
     * @param bool $hasTurnstileToken Whether the caller already supplied a Turnstile token.
     * @param int $status HTTP status code returned by POST /v1/sessions.
     * @param string $errorCode Machine-readable AnonSession error code from the rejected mint response.
     * @return bool True only on 403 pow_required or 403 challenge_required when autoPow is enabled and no Turnstile token was sent.
     */
    public static function shouldRetryWithPow(
        bool $autoPow,
        bool $hasTurnstileToken,
        int $status,
        string $errorCode,
    ): bool {
        return $autoPow
            && !$hasTurnstileToken
            && $status === 403
            && ($errorCode === 'pow_required' || $errorCode === 'challenge_required');
    }

    /**
     * Resolves unified session precedence so authenticated provider users never downgrade to anonymous sessions.
     *
     * @param bool $hasProviderUser True when the upstream auth provider verified an authenticated user session.
     * @param bool $hasValidAnonClaims True when a valid anonymous Bearer JWT was verified locally via JWKS.
     * @return 'authenticated'|'anonymous'|'none' Resolved session kind.
     */
    public static function selectSessionKind(bool $hasProviderUser, bool $hasValidAnonClaims): string
    {
        if ($hasProviderUser) {
            return 'authenticated';
        }
        if ($hasValidAnonClaims) {
            return 'anonymous';
        }

        return 'none';
    }

    /**
     * Determines whether a refresh error definitively means the anonymous session is absent or dead
     * and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network errors).
     *
     * @param int $status HTTP status code returned by POST /v1/sessions/refresh.
     * @param string $code Machine-readable AnonSession error code.
     * @return bool True only on definitive 401 refresh-token authentication failures.
     */
    public static function isDefinitiveRefreshAuthError(int $status, string $code): bool
    {
        if ($status !== 401) {
            return false;
        }

        return in_array($code, self::DEFINITIVE_REFRESH_ERROR_CODES, true);
    }

    /**
     * Returns the provider email address for deferred-claim verification only when the provider verified ownership.
     *
     * @param ?string $email Email address returned by the upstream auth provider.
     * @param bool $emailVerified Provider's email_verified flag.
     * @return ?string The email string only when $emailVerified is true and $email is non-empty; otherwise null.
     */
    public static function extractVerifiedEmail(?string $email, bool $emailVerified): ?string
    {
        if (!$emailVerified || $email === null || $email === '') {
            return null;
        }

        return $email;
    }

    /**
     * Reports whether an authenticated user's email may safely be sent as verified_email for deferred claims.
     *
     * @param ?string $email Email address returned by the upstream auth provider.
     * @param bool $emailVerified Provider's email_verified flag.
     * @return bool True only when $emailVerified is true and $email is non-empty.
     */
    public static function canSendVerifiedEmail(?string $email, bool $emailVerified): bool
    {
        return self::extractVerifiedEmail($email, $emailVerified) !== null;
    }

    /**
     * Checks whether an identifier is an AnonSession canonical principal ID (prn_...).
     *
     * @param ?string $value Candidate identifier string.
     * @return bool True when $value starts with 'prn_' and has characters after the prefix.
     */
    public static function isCanonicalPrincipalId(?string $value): bool
    {
        return $value !== null && strlen($value) > 4 && str_starts_with($value, 'prn_');
    }

    /**
     * Resolves the canonical principal ID for an authenticated provider user.
     *
     * Only accepts $externalId when it carries an AnonSession prn_... identifier so unrelated
     * pre-existing customer external_id values never shadow a linked AnonSession principal.
     *
     * @param ?string $externalId Principal ID read directly from the provider's external_id claim, if present.
     * @param ?string $resolvedLinkId Principal ID resolved from AnonSession provider_links, if found.
     * @param string $providerUserId Fallback upstream provider user identifier.
     * @return string The highest-precedence canonical identifier (prn_ $externalId > $resolvedLinkId > $providerUserId).
     */
    public static function resolveAuthenticatedPrincipalId(
        ?string $externalId,
        ?string $resolvedLinkId,
        string $providerUserId,
    ): string {
        if ($externalId !== null && self::isCanonicalPrincipalId($externalId)) {
            return $externalId;
        }

        if ($resolvedLinkId !== null && $resolvedLinkId !== '') {
            return $resolvedLinkId;
        }

        return $providerUserId;
    }
}
