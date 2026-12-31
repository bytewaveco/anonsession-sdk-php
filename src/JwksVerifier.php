<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Zero-hop local JWKS verifier supporting ES256, RS256, and RFC 9964 Post-Quantum ML-DSA-44 / ML-DSA-65.
 *
 * Caches keys in memory, enforces a strict signing-algorithm allowlist, rate-limits unknown-kid
 * refetches, and serves bounded stale keys with failure backoff during upstream outages.
 */
final class JwksVerifier
{
    /**
     * Default in-memory JWKS cache TTL in milliseconds (5 minutes).
     */
    public const DEFAULT_CACHE_TTL_MS = 300_000;

    /**
     * Default maximum stale-key serving window during upstream outages in milliseconds (1 hour).
     */
    public const DEFAULT_MAX_STALE_MS = 3_600_000;

    /**
     * Default minimum cooldown between forced refetches triggered by an unknown kid in milliseconds (30 seconds).
     */
    public const DEFAULT_KID_MISS_COOLDOWN_MS = 30_000;

    /**
     * Default minimum backoff before retrying a failed upstream refresh while serving stale keys in milliseconds (30 seconds).
     */
    public const DEFAULT_FAILURE_BACKOFF_MS = 30_000;

    /**
     * Default allowed clock-skew tolerance in seconds for exp/nbf checks.
     */
    public const DEFAULT_CLOCK_TOLERANCE_SECONDS = 30;

    /**
     * Expected raw public key length in bytes for ML-DSA-44 (FIPS 204).
     */
    private const ML_DSA_44_PUB_LENGTH = 1312;

    /**
     * Expected raw public key length in bytes for ML-DSA-65 (FIPS 204).
     */
    private const ML_DSA_65_PUB_LENGTH = 1952;

    /**
     * ASN.1 DER SubjectPublicKeyInfo prefix for ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17).
     */
    private const ML_DSA_44_SPKI_PREFIX = "\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00";

    /**
     * ASN.1 DER SubjectPublicKeyInfo prefix for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18).
     */
    private const ML_DSA_65_SPKI_PREFIX = "\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00";

    /**
     * ASN.1 DER AlgorithmIdentifier for ECDSA P-256 (id-ecPublicKey + prime256v1).
     */
    private const P256_ALG_ID_DER = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";

    /**
     * ASN.1 DER AlgorithmIdentifier for RSA encryption (rsaEncryption + NULL).
     */
    private const RSA_ALG_ID_DER = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    private readonly string $jwksUrl;

    private readonly ?string $expectedIssuer;

    private readonly ?string $expectedAudience;

    private readonly int $cacheTtlMs;

    private readonly int $maxStaleMs;

    private readonly int $kidMissCooldownMs;

    private readonly int $failureBackoffMs;

    private readonly int $clockToleranceSeconds;

    private readonly HttpTransportInterface $transport;

    /**
     * @var ?\Closure(string, JwkKey, string, string): bool
     */
    private readonly ?\Closure $customVerify;

    /**
     * @var \Closure(): float
     */
    private readonly \Closure $clock;

    /**
     * @var array<string, JwkKey>
     */
    private array $cachedKeys = [];

    private ?float $cachedAtMs = null;

    private ?float $lastForcedRefreshMs = null;

    private ?float $lastFailedRefreshMs = null;

    /**
     * Creates a local JWKS verifier bound to a project's /.well-known/jwks.json endpoint.
     *
     * @param string $jwksUrl Project JWKS endpoint URL (https://<host>/v1/projects/<project_id>/.well-known/jwks.json).
     * @param ?string $expectedIssuer Optional required iss claim enforced during verification.
     * @param ?string $expectedAudience Optional required aud claim (typically the project ID prj_...).
     * @param int $cacheTtlMs In-memory JWKS cache lifetime in milliseconds (default: 300_000 / 5m).
     * @param int $maxStaleMs Maximum age in milliseconds to serve stale keys during upstream outages (default: 3_600_000 / 1h).
     * @param int $kidMissCooldownMs Minimum cooldown in milliseconds between forced refetches on unknown kid (default: 30_000 / 30s).
     * @param int $failureBackoffMs Minimum delay in milliseconds before retrying a failed upstream refresh while serving stale keys (default: 30_000 / 30s).
     * @param int $clockToleranceSeconds Allowed clock-skew tolerance in seconds for exp/nbf checks (default: 30).
     * @param ?HttpTransportInterface $transport Optional custom HTTP transport (defaults to stateless CurlHttpTransport).
     * @param ?callable(string, JwkKey, string, string): bool $verifyAlgorithm Optional custom signature verifier callback.
     * @param ?callable(): float $clock Optional monotonic/wall-clock provider returning seconds as float (defaults to microtime(true)).
     */
    public function __construct(
        string $jwksUrl,
        ?string $expectedIssuer = null,
        ?string $expectedAudience = null,
        int $cacheTtlMs = self::DEFAULT_CACHE_TTL_MS,
        int $maxStaleMs = self::DEFAULT_MAX_STALE_MS,
        int $kidMissCooldownMs = self::DEFAULT_KID_MISS_COOLDOWN_MS,
        int $failureBackoffMs = self::DEFAULT_FAILURE_BACKOFF_MS,
        int $clockToleranceSeconds = self::DEFAULT_CLOCK_TOLERANCE_SECONDS,
        ?HttpTransportInterface $transport = null,
        ?callable $verifyAlgorithm = null,
        ?callable $clock = null,
    ) {
        $this->jwksUrl = $jwksUrl;
        $this->expectedIssuer = $expectedIssuer;
        $this->expectedAudience = $expectedAudience;
        $this->cacheTtlMs = $cacheTtlMs;
        $this->maxStaleMs = $maxStaleMs;
        $this->kidMissCooldownMs = $kidMissCooldownMs < 0 ? 0 : $kidMissCooldownMs;
        $this->failureBackoffMs = $failureBackoffMs < 0 ? 0 : $failureBackoffMs;
        $this->clockToleranceSeconds = $clockToleranceSeconds;
        $this->transport = $transport ?? new CurlHttpTransport();
        $this->customVerify = $verifyAlgorithm !== null ? $verifyAlgorithm(...) : null;
        $this->clock = $clock !== null ? $clock(...) : static fn (): float => microtime(true);
    }

    /**
     * Encodes raw bytes into an unpadded RFC 4648 base64url string.
     *
     * @param string $bytes Raw binary bytes.
     * @return string Unpadded base64url ASCII string.
     */
    public static function base64UrlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
     *
     * @param string $input Base64url-encoded ASCII string.
     * @return string Decoded raw binary bytes.
     * @throws AnonSessionException With status 401 and code 'malformed_jwt' on invalid base64url input.
     */
    public static function base64UrlDecode(string $input): string
    {
        if ($input === '') {
            return '';
        }

        if (preg_match('/^[A-Za-z0-9\-_]*={0,2}$/', $input) !== 1) {
            throw new AnonSessionException(401, 'malformed_jwt', 'Invalid base64url encoding');
        }

        $trimmed = rtrim($input, '=');
        $rem = strlen($trimmed) % 4;
        if ($rem === 1) {
            throw new AnonSessionException(401, 'malformed_jwt', 'Invalid base64url length');
        }

        $padded = $rem > 0 ? $trimmed . str_repeat('=', 4 - $rem) : $trimmed;
        $decoded = base64_decode(strtr($padded, '-_', '+/'), true);
        if ($decoded === false) {
            throw new AnonSessionException(401, 'malformed_jwt', 'Invalid base64url encoding');
        }

        return $decoded;
    }

    /**
     * Decodes a compact JWT payload without verifying its signature strictly for pre-verification routing.
     *
     * Never trust returned values for authorization decisions; always verify cryptographically via verify().
     *
     * @param string $token Compact three-segment JWT string.
     * @return ?UnverifiedJwtPeek Minimal unverified routing fields, or null if not a well-formed JWT.
     */
    public static function peekUnverifiedJwtClaims(string $token): ?UnverifiedJwtPeek
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[1] === '') {
            return null;
        }

        try {
            $raw = self::base64UrlDecode($parts[1]);
            $trimmed = ltrim($raw);
            if ($trimmed === '' || $trimmed[0] !== '{') {
                return null;
            }
            $obj = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            return null;
        }

        if (!is_array($obj)) {
            return null;
        }

        $iss = is_string($obj['iss'] ?? null) ? $obj['iss'] : null;
        $aud = null;
        $rawAud = $obj['aud'] ?? null;
        if (is_string($rawAud)) {
            $aud = $rawAud;
        } elseif (is_array($rawAud)) {
            $list = [];
            $allStrings = true;
            foreach ($rawAud as $item) {
                if (!is_string($item)) {
                    $allStrings = false;
                    break;
                }
                $list[] = $item;
            }
            if ($allStrings) {
                $aud = $list;
            }
        }

        $anon = is_bool($obj['anon'] ?? null) ? $obj['anon'] : null;

        return new UnverifiedJwtPeek($iss, $aud, $anon);
    }

    /**
     * Verifies a JWS signature against a JWK for ES256, RS256, ML-DSA-44, or ML-DSA-65 using ext-openssl.
     *
     * @param string $alg Signing algorithm identifier from the JWT header.
     * @param JwkKey $jwk Matched public JwkKey from the project's JWKS.
     * @param string $signingInput ASCII bytes of "<header_b64>.<payload_b64>".
     * @param string $signature Decoded raw signature bytes.
     * @return bool True when the cryptographic signature is valid; false otherwise.
     * @throws AnonSessionException With status 501 and code 'pqc_runtime_unsupported' when the runtime OpenSSL version does not support ML-DSA-44/ML-DSA-65.
     */
    public static function verifySignatureWithKey(
        string $alg,
        JwkKey $jwk,
        string $signingInput,
        string $signature,
    ): bool {
        if ($alg === 'ES256') {
            return self::verifyEs256($jwk, $signingInput, $signature);
        }

        if ($alg === 'RS256') {
            return self::verifyRs256($jwk, $signingInput, $signature);
        }

        if ($alg === 'ML-DSA-44' || $alg === 'ML-DSA-65') {
            return self::verifyMlDsa($alg, $jwk, $signingInput, $signature);
        }

        return false;
    }

    /**
     * Fetches and replaces the cached JWKS key map from the configured JWKS endpoint.
     *
     * @return void
     * @throws AnonSessionException When the JWKS fetch fails or returns invalid JSON.
     */
    public function refreshKeys(): void
    {
        try {
            $response = $this->transport->send(
                'GET',
                $this->jwksUrl,
                ['Accept' => 'application/jwk-set+json, application/json'],
            );
        } catch (AnonSessionException $e) {
            $this->lastFailedRefreshMs = $this->nowMs();

            throw new AnonSessionException(
                $e->status,
                'jwks_fetch_failed',
                'JWKS fetch failed: ' . $e->getMessage(),
                $e->requestId,
                $e->retryAfter,
                $e,
            );
        }

        if ($response->status < 200 || $response->status >= 300) {
            $this->lastFailedRefreshMs = $this->nowMs();

            throw new AnonSessionException(
                $response->status,
                'jwks_fetch_failed',
                "JWKS fetch failed ({$response->status})",
            );
        }

        try {
            $decoded = json_decode($response->body, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            $this->lastFailedRefreshMs = $this->nowMs();

            throw new AnonSessionException(
                502,
                'jwks_fetch_failed',
                'JWKS JSON parse failed: ' . $e->getMessage(),
                previous: $e,
            );
        }

        if (!is_array($decoded)) {
            $this->lastFailedRefreshMs = $this->nowMs();

            throw new AnonSessionException(502, 'jwks_fetch_failed', 'JWKS response must be a JSON object');
        }

        $next = [];
        $rawKeys = $decoded['keys'] ?? [];
        if (is_array($rawKeys)) {
            foreach ($rawKeys as $entry) {
                if (!is_array($entry)) {
                    continue;
                }
                /** @var array<string, mixed> $entry */
                $jwk = JwkKey::fromArray($entry);
                if ($jwk->kid !== null && $jwk->kid !== '') {
                    $next[$jwk->kid] = $jwk;
                }
            }
        }

        $this->cachedKeys = $next;
        $this->cachedAtMs = $this->nowMs();
        $this->lastFailedRefreshMs = null;
    }

    /**
     * Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer, audience, and subject claims.
     *
     * @param string $token Compact three-segment JWT string (header.payload.signature).
     * @param bool $requireAnon Require the verified JWT payload to include anon === true.
     * @param bool $requireExp Require the verified JWT payload to include a numeric exp claim.
     * @param ?int $nowSec Optional Unix timestamp override in seconds (primarily for deterministic tests).
     * @return array<string, mixed> Verified and decoded JWT claims payload.
     * @throws AnonSessionException When the token is malformed, uses a disallowed algorithm, fails signature verification, or violates claim policies.
     */
    public function verify(
        string $token,
        bool $requireAnon = false,
        bool $requireExp = false,
        ?int $nowSec = null,
    ): array {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            throw new AnonSessionException(401, 'malformed_jwt', 'JWT must have 3 segments');
        }

        [$headerB64, $payloadB64, $sigB64] = $parts;

        $header = self::decodeJsonObjectSegment($headerB64, 'JWT header');
        $headerAlg = is_string($header['alg'] ?? null) ? $header['alg'] : null;
        $headerKid = is_string($header['kid'] ?? null) ? $header['kid'] : null;

        $preCheck = Policy::validateJwtHeaderPolicy($headerAlg, $headerKid, null);
        if (!$preCheck->ok || $headerAlg === null || $headerKid === null) {
            $code = $preCheck->code ?? 'missing_jwt_header';

            throw new AnonSessionException(401, $code, "Invalid JWT header ({$code})");
        }

        $jwk = $this->getKey($headerKid);
        if ($jwk === null) {
            throw new AnonSessionException(401, 'unknown_kid', "Unknown signing key: {$headerKid}");
        }

        $jwkCheck = Policy::validateJwtHeaderPolicy($headerAlg, $headerKid, $jwk->alg);
        if (!$jwkCheck->ok) {
            $code = $jwkCheck->code ?? 'alg_mismatch';

            throw new AnonSessionException(401, $code, 'JWT alg does not match JWK alg');
        }

        $signature = self::base64UrlDecode($sigB64);
        $signingInput = "{$headerB64}.{$payloadB64}";

        $valid = $this->customVerify !== null
            ? ($this->customVerify)($headerAlg, $jwk, $signingInput, $signature)
            : self::verifySignatureWithKey($headerAlg, $jwk, $signingInput, $signature);

        if (!$valid) {
            throw new AnonSessionException(401, 'invalid_signature', 'JWT signature verification failed');
        }

        $claims = self::decodeJsonObjectSegment($payloadB64, 'JWT payload');

        $audMatch = true;
        if ($this->expectedAudience !== null && $this->expectedAudience !== '') {
            $rawAud = $claims['aud'] ?? null;
            if (is_string($rawAud)) {
                $audMatch = $rawAud === $this->expectedAudience;
            } elseif (is_array($rawAud)) {
                $audMatch = in_array($this->expectedAudience, $rawAud, true);
            } else {
                $audMatch = false;
            }
        }

        $expRaw = $claims['exp'] ?? null;
        $nbfRaw = $claims['nbf'] ?? null;
        $exp = (is_int($expRaw) || is_float($expRaw)) ? (int) $expRaw : null;
        $nbf = (is_int($nbfRaw) || is_float($nbfRaw)) ? (int) $nbfRaw : null;
        $iss = is_string($claims['iss'] ?? null) ? $claims['iss'] : null;
        $sub = is_string($claims['sub'] ?? null) ? $claims['sub'] : null;
        $anon = is_bool($claims['anon'] ?? null) ? $claims['anon'] : null;

        $effectiveNow = $nowSec ?? (int) floor(($this->clock)());

        $claimsCheck = Policy::validateJwtClaimsPolicy(
            exp: $exp,
            nbf: $nbf,
            iss: $iss,
            audMatch: $audMatch,
            sub: $sub,
            anon: $anon,
            nowSec: $effectiveNow,
            clockToleranceSec: $this->clockToleranceSeconds,
            expectedIssuer: $this->expectedIssuer,
            requireAudience: $this->expectedAudience !== null && $this->expectedAudience !== '',
            requireAnon: $requireAnon,
            requireExp: $requireExp,
        );

        if (!$claimsCheck->ok) {
            $code = $claimsCheck->code ?? 'invalid_claims';

            throw new AnonSessionException(401, $code, "JWT claim validation failed ({$code})");
        }

        return $claims;
    }

    /**
     * Verifies a compact anonymous JWT (enforcing anon === true and exp) and returns typed AnonJwtClaims.
     *
     * @param string $token Compact anonymous JWT string.
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return AnonJwtClaims
     * @throws AnonSessionException When verification or claim validation fails.
     */
    public function verifyAnonToken(string $token, ?int $nowSec = null): AnonJwtClaims
    {
        $claims = $this->verify($token, requireAnon: true, requireExp: true, nowSec: $nowSec);

        return AnonJwtClaims::fromArray($claims);
    }

    private function nowMs(): float
    {
        return ($this->clock)() * 1000.0;
    }

    private function getKey(string $kid): ?JwkKey
    {
        $nowMs = $this->nowMs();
        $hasKeys = $this->cachedKeys !== [];
        $ageMs = $this->cachedAtMs !== null ? ($nowMs - $this->cachedAtMs) : INF;
        $stale = $this->cachedAtMs === null || $ageMs > $this->cacheTtlMs;
        $inFailureBackoff = $hasKeys
            && $ageMs <= $this->maxStaleMs
            && $this->lastFailedRefreshMs !== null
            && ($nowMs - $this->lastFailedRefreshMs) < $this->failureBackoffMs;

        if ((!$hasKeys || $stale) && !$inFailureBackoff) {
            try {
                $this->refreshKeys();
            } catch (AnonSessionException $e) {
                $stillHasKeys = $this->cachedKeys !== [];
                $stillWithinMaxStale = $this->cachedAtMs !== null
                    && ($this->nowMs() - $this->cachedAtMs) <= $this->maxStaleMs;
                if (!$stillHasKeys || !$stillWithinMaxStale) {
                    throw $e;
                }
            }
        }

        $key = $this->cachedKeys[$kid] ?? null;
        if ($key !== null) {
            return $key;
        }

        $nowMs = $this->nowMs();
        $hasEligibleStaleKeys = $this->cachedKeys !== []
            && $this->cachedAtMs !== null
            && ($nowMs - $this->cachedAtMs) <= $this->maxStaleMs;
        $inFailureBackoffNow = $hasEligibleStaleKeys
            && $this->lastFailedRefreshMs !== null
            && ($nowMs - $this->lastFailedRefreshMs) < $this->failureBackoffMs;
        $canForceRefresh = !$inFailureBackoffNow
            && (
                $this->lastForcedRefreshMs === null
                || ($nowMs - $this->lastForcedRefreshMs) >= $this->kidMissCooldownMs
            );

        if ($canForceRefresh) {
            $this->lastForcedRefreshMs = $nowMs;

            try {
                $this->refreshKeys();
                $key = $this->cachedKeys[$kid] ?? null;
            } catch (AnonSessionException) {
                return null;
            }
        }

        return $key;
    }

    /**
     * @return array<string, mixed>
     */
    private static function decodeJsonObjectSegment(string $segment, string $label): array
    {
        $raw = self::base64UrlDecode($segment);
        $trimmed = ltrim($raw);
        if ($trimmed === '' || $trimmed[0] !== '{') {
            throw new AnonSessionException(401, 'malformed_jwt', "{$label} is not valid base64url JSON");
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new AnonSessionException(
                401,
                'malformed_jwt',
                "{$label} is not valid base64url JSON",
                previous: $e,
            );
        }

        if (!is_array($decoded)) {
            throw new AnonSessionException(401, 'malformed_jwt', "{$label} must be a JSON object");
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    private static function verifyEs256(JwkKey $jwk, string $signingInput, string $signature): bool
    {
        if (
            $jwk->x === null
            || $jwk->x === ''
            || $jwk->y === null
            || $jwk->y === ''
            || ($jwk->crv !== null && $jwk->crv !== '' && $jwk->crv !== 'P-256')
            || strlen($signature) !== 64
        ) {
            return false;
        }

        try {
            $xBytes = self::base64UrlDecode($jwk->x);
            $yBytes = self::base64UrlDecode($jwk->y);
        } catch (AnonSessionException) {
            return false;
        }

        if ($xBytes === '' || strlen($xBytes) > 32 || $yBytes === '' || strlen($yBytes) > 32) {
            return false;
        }

        $r = substr($signature, 0, 32);
        $s = substr($signature, 32, 32);
        if (ltrim($r, "\x00") === '' || ltrim($s, "\x00") === '') {
            return false;
        }

        $x32 = str_pad($xBytes, 32, "\x00", STR_PAD_LEFT);
        $y32 = str_pad($yBytes, 32, "\x00", STR_PAD_LEFT);
        $uncompressedPoint = "\x04" . $x32 . $y32;

        $spkiDer = self::encodeDerSequence(
            self::P256_ALG_ID_DER . self::encodeDerBitString($uncompressedPoint),
        );
        $pem = self::derToPem($spkiDer);

        $pubKey = @openssl_pkey_get_public($pem);
        if ($pubKey === false) {
            return false;
        }

        $derSignature = self::encodeDerSequence(
            self::encodeDerInteger($r) . self::encodeDerInteger($s),
        );

        return @openssl_verify($signingInput, $derSignature, $pubKey, OPENSSL_ALGO_SHA256) === 1;
    }

    private static function verifyRs256(JwkKey $jwk, string $signingInput, string $signature): bool
    {
        if ($jwk->n === null || $jwk->n === '' || $jwk->e === null || $jwk->e === '') {
            return false;
        }

        try {
            $nBytes = self::base64UrlDecode($jwk->n);
            $eBytes = self::base64UrlDecode($jwk->e);
        } catch (AnonSessionException) {
            return false;
        }

        if (ltrim($nBytes, "\x00") === '' || ltrim($eBytes, "\x00") === '') {
            return false;
        }

        $rsaPubKeyDer = self::encodeDerSequence(
            self::encodeDerInteger($nBytes) . self::encodeDerInteger($eBytes),
        );
        $spkiDer = self::encodeDerSequence(
            self::RSA_ALG_ID_DER . self::encodeDerBitString($rsaPubKeyDer),
        );
        $pem = self::derToPem($spkiDer);

        $pubKey = @openssl_pkey_get_public($pem);
        if ($pubKey === false) {
            return false;
        }

        return @openssl_verify($signingInput, $signature, $pubKey, OPENSSL_ALGO_SHA256) === 1;
    }

    private static function verifyMlDsa(
        string $alg,
        JwkKey $jwk,
        string $signingInput,
        string $signature,
    ): bool {
        if ($jwk->kty !== 'AKP' || $jwk->pub === null || $jwk->pub === '') {
            return false;
        }

        try {
            $rawPub = self::base64UrlDecode($jwk->pub);
        } catch (AnonSessionException) {
            return false;
        }

        $expectedLen = $alg === 'ML-DSA-44' ? self::ML_DSA_44_PUB_LENGTH : self::ML_DSA_65_PUB_LENGTH;
        if (strlen($rawPub) !== $expectedLen) {
            return false;
        }

        $prefix = $alg === 'ML-DSA-44' ? self::ML_DSA_44_SPKI_PREFIX : self::ML_DSA_65_SPKI_PREFIX;
        $pem = self::derToPem($prefix . $rawPub);

        $pubKey = @openssl_pkey_get_public($pem);
        if ($pubKey === false) {
            throw new AnonSessionException(
                501,
                'pqc_runtime_unsupported',
                "Runtime OpenSSL does not natively support {$alg}; upgrade to OpenSSL 3.5+ with PHP ML-DSA support or pass a custom verifyAlgorithm callable",
            );
        }

        try {
            $result = @openssl_verify($signingInput, $signature, $pubKey, '');
        } catch (\Throwable $e) {
            throw new AnonSessionException(
                501,
                'pqc_runtime_unsupported',
                "Runtime OpenSSL does not natively support {$alg}; upgrade to OpenSSL 3.5+ with PHP ML-DSA support or pass a custom verifyAlgorithm callable",
                previous: $e,
            );
        }

        if ($result === 1) {
            return true;
        }
        if ($result === 0) {
            return false;
        }

        throw new AnonSessionException(
            501,
            'pqc_runtime_unsupported',
            "Runtime OpenSSL does not natively support {$alg}; upgrade to OpenSSL 3.5+ with PHP ML-DSA support or pass a custom verifyAlgorithm callable",
        );
    }

    private static function encodeDerLength(int $length): string
    {
        if ($length < 0) {
            throw new AnonSessionException(401, 'invalid_signature', 'Negative DER length');
        }
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = '';
        $n = $length;
        while ($n > 0) {
            $bytes = chr($n & 0xff) . $bytes;
            $n >>= 8;
        }

        $lenBytes = strlen($bytes);

        return chr((0x80 | $lenBytes) & 0xff) . $bytes;
    }

    private static function encodeDerInteger(string $unsignedBigEndianBytes): string
    {
        $trimmed = ltrim($unsignedBigEndianBytes, "\x00");
        if ($trimmed === '') {
            $trimmed = "\x00";
        }
        if ((ord($trimmed[0]) & 0x80) !== 0) {
            $trimmed = "\x00" . $trimmed;
        }

        return "\x02" . self::encodeDerLength(strlen($trimmed)) . $trimmed;
    }

    private static function encodeDerSequence(string $content): string
    {
        return "\x30" . self::encodeDerLength(strlen($content)) . $content;
    }

    private static function encodeDerBitString(string $bytes): string
    {
        return "\x03" . self::encodeDerLength(strlen($bytes) + 1) . "\x00" . $bytes;
    }

    private static function derToPem(string $der, string $label = 'PUBLIC KEY'): string
    {
        return "-----BEGIN {$label}-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END {$label}-----\n";
    }
}
