<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Active, minted, or refreshed anonymous session credentials.
 */
final readonly class SessionResult
{
    /**
     * Creates a SessionResult value object.
     *
     * @param string $principalId Canonical principal identifier (prn_...).
     * @param string $accessToken Short-lived signed Bearer JWT.
     * @param int $expiresAt Access token expiry Unix timestamp in seconds.
     * @param ?string $refreshToken Rotating opaque refresh token (asr_...) in bearer mode, or null in cookie mode.
     * @param string $tokenType Token scheme (always 'Bearer').
     * @param ?int $expiresIn Access token lifetime in seconds, if returned by the endpoint.
     * @param ?string $alg Signing algorithm used for $accessToken, if returned by the endpoint.
     * @param bool $deduped True when an existing active principal was returned via dedupe_key.
     * @param ?string $setCookie Optional Set-Cookie header returned by the API (for server-side cookie-mode forwarding).
     */
    public function __construct(
        public string $principalId,
        public string $accessToken,
        public int $expiresAt,
        public ?string $refreshToken = null,
        public string $tokenType = 'Bearer',
        public ?int $expiresIn = null,
        public ?string $alg = null,
        public bool $deduped = false,
        public ?string $setCookie = null,
    ) {
    }

    /**
     * Hydrates a SessionResult from a decoded mint or refresh API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON response payload.
     * @param ?string $setCookie Optional Set-Cookie header captured from the HTTP response.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data, ?string $setCookie = null): self
    {
        $principalId = $data['principal_id'] ?? null;
        $accessToken = $data['access_token'] ?? null;
        $expiresAt = $data['expires_at'] ?? null;

        if (!is_string($principalId) || !is_string($accessToken) || !is_int($expiresAt)) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid session response payload');
        }

        $refreshToken = is_string($data['refresh_token'] ?? null) && $data['refresh_token'] !== ''
            ? $data['refresh_token']
            : null;
        $tokenType = is_string($data['token_type'] ?? null) ? $data['token_type'] : 'Bearer';
        $expiresIn = is_int($data['expires_in'] ?? null) ? $data['expires_in'] : null;
        $alg = is_string($data['alg'] ?? null) ? $data['alg'] : null;
        $deduped = ($data['deduped'] ?? false) === true;

        return new self(
            principalId: $principalId,
            accessToken: $accessToken,
            expiresAt: $expiresAt,
            refreshToken: $refreshToken,
            tokenType: $tokenType,
            expiresIn: $expiresIn,
            alg: $alg,
            deduped: $deduped,
            setCookie: $setCookie,
        );
    }
}
