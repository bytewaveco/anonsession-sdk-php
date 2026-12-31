<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Stateless SHA-256 Proof-of-Work challenge returned by POST /v1/challenges/pow.
 */
final readonly class PowChallenge
{
    /**
     * Creates a PowChallenge value object.
     *
     * @param string $challenge HMAC-signed challenge string bound to project, difficulty, and expiry.
     * @param int $difficulty Required number of leading zero bits in SHA-256("<challenge>:<nonce>").
     * @param string $algorithm Proof-of-Work algorithm identifier (for example 'sha256-leading-zero-bits').
     * @param int $expiresAt Unix timestamp (seconds) after which this challenge expires.
     */
    public function __construct(
        public string $challenge,
        public int $difficulty,
        public string $algorithm,
        public int $expiresAt,
    ) {
    }

    /**
     * Hydrates a PowChallenge from a decoded API JSON object.
     *
     * @param array<string, mixed> $data Decoded JSON object from POST /v1/challenges/pow.
     * @return self
     * @throws AnonSessionException When required fields are missing or malformed.
     */
    public static function fromArray(array $data): self
    {
        $challenge = $data['challenge'] ?? null;
        $difficulty = $data['difficulty'] ?? null;
        $algorithm = $data['algorithm'] ?? 'sha256-leading-zero-bits';
        $expiresAt = $data['expires_at'] ?? null;

        if (!is_string($challenge) || !is_int($difficulty) || !is_string($algorithm) || !is_int($expiresAt)) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid PowChallenge response payload');
        }

        return new self($challenge, $difficulty, $algorithm, $expiresAt);
    }
}
