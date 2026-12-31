<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP keys).
 */
final readonly class JwkKey
{
    /**
     * Creates a JwkKey value object.
     *
     * @param string $kty Key type ('EC', 'RSA', or RFC 9964 'AKP' for ML-DSA).
     * @param ?string $kid Key identifier matched against the JWT header kid.
     * @param ?string $alg Intended signing algorithm ('ES256', 'RS256', 'ML-DSA-44', 'ML-DSA-65').
     * @param ?string $use Intended key use (typically 'sig').
     * @param ?string $crv Elliptic curve name for EC keys (for example 'P-256').
     * @param ?string $x Base64url-encoded EC x coordinate.
     * @param ?string $y Base64url-encoded EC y coordinate.
     * @param ?string $n Base64url-encoded RSA modulus.
     * @param ?string $e Base64url-encoded RSA public exponent.
     * @param ?string $pub Base64url-encoded RFC 9964 AKP raw public key for ML-DSA-44 or ML-DSA-65.
     */
    public function __construct(
        public string $kty,
        public ?string $kid = null,
        public ?string $alg = null,
        public ?string $use = null,
        public ?string $crv = null,
        public ?string $x = null,
        public ?string $y = null,
        public ?string $n = null,
        public ?string $e = null,
        public ?string $pub = null,
    ) {
    }

    /**
     * Hydrates a JwkKey from a decoded JWKS key array.
     *
     * @param array<string, mixed> $data Decoded JWK JSON object.
     * @return self
     */
    public static function fromArray(array $data): self
    {
        return new self(
            kty: is_string($data['kty'] ?? null) ? $data['kty'] : '',
            kid: is_string($data['kid'] ?? null) ? $data['kid'] : null,
            alg: is_string($data['alg'] ?? null) ? $data['alg'] : null,
            use: is_string($data['use'] ?? null) ? $data['use'] : null,
            crv: is_string($data['crv'] ?? null) ? $data['crv'] : null,
            x: is_string($data['x'] ?? null) ? $data['x'] : null,
            y: is_string($data['y'] ?? null) ? $data['y'] : null,
            n: is_string($data['n'] ?? null) ? $data['n'] : null,
            e: is_string($data['e'] ?? null) ? $data['e'] : null,
            pub: is_string($data['pub'] ?? null) ? $data['pub'] : null,
        );
    }
}
