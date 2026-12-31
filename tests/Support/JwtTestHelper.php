<?php

declare(strict_types=1);

namespace AnonSession\Tests\Support;

use AnonSession\JwksVerifier;

/**
 * OpenSSL test helper for generating real ES256 and RS256 keypairs, JWKs, and signed compact JWTs.
 */
final class JwtTestHelper
{
    /**
     * Generates a fresh ES256 (P-256) keypair and matching RFC 7517 JWK array.
     *
     * @param string $kid Key identifier.
     * @return array{privateKey: \OpenSSLAsymmetricKey, jwk: array<string, string>}
     */
    public static function generateEs256KeyPair(string $kid): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        if ($key === false) {
            throw new \RuntimeException('Failed to generate P-256 keypair');
        }

        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || !is_array($details['ec'] ?? null)) {
            throw new \RuntimeException('Failed to extract EC key details');
        }

        $x = $details['ec']['x'] ?? null;
        $y = $details['ec']['y'] ?? null;
        if (!is_string($x) || !is_string($y)) {
            throw new \RuntimeException('Missing EC coordinates');
        }

        return [
            'privateKey' => $key,
            'jwk' => [
                'kty' => 'EC',
                'kid' => $kid,
                'alg' => 'ES256',
                'use' => 'sig',
                'crv' => 'P-256',
                'x' => JwksVerifier::base64UrlEncode(str_pad($x, 32, "\x00", STR_PAD_LEFT)),
                'y' => JwksVerifier::base64UrlEncode(str_pad($y, 32, "\x00", STR_PAD_LEFT)),
            ],
        ];
    }

    /**
     * Generates a fresh 2048-bit RS256 keypair and matching RFC 7517 JWK array.
     *
     * @param string $kid Key identifier.
     * @return array{privateKey: \OpenSSLAsymmetricKey, jwk: array<string, string>}
     */
    public static function generateRs256KeyPair(string $kid): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);
        if ($key === false) {
            throw new \RuntimeException('Failed to generate RSA keypair');
        }

        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || !is_array($details['rsa'] ?? null)) {
            throw new \RuntimeException('Failed to extract RSA key details');
        }

        $n = $details['rsa']['n'] ?? null;
        $e = $details['rsa']['e'] ?? null;
        if (!is_string($n) || !is_string($e)) {
            throw new \RuntimeException('Missing RSA modulus/exponent');
        }

        return [
            'privateKey' => $key,
            'jwk' => [
                'kty' => 'RSA',
                'kid' => $kid,
                'alg' => 'RS256',
                'use' => 'sig',
                'n' => JwksVerifier::base64UrlEncode($n),
                'e' => JwksVerifier::base64UrlEncode($e),
            ],
        ];
    }

    /**
     * Signs a compact JWT with an ES256 private key (emitting standard 64-byte IEEE P1363 signature).
     *
     * @param array<string, mixed> $header JWT header object.
     * @param array<string, mixed> $payload JWT claims payload object.
     * @param \OpenSSLAsymmetricKey $privateKey P-256 private key.
     * @return string Compact JWS string.
     */
    public static function signEs256Jwt(
        array $header,
        array $payload,
        \OpenSSLAsymmetricKey $privateKey,
    ): string {
        $headerB64 = JwksVerifier::base64UrlEncode(json_encode($header, JSON_THROW_ON_ERROR));
        $payloadB64 = JwksVerifier::base64UrlEncode(json_encode($payload, JSON_THROW_ON_ERROR));
        $signingInput = "{$headerB64}.{$payloadB64}";

        $derSig = '';
        if (!openssl_sign($signingInput, $derSig, $privateKey, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('OpenSSL ES256 signing failed');
        }

        $p1363 = self::derToP1363($derSig);

        return "{$signingInput}." . JwksVerifier::base64UrlEncode($p1363);
    }

    /**
     * Signs a compact JWT with an RS256 private key (PKCS#1 v1.5 + SHA-256).
     *
     * @param array<string, mixed> $header JWT header object.
     * @param array<string, mixed> $payload JWT claims payload object.
     * @param \OpenSSLAsymmetricKey $privateKey RSA private key.
     * @return string Compact JWS string.
     */
    public static function signRs256Jwt(
        array $header,
        array $payload,
        \OpenSSLAsymmetricKey $privateKey,
    ): string {
        $headerB64 = JwksVerifier::base64UrlEncode(json_encode($header, JSON_THROW_ON_ERROR));
        $payloadB64 = JwksVerifier::base64UrlEncode(json_encode($payload, JSON_THROW_ON_ERROR));
        $signingInput = "{$headerB64}.{$payloadB64}";

        $signature = '';
        if (!openssl_sign($signingInput, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('OpenSSL RS256 signing failed');
        }

        return "{$signingInput}." . JwksVerifier::base64UrlEncode($signature);
    }

    /**
     * Builds a compact JWT with arbitrary raw signature bytes (for PQC custom verifiers or negative tests).
     *
     * @param array<string, mixed> $header JWT header object.
     * @param array<string, mixed> $payload JWT claims payload object.
     * @param string $rawSignature Raw binary signature bytes.
     * @return string Compact JWS string.
     */
    public static function buildJwtWithSignature(
        array $header,
        array $payload,
        string $rawSignature,
    ): string {
        $headerB64 = JwksVerifier::base64UrlEncode(json_encode($header, JSON_THROW_ON_ERROR));
        $payloadB64 = JwksVerifier::base64UrlEncode(json_encode($payload, JSON_THROW_ON_ERROR));

        return "{$headerB64}.{$payloadB64}." . JwksVerifier::base64UrlEncode($rawSignature);
    }

    private static function derToP1363(string $der): string
    {
        $offset = 0;
        if (ord($der[$offset]) !== 0x30) {
            throw new \RuntimeException('Invalid ECDSA DER signature: missing SEQUENCE');
        }
        $offset++;

        $seqLen = ord($der[$offset++]);
        if (($seqLen & 0x80) !== 0) {
            $offset += ($seqLen & 0x7f);
        }

        if (ord($der[$offset++]) !== 0x02) {
            throw new \RuntimeException('Invalid ECDSA DER signature: missing INTEGER r');
        }
        $rLen = ord($der[$offset++]);
        $r = substr($der, $offset, $rLen);
        $offset += $rLen;

        if (ord($der[$offset++]) !== 0x02) {
            throw new \RuntimeException('Invalid ECDSA DER signature: missing INTEGER s');
        }
        $sLen = ord($der[$offset++]);
        $s = substr($der, $offset, $sLen);

        $r32 = str_pad(ltrim($r, "\x00"), 32, "\x00", STR_PAD_LEFT);
        $s32 = str_pad(ltrim($s, "\x00"), 32, "\x00", STR_PAD_LEFT);

        return $r32 . $s32;
    }
}
