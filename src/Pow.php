<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Stateless SHA-256 Proof-of-Work utilities for AnonSession abuse-protection challenges.
 */
final class Pow
{
    /**
     * Default safety cap on Proof-of-Work hash iterations.
     */
    public const DEFAULT_MAX_ITERATIONS = 10_000_000;

    /**
     * Counts the number of consecutive leading zero bits from the most-significant bit of a binary digest.
     *
     * @param string $digest Raw binary digest bytes (for example a 32-byte SHA-256 output).
     * @return int Total leading zero bits in $digest.
     */
    public static function countLeadingZeroBits(string $digest): int
    {
        $bits = 0;
        $length = strlen($digest);

        for ($i = 0; $i < $length; $i++) {
            $byte = ord($digest[$i]);
            if ($byte === 0) {
                $bits += 8;
            } else {
                return $bits + Policy::leadingZeroBitsByte($byte);
            }
        }

        return $bits;
    }

    /**
     * Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
     *
     * Finds a decimal nonce string such that SHA-256("{$challenge}:{$nonce}") has at least
     * $difficulty leading zero bits (1..32).
     *
     * @param string $challenge Signed challenge string returned by POST /v1/challenges/pow.
     * @param int $difficulty Required leading zero bits (1..32).
     * @param int $maxIterations Maximum hash attempts before aborting (default: 10_000_000).
     * @param int $startNonce Initial non-negative integer nonce to try (default: 0).
     * @return string Decimal nonce string satisfying the challenge difficulty.
     * @throws AnonSessionException When $difficulty or options are invalid, or no solution is found within $maxIterations.
     */
    public static function solvePowChallenge(
        string $challenge,
        int $difficulty,
        int $maxIterations = self::DEFAULT_MAX_ITERATIONS,
        int $startNonce = 0,
    ): string {
        if ($difficulty < 1 || $difficulty > 32) {
            throw new AnonSessionException(
                400,
                'invalid_pow_difficulty',
                "Invalid PoW difficulty: {$difficulty}",
            );
        }

        if ($maxIterations <= 0 || $startNonce < 0) {
            throw new AnonSessionException(
                400,
                'invalid_pow_options',
                'maxIterations must be positive and startNonce must be non-negative',
            );
        }

        $prefix = $challenge . ':';

        for ($i = 0; $i < $maxIterations; $i++) {
            $nonce = (string) ($startNonce + $i);
            $digest = hash('sha256', $prefix . $nonce, true);

            if (self::countLeadingZeroBits($digest) >= $difficulty) {
                return $nonce;
            }
        }

        throw new AnonSessionException(
            500,
            'pow_exhausted',
            "Failed to solve Proof-of-Work within {$maxIterations} iterations",
        );
    }
}
