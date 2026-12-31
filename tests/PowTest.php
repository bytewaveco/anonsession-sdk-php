<?php

declare(strict_types=1);

namespace AnonSession\Tests;

use AnonSession\AnonSessionException;
use AnonSession\Pow;
use PHPUnit\Framework\TestCase;

final class PowTest extends TestCase
{
    public function testCountLeadingZeroBitsOnRawDigests(): void
    {
        self::assertSame(0, Pow::countLeadingZeroBits("\xff\x00"));
        self::assertSame(8, Pow::countLeadingZeroBits("\x00\x80"));
        self::assertSame(12, Pow::countLeadingZeroBits("\x00\x0f\xff"));
        self::assertSame(16, Pow::countLeadingZeroBits("\x00\x00"));
    }

    public function testSolvePowChallengeFindsValidNonce(): void
    {
        $challenge = 'pow_v1_test_challenge';
        $difficulty = 10;

        $nonce = Pow::solvePowChallenge($challenge, $difficulty, maxIterations: 100_000);
        self::assertMatchesRegularExpression('/^\d+$/', $nonce);

        $digest = hash('sha256', "{$challenge}:{$nonce}", true);
        self::assertGreaterThanOrEqual($difficulty, Pow::countLeadingZeroBits($digest));
    }

    public function testSolvePowChallengeRespectsStartNonce(): void
    {
        $challenge = 'pow_v1_start_nonce';
        $nonce = Pow::solvePowChallenge($challenge, 8, maxIterations: 100_000, startNonce: 5_000);

        self::assertGreaterThanOrEqual(5_000, (int) $nonce);
        $digest = hash('sha256', "{$challenge}:{$nonce}", true);
        self::assertGreaterThanOrEqual(8, Pow::countLeadingZeroBits($digest));
    }

    public function testSolvePowChallengeRejectsInvalidDifficulty(): void
    {
        $this->expectException(AnonSessionException::class);

        try {
            Pow::solvePowChallenge('chg', 0);
        } catch (AnonSessionException $e) {
            self::assertSame(400, $e->status);
            self::assertSame('invalid_pow_difficulty', $e->errorCode);

            throw $e;
        }
    }

    public function testSolvePowChallengeThrowsWhenMaxIterationsExhausted(): void
    {
        $this->expectException(AnonSessionException::class);

        try {
            Pow::solvePowChallenge('impossible_within_one_step', 32, maxIterations: 2);
        } catch (AnonSessionException $e) {
            self::assertSame(500, $e->status);
            self::assertSame('pow_exhausted', $e->errorCode);

            throw $e;
        }
    }
}
