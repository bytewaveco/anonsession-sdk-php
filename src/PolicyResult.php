<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Immutable result returned by Policy validation predicates.
 */
final readonly class PolicyResult
{
    /**
     * Creates a PolicyResult.
     *
     * @param bool $ok True when validation succeeded; false when rejected.
     * @param ?string $code Exact machine-readable rejection reason when $ok is false, otherwise null.
     */
    public function __construct(
        public bool $ok,
        public ?string $code = null,
    ) {
    }

    /**
     * Creates a passing policy result.
     *
     * @return self
     */
    public static function pass(): self
    {
        return new self(true, null);
    }

    /**
     * Creates a failing policy result with a machine-readable rejection code.
     *
     * @param string $code Machine-readable rejection code.
     * @return self
     */
    public static function fail(string $code): self
    {
        return new self(false, $code);
    }
}
