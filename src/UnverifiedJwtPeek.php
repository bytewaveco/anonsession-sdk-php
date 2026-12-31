<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Unverified claims peeked from a compact JWT payload strictly for pre-verification routing.
 */
final readonly class UnverifiedJwtPeek
{
    /**
     * Creates an UnverifiedJwtPeek value object.
     *
     * @param ?string $iss Unverified iss claim, if present.
     * @param string|list<string>|null $aud Unverified aud claim (single string or list of strings), if present.
     * @param ?bool $anon Unverified anon claim, if present.
     */
    public function __construct(
        public ?string $iss = null,
        public string|array|null $aud = null,
        public ?bool $anon = null,
    ) {
    }
}
