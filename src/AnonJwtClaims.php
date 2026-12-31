<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Verified claims embedded inside an AnonSession anonymous access JWT.
 */
final readonly class AnonJwtClaims
{
    /**
     * Creates an AnonJwtClaims value object.
     *
     * @param string $iss Project issuer URL (https://<host>/v1/projects/<project_id>).
     * @param string $sub Stable canonical principal identifier (prn_...).
     * @param string|list<string> $aud Target project identifier (prj_...) or audience list.
     * @param int $iat Issued-at Unix timestamp in seconds.
     * @param int $exp Expiration Unix timestamp in seconds.
     * @param string $jti Unique JWT identifier (tok_...).
     * @param bool $anon Discriminator marking this JWT as an anonymous session token (always true).
     * @param string $sid Refresh-token family/session identifier (rfs_...).
     * @param array<string, mixed> $ctx Server-controlled immutable context object stamped into the JWT.
     * @param ?int $nbf Optional not-before Unix timestamp in seconds.
     * @param array<string, mixed> $rawClaims Full decoded raw claims map.
     */
    public function __construct(
        public string $iss,
        public string $sub,
        public string|array $aud,
        public int $iat,
        public int $exp,
        public string $jti,
        public bool $anon,
        public string $sid,
        public array $ctx,
        public ?int $nbf = null,
        public array $rawClaims = [],
    ) {
    }

    /**
     * Builds an AnonJwtClaims instance from verified JWT payload claims.
     *
     * @param array<string, mixed> $claims Verified decoded JWT claims.
     * @return self
     */
    public static function fromArray(array $claims): self
    {
        $rawAud = $claims['aud'] ?? '';
        $aud = '';
        if (is_string($rawAud)) {
            $aud = $rawAud;
        } elseif (is_array($rawAud)) {
            $audList = [];
            foreach ($rawAud as $item) {
                if (is_string($item)) {
                    $audList[] = $item;
                }
            }
            $aud = $audList;
        }

        $rawCtx = $claims['ctx'] ?? [];
        /** @var array<string, mixed> $ctx */
        $ctx = is_array($rawCtx) ? $rawCtx : [];

        $iatRaw = $claims['iat'] ?? 0;
        $expRaw = $claims['exp'] ?? 0;
        $nbfRaw = $claims['nbf'] ?? null;

        return new self(
            iss: is_string($claims['iss'] ?? null) ? $claims['iss'] : '',
            sub: is_string($claims['sub'] ?? null) ? $claims['sub'] : '',
            aud: $aud,
            iat: is_int($iatRaw) || is_float($iatRaw) ? (int) $iatRaw : 0,
            exp: is_int($expRaw) || is_float($expRaw) ? (int) $expRaw : 0,
            jti: is_string($claims['jti'] ?? null) ? $claims['jti'] : '',
            anon: ($claims['anon'] ?? null) === true,
            sid: is_string($claims['sid'] ?? null) ? $claims['sid'] : '',
            ctx: $ctx,
            nbf: is_int($nbfRaw) || is_float($nbfRaw) ? (int) $nbfRaw : null,
            rawClaims: $claims,
        );
    }
}
