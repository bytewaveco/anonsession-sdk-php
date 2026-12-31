<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Non-invasive, provider-agnostic server SDK for AnonSession.
 *
 * Verifies anonymous JWTs locally with zero network hops, pairs with any existing auth library
 * (or no auth at all) via resolve()/resolveHeaders(), runs all four atomic claim flows via claim(),
 * and verifies signed webhook events via verifyWebhook()/handleWebhook().
 */
final class AnonSessionServer
{
    /**
     * In-memory provider-link cache TTL in milliseconds (60 seconds).
     */
    public const LINK_CACHE_TTL_MS = 60_000;

    private readonly AnonHttpClient $http;

    private readonly JwksVerifier $jwks;

    private readonly ?string $webhookSecret;

    /**
     * @var ?\Closure(PromoteHookEvent): void
     */
    private readonly ?\Closure $onPromote;

    /**
     * @var ?\Closure(MergeHookEvent): void
     */
    private readonly ?\Closure $onMerge;

    private readonly bool $runHooksOnReplay;

    /**
     * @var \Closure(): float
     */
    private readonly \Closure $clock;

    /**
     * @var array<string, array{principalId: string, cachedAtMs: float}>
     */
    private array $resolvedLinkCache = [];

    /**
     * Creates a provider-agnostic AnonSessionServer bound to your project.
     *
     * @param string $projectId Project identifier (prj_...) used for JWKS discovery and JWT aud validation.
     * @param string $secretKey Project secret key (sk_...) used for privileged server-side API calls.
     * @param string $baseUrl Base URL of the AnonSession API (default: https://api.anonsession.com).
     * @param ?string $expectedIssuer Optional expected JWT iss claim override (default: "{$baseUrl}/v1/projects/{$projectId}").
     * @param ?string $webhookSecret Optional default webhook signing secret (whsec_...) for verifyWebhook()/handleWebhook().
     * @param ?callable(PromoteHookEvent): void $onPromote Optional hook invoked when a new account adopts an anonymous principal.
     * @param ?callable(MergeHookEvent): void $onMerge Optional hook invoked when a guest merges into an existing account.
     * @param bool $runHooksOnReplay Whether to run onPromote/onMerge on idempotent replays (default: true for retry recovery).
     * @param ?HttpTransportInterface $httpTransport Optional stateless HTTP transport (defaults to CurlHttpTransport).
     * @param ?callable(string, JwkKey, string, string): bool $verifyAlgorithm Optional custom JWT signature verifier callback.
     * @param ?callable(): float $clock Optional clock provider returning Unix timestamp in seconds as float (defaults to microtime(true)).
     * @param int $clockToleranceSeconds Allowed JWT clock-skew tolerance in seconds (default: 30).
     */
    public function __construct(
        string $projectId,
        string $secretKey,
        string $baseUrl = AnonSession::DEFAULT_BASE_URL,
        ?string $expectedIssuer = null,
        ?string $webhookSecret = null,
        ?callable $onPromote = null,
        ?callable $onMerge = null,
        bool $runHooksOnReplay = true,
        ?HttpTransportInterface $httpTransport = null,
        ?callable $verifyAlgorithm = null,
        ?callable $clock = null,
        int $clockToleranceSeconds = JwksVerifier::DEFAULT_CLOCK_TOLERANCE_SECONDS,
    ) {
        $normalizedBaseUrl = rtrim($baseUrl, '/');
        $transport = $httpTransport ?? new CurlHttpTransport();
        $clockFn = $clock !== null ? $clock(...) : static fn (): float => microtime(true);

        $this->http = new AnonHttpClient(
            apiKey: $secretKey,
            baseUrl: $normalizedBaseUrl,
            transport: $transport,
            persistCookies: false,
        );
        $this->jwks = new JwksVerifier(
            jwksUrl: "{$normalizedBaseUrl}/v1/projects/{$projectId}/.well-known/jwks.json",
            expectedIssuer: $expectedIssuer ?? "{$normalizedBaseUrl}/v1/projects/{$projectId}",
            expectedAudience: $projectId,
            clockToleranceSeconds: $clockToleranceSeconds,
            transport: $transport,
            verifyAlgorithm: $verifyAlgorithm,
            clock: $clockFn,
        );
        $this->webhookSecret = $webhookSecret;
        $this->onPromote = $onPromote !== null ? $onPromote(...) : null;
        $this->onMerge = $onMerge !== null ? $onMerge(...) : null;
        $this->runHooksOnReplay = $runHooksOnReplay;
        $this->clock = $clockFn;
    }

    /**
     * Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing anon === true, exp, iss, and aud.
     *
     * @param string $token Compact anonymous JWT string.
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return AnonJwtClaims
     * @throws AnonSessionException When the token is malformed, expired, not anonymous, or fails signature/claim checks.
     */
    public function verifyToken(string $token, ?int $nowSec = null): AnonJwtClaims
    {
        return $this->jwks->verifyAnonToken($token, $nowSec);
    }

    /**
     * Extracts and locally verifies an anonymous Authorization: Bearer JWT from incoming request headers.
     *
     * Returns null when the Authorization header is missing, not Bearer, or fails verification.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return ?VerifiedSession
     */
    public function verifyHeaders(array $headers, ?int $nowSec = null): ?VerifiedSession
    {
        $bearer = AnonHttpClient::extractBearerFromHeaders($headers);
        if ($bearer === null) {
            return null;
        }

        try {
            $claims = $this->verifyToken($bearer, $nowSec);
        } catch (AnonSessionException) {
            return null;
        }

        return new VerifiedSession(
            principalId: $claims->sub,
            context: $claims->ctx,
            expiresAt: $claims->exp,
            claims: $claims,
        );
    }

    /**
     * Resolves a single canonical ResolveResult by pairing an optional authenticated user with local JWKS verification
     * and the provider_links graph.
     *
     * Authenticated users always take precedence over anonymous tokens. When $authenticatedUser->externalId
     * starts with 'prn_', /v1/principals/resolve is skipped completely.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param ?AuthenticatedUser $authenticatedUser Optional authenticated user from your auth system.
     * @return ?ResolveResult Unified authenticated or anonymous session, or null when neither is present.
     * @throws AnonSessionException When provider link resolution fails and no cached fallback exists.
     */
    public function resolveHeaders(
        array $headers,
        ?AuthenticatedUser $authenticatedUser = null,
    ): ?ResolveResult {
        if (
            $authenticatedUser !== null
            && Policy::selectSessionKind(true, false) === 'authenticated'
        ) {
            $canonicalExt = Policy::isCanonicalPrincipalId($authenticatedUser->externalId)
                ? $authenticatedUser->externalId
                : null;

            $resolvedLink = $canonicalExt === null
                ? $this->resolveCanonicalPrincipalId($authenticatedUser->provider, $authenticatedUser->userId)
                : null;

            $principalId = Policy::resolveAuthenticatedPrincipalId(
                $canonicalExt,
                $resolvedLink,
                $authenticatedUser->userId,
            );

            return ResolveResult::authenticated(
                principalId: $principalId,
                principalLinked: $canonicalExt !== null || $resolvedLink !== null,
                user: $authenticatedUser,
            );
        }

        $guest = $this->verifyHeaders($headers);
        if ($guest === null) {
            return null;
        }

        return ResolveResult::anonymous($guest);
    }

    /**
     * Alias for resolveHeaders() resolving a canonical session from request headers and an optional authenticated user.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param ?AuthenticatedUser $authenticatedUser Optional authenticated user from your auth system.
     * @return ?ResolveResult
     * @throws AnonSessionException When provider link resolution fails and no cached fallback exists.
     */
    public function resolve(
        array $headers,
        ?AuthenticatedUser $authenticatedUser = null,
    ): ?ResolveResult {
        return $this->resolveHeaders($headers, $authenticatedUser);
    }

    /**
     * Mints an anonymous session from a trusted backend using sk_... (bypasses Turnstile, PoW, and IP rate limits).
     *
     * @param 'bearer'|'cookie' $transport Refresh-token transport mode (default: 'bearer').
     * @param ?array<string, mixed> $context Optional trusted server-controlled context stamped into JWT ctx (max 512 bytes serialized).
     * @param ?string $dedupeKey Optional deterministic deduplication key returning the same active principal across reconnects.
     * @return SessionResult Minted session credentials including any Set-Cookie header to forward to the browser.
     * @throws AnonSessionException When the API rejects the request.
     */
    public function mintSession(
        string $transport = AnonSession::TRANSPORT_BEARER,
        ?array $context = null,
        ?string $dedupeKey = null,
    ): SessionResult {
        $body = ['transport' => $transport];
        if ($context !== null) {
            $body['context_json'] = AnonHttpClient::encodeJsonObject($context);
        }
        if ($dedupeKey !== null && $dedupeKey !== '') {
            $body['dedupe_key'] = $dedupeKey;
        }

        $res = $this->http->request('POST', '/v1/sessions', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty mintSession response body');
        }

        return SessionResult::fromArray($res['data'], $res['response']->getHeader('set-cookie'));
    }

    /**
     * Shallow-merges server-controlled context_json stored on an active anonymous principal.
     *
     * @param string $principalId Target anonymous principal identifier (prn_...).
     * @param array<string, mixed> $context JSON context patch to merge (max 512 bytes serialized).
     * @return Principal Updated principal record.
     * @throws AnonSessionException When the principal is not found or context exceeds size limits.
     */
    public function updateContext(string $principalId, array $context): Principal
    {
        $res = $this->http->request(
            'PATCH',
            "/v1/principals/{$principalId}/context",
            ['context_json' => AnonHttpClient::encodeJsonObject($context)],
        );
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty updateContext response body');
        }

        return Principal::fromArray($res['data']);
    }

    /**
     * Fetches status, merge pointer, and metadata for a principal (GET /v1/principals/:id).
     *
     * @param string $principalId Target principal identifier (prn_...).
     * @return Principal
     * @throws AnonSessionException When the principal does not exist or the request fails.
     */
    public function getPrincipal(string $principalId): Principal
    {
        $res = $this->http->request('GET', "/v1/principals/{$principalId}");
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty getPrincipal response body');
        }

        return Principal::fromArray($res['data']);
    }

    /**
     * Revokes a principal and all of its active refresh-token families (POST /v1/principals/:id/revoke).
     *
     * @param string $principalId Target principal identifier (prn_...).
     * @return void
     * @throws AnonSessionException When revocation fails.
     */
    public function revokePrincipal(string $principalId): void
    {
        $this->http->request('POST', "/v1/principals/{$principalId}/revoke");
    }

    /**
     * Resolves a (provider, userId) pair to its canonical AnonSession principal_id via POST /v1/principals/resolve.
     *
     * @param string $provider Auth provider slug (for example 'workos', 'clerk', 'twitch').
     * @param string $userId User identifier in your auth system.
     * @return ProviderResolveResult
     * @throws AnonSessionException When the API request fails.
     */
    public function resolveProviderUser(string $provider, string $userId): ProviderResolveResult
    {
        $res = $this->http->request('POST', '/v1/principals/resolve', [
            'provider' => $provider,
            'provider_user_id' => $userId,
        ]);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty resolveProviderUser response body');
        }

        return ProviderResolveResult::fromArray($res['data']);
    }

    /**
     * Starts a Flow A redirect claim intent bound to the visitor's anonymous session.
     *
     * Extracts ONLY the as_refresh cookie from $headers (when $refreshToken is omitted) into
     * JSON body refresh_token and NEVER forwards arbitrary incoming Cookie headers.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param ?string $refreshToken Optional explicit opaque refresh token override.
     * @return RedirectClaim
     * @throws AnonSessionException When the API rejects the claim intent.
     */
    public function startRedirectClaim(array $headers = [], ?string $refreshToken = null): RedirectClaim
    {
        $token = $refreshToken ?? AnonHttpClient::extractCookieFromHeaders($headers, 'as_refresh');
        $body = [];
        if ($token !== null && $token !== '') {
            $body['refresh_token'] = $token;
        }

        $res = $this->http->request('POST', '/v1/claims/redirect', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty startRedirectClaim response body');
        }

        return RedirectClaim::fromArray($res['data']);
    }

    /**
     * Creates a Flow D long-lived deferred claim token (dct_...) suitable for receipt emails or SMS links.
     *
     * @param string $principalId Active anonymous principal identifier (prn_...).
     * @param ?int $ttlSeconds Optional custom token lifetime in seconds.
     * @param ?string $expectedEmail Optional email address enforced when the deferred receipt link is redeemed.
     * @return DeferredClaim
     * @throws AnonSessionException When deferred claim creation fails.
     */
    public function createDeferredClaim(
        string $principalId,
        ?int $ttlSeconds = null,
        ?string $expectedEmail = null,
    ): DeferredClaim {
        $body = ['principal_id' => $principalId];
        if ($ttlSeconds !== null && $ttlSeconds > 0) {
            $body['ttl_seconds'] = $ttlSeconds;
        }
        if ($expectedEmail !== null && $expectedEmail !== '') {
            $body['expected_email'] = $expectedEmail;
        }

        $res = $this->http->request('POST', '/v1/claims/deferred', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty createDeferredClaim response body');
        }

        return DeferredClaim::fromArray($res['data']);
    }

    /**
     * Atomically claims an anonymous principal into an authenticated user account across all four claim modes:
     * - Pass $state for Flow A ('redirect').
     * - Pass $claimCode for Flow C ('handoff').
     * - Pass $deferredToken for Flow D ('deferred').
     * - Omit all three for Flow B ('embedded'), reading as_refresh from $headers or $refreshToken.
     *
     * Never forwards arbitrary incoming Cookie headers — extracts only as_refresh into JSON body refresh_token.
     * Only sends verified_email on deferred claims when Policy::canSendVerifiedEmail() passes.
     *
     * @param AuthenticatedUser $user Authenticated user details from your auth system.
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers (for reading as_refresh on redirect/embedded flows).
     * @param ?string $state Flow A opaque OAuth state parameter.
     * @param ?string $claimCode Flow C human-entered claim code (XXXX-YYYY).
     * @param ?string $deferredToken Flow D one-time deferred claim token (dct_...).
     * @param bool $skipEmailCheck Flow D flag bypassing the expected_email check when true.
     * @param ?string $refreshToken Optional explicit opaque refresh token override for Flow A/B.
     * @return ClaimResult
     * @throws AnonSessionException When proof validation, email verification, or claim completion fails.
     */
    public function claim(
        AuthenticatedUser $user,
        array $headers = [],
        ?string $state = null,
        ?string $claimCode = null,
        ?string $deferredToken = null,
        bool $skipEmailCheck = false,
        ?string $refreshToken = null,
    ): ClaimResult {
        $token = $refreshToken ?? AnonHttpClient::extractCookieFromHeaders($headers, 'as_refresh');
        $providerHadExternalId = Policy::isCanonicalPrincipalId($user->externalId);

        $body = [
            'provider' => $user->provider,
            'provider_user_id' => $user->userId,
            'provider_had_external_id' => $providerHadExternalId,
        ];

        if ($state !== null && $state !== '') {
            $body['mode'] = AnonSession::CLAIM_MODE_REDIRECT;
            $body['state'] = $state;
            if ($token !== null && $token !== '') {
                $body['refresh_token'] = $token;
            }
        } elseif ($claimCode !== null && $claimCode !== '') {
            $body['mode'] = AnonSession::CLAIM_MODE_HANDOFF;
            $body['claim_code'] = $claimCode;
        } elseif ($deferredToken !== null && $deferredToken !== '') {
            $body['mode'] = AnonSession::CLAIM_MODE_DEFERRED;
            $body['deferred_token'] = $deferredToken;
            $body['skip_email_check'] = $skipEmailCheck;
            if (Policy::canSendVerifiedEmail($user->email, $user->emailVerified)) {
                $body['verified_email'] = Policy::extractVerifiedEmail($user->email, $user->emailVerified);
            }
        } else {
            $body['mode'] = AnonSession::CLAIM_MODE_EMBEDDED;
            if ($token !== null && $token !== '') {
                $body['refresh_token'] = $token;
            }
        }

        $res = $this->http->request('POST', '/v1/claims/complete', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty claim response body');
        }

        $outcome = ClaimOutcome::fromArray($res['data']);
        $context = AnonHttpClient::parseContextJson($outcome->contextJson);

        $this->resolvedLinkCache["{$user->provider}:{$user->userId}"] = [
            'principalId' => $outcome->principalId,
            'cachedAtMs' => ($this->clock)() * 1000.0,
        ];

        if (!$outcome->idempotentReplay || $this->runHooksOnReplay) {
            if ($outcome->outcome === 'promoted' && $this->onPromote !== null) {
                ($this->onPromote)(new PromoteHookEvent(
                    principalId: $outcome->principalId,
                    provider: $user->provider,
                    userId: $user->userId,
                    context: $context,
                    shouldWriteExternalId: $outcome->shouldWriteExternalId,
                    outcome: $outcome,
                ));
            } elseif (
                $outcome->outcome === 'merged'
                && $outcome->mergedFromPrincipalId !== null
                && $this->onMerge !== null
            ) {
                ($this->onMerge)(new MergeHookEvent(
                    fromPrincipalId: $outcome->mergedFromPrincipalId,
                    toPrincipalId: $outcome->principalId,
                    provider: $user->provider,
                    userId: $user->userId,
                    context: $context,
                    outcome: $outcome,
                ));
            }
        }

        return new ClaimResult(
            outcome: $outcome->outcome,
            principalId: $outcome->principalId,
            mergedFromPrincipalId: $outcome->mergedFromPrincipalId,
            provider: $outcome->provider,
            userId: $outcome->providerUserId,
            context: $context,
            shouldWriteExternalId: $outcome->shouldWriteExternalId,
            idempotentReplay: $outcome->idempotentReplay,
            clearCookieHeader: $res['response']->getHeader('set-cookie'),
            raw: $outcome,
        );
    }

    /**
     * Verifies an incoming webhook request using the configured webhook secret (or an explicit $secret override).
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param string $rawBody Exact raw HTTP request body received over the wire.
     * @param ?string $secret Optional webhook secret override (defaults to configured webhookSecret).
     * @param int $toleranceSeconds Maximum allowed timestamp drift in seconds (default: 300).
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return WebhookEvent
     * @throws AnonSessionException When no webhook secret is configured, signature fails, or payload is invalid.
     */
    public function verifyWebhook(
        array $headers,
        string $rawBody,
        ?string $secret = null,
        int $toleranceSeconds = Webhook::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSec = null,
    ): WebhookEvent {
        $effectiveSecret = ($secret !== null && $secret !== '') ? $secret : $this->webhookSecret;
        if ($effectiveSecret === null || $effectiveSecret === '') {
            throw new AnonSessionException(
                500,
                'missing_webhook_secret',
                'Pass webhookSecret to AnonSessionServer or pass $secret to verifyWebhook()',
            );
        }

        return Webhook::verifyWebhookRequest($headers, $rawBody, $effectiveSecret, $toleranceSeconds, $nowSec);
    }

    /**
     * Verifies an incoming webhook request and dispatches it to matching typed event handlers.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param string $rawBody Exact raw HTTP request body received over the wire.
     * @param ?callable(WebhookEvent): void $onPromoted Handler invoked for principal.promoted events.
     * @param ?callable(WebhookEvent): void $onMerged Handler invoked for principal.merged events.
     * @param ?callable(WebhookEvent): void $onExpired Handler invoked for principal.expired events.
     * @param ?callable(WebhookEvent): void $onEvent Catch-all handler invoked after any specific handler.
     * @param ?string $secret Optional webhook secret override (defaults to configured webhookSecret).
     * @param int $toleranceSeconds Maximum allowed timestamp drift in seconds (default: 300).
     * @param ?int $nowSec Optional Unix timestamp override in seconds.
     * @return WebhookEvent
     * @throws AnonSessionException When no webhook secret is configured, signature fails, or payload is invalid.
     */
    public function handleWebhook(
        array $headers,
        string $rawBody,
        ?callable $onPromoted = null,
        ?callable $onMerged = null,
        ?callable $onExpired = null,
        ?callable $onEvent = null,
        ?string $secret = null,
        int $toleranceSeconds = Webhook::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSec = null,
    ): WebhookEvent {
        $effectiveSecret = ($secret !== null && $secret !== '') ? $secret : $this->webhookSecret;
        if ($effectiveSecret === null || $effectiveSecret === '') {
            throw new AnonSessionException(
                500,
                'missing_webhook_secret',
                'Pass webhookSecret to AnonSessionServer or pass $secret to handleWebhook()',
            );
        }

        return Webhook::handleWebhook(
            headers: $headers,
            rawBody: $rawBody,
            secret: $effectiveSecret,
            onPromoted: $onPromoted,
            onMerged: $onMerged,
            onExpired: $onExpired,
            onEvent: $onEvent,
            toleranceSeconds: $toleranceSeconds,
            nowSec: $nowSec,
        );
    }

    private function resolveCanonicalPrincipalId(string $provider, string $userId): ?string
    {
        $cacheKey = "{$provider}:{$userId}";
        $hit = $this->resolvedLinkCache[$cacheKey] ?? null;
        $nowMs = ($this->clock)() * 1000.0;

        if ($hit !== null && ($nowMs - $hit['cachedAtMs']) < self::LINK_CACHE_TTL_MS) {
            return $hit['principalId'];
        }

        try {
            $res = $this->resolveProviderUser($provider, $userId);
        } catch (AnonSessionException $e) {
            if ($hit !== null) {
                return $hit['principalId'];
            }

            throw $e;
        }

        if ($res->found && $res->principalId !== null && $res->principalId !== '') {
            $this->resolvedLinkCache[$cacheKey] = [
                'principalId' => $res->principalId,
                'cachedAtMs' => ($this->clock)() * 1000.0,
            ];

            return $res->principalId;
        }

        return null;
    }
}
