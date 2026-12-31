<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * CLI, worker, backend-service, and autonomous-agent client for AnonSession.
 *
 * Manages anonymous session minting, refresh-token rotation (with definitive-401-only fallback),
 * automatic SHA-256 Proof-of-Work challenges, Turnstile callbacks, custom mint proxies,
 * generation-guarded state transitions, and PKCE human claim handoffs.
 */
final class AnonSessionClient
{
    /**
     * Default refresh-token storage key for bearer transport.
     */
    public const DEFAULT_STORAGE_KEY = 'anonsession.refresh_token';

    /**
     * Default early-refresh leeway in seconds.
     */
    public const DEFAULT_REFRESH_LEEWAY_SECONDS = 45;

    private readonly AnonHttpClient $http;

    private readonly string $transport;

    private readonly TokenStorageInterface $storage;

    private readonly string $storageKey;

    private readonly int $refreshLeewaySeconds;

    /**
     * @var ?\Closure(): ?string
     */
    private readonly ?\Closure $getTurnstileToken;

    private readonly bool $autoPow;

    private readonly ?string $mintEndpoint;

    /**
     * @var \Closure(): int
     */
    private readonly \Closure $clock;

    private ?string $principalId = null;

    private ?string $accessToken = null;

    private int $expiresAt = 0;

    private bool $claimed = false;

    private ?ClaimOutcome $claimOutcome = null;

    private int $generation = 0;

    /**
     * @var array<string, int>
     */
    private array $handoffGenerations = [];

    /**
     * Creates a configured AnonSessionClient instance.
     *
     * @param string $publishableKey Project publishable key (pk_...).
     * @param string $baseUrl Base URL of the AnonSession API (default: https://api.anonsession.com).
     * @param 'bearer'|'cookie' $transport Refresh-token transport mode (default: 'bearer').
     * @param ?TokenStorageInterface $storage Persistence backend for bearer mode (defaults to MemoryTokenStorage).
     * @param string $storageKey Storage key name for the opaque refresh token (default: 'anonsession.refresh_token').
     * @param int $refreshLeewaySeconds Refresh access tokens this many seconds before expiry (default: 45).
     * @param ?callable(): ?string $getTurnstileToken Optional Cloudflare Turnstile token provider callback.
     * @param bool $autoPow Automatically request and solve SHA-256 PoW on 403 pow_required/challenge_required (default: true).
     * @param ?string $mintEndpoint Optional host-backend proxy URL minting sessions server-side with sk_...
     * @param ?HttpTransportInterface $httpTransport Optional HTTP transport implementation (defaults to CurlHttpTransport).
     * @param ?callable(): int $clock Optional wall-clock Unix timestamp provider in seconds (defaults to time()).
     */
    public function __construct(
        string $publishableKey,
        string $baseUrl = AnonSession::DEFAULT_BASE_URL,
        string $transport = AnonSession::TRANSPORT_BEARER,
        ?TokenStorageInterface $storage = null,
        string $storageKey = self::DEFAULT_STORAGE_KEY,
        int $refreshLeewaySeconds = self::DEFAULT_REFRESH_LEEWAY_SECONDS,
        ?callable $getTurnstileToken = null,
        bool $autoPow = true,
        ?string $mintEndpoint = null,
        ?HttpTransportInterface $httpTransport = null,
        ?callable $clock = null,
    ) {
        $this->transport = $transport;
        $this->http = new AnonHttpClient(
            apiKey: $publishableKey,
            baseUrl: $baseUrl,
            transport: $httpTransport,
            persistCookies: $transport === AnonSession::TRANSPORT_COOKIE,
        );
        $this->storage = $storage ?? new MemoryTokenStorage();
        $this->storageKey = $storageKey;
        $this->refreshLeewaySeconds = $refreshLeewaySeconds;
        $this->getTurnstileToken = $getTurnstileToken !== null ? $getTurnstileToken(...) : null;
        $this->autoPow = $autoPow;
        $this->mintEndpoint = $mintEndpoint;
        $this->clock = $clock !== null ? $clock(...) : static fn (): int => time();
    }

    /**
     * Returns the currently active or claimed canonical principal identifier (prn_...), or null.
     *
     * @return ?string
     */
    public function getPrincipalId(): ?string
    {
        return $this->principalId;
    }

    /**
     * Reports whether this client's anonymous session has transitioned to a terminal claimed state.
     *
     * @return bool
     */
    public function isClaimed(): bool
    {
        return $this->claimed;
    }

    /**
     * Returns the completed ClaimOutcome if this client was redeemed via handoff, otherwise null.
     *
     * @return ?ClaimOutcome
     */
    public function getClaimOutcome(): ?ClaimOutcome
    {
        return $this->claimOutcome;
    }

    /**
     * Clears all local in-memory and persisted credentials (including terminal claimed state)
     * so a fresh anonymous session may be started explicitly.
     *
     * @return void
     */
    public function reset(): void
    {
        $this->generation++;
        $this->handoffGenerations = [];
        $this->principalId = null;
        $this->accessToken = null;
        $this->expiresAt = 0;
        $this->claimed = false;
        $this->claimOutcome = null;

        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            $this->storage->removeItem($this->storageKey);
        } else {
            $this->http->clearCookies();
        }
    }

    /**
     * Requests a stateless SHA-256 Proof-of-Work challenge (POST /v1/challenges/pow).
     *
     * @return PowChallenge
     * @throws AnonSessionException When the API rejects the publishable key or request.
     */
    public function requestPowChallenge(): PowChallenge
    {
        $res = $this->http->request('POST', '/v1/challenges/pow');
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty PowChallenge response body');
        }

        return PowChallenge::fromArray($res['data']);
    }

    /**
     * Hydrates the client with an externally minted or refreshed session.
     *
     * When switching to a different principalId without supplying a replacement refreshToken
     * in bearer mode, removes the prior principal's stored refresh token so it can never overwrite
     * the new principal on refresh.
     *
     * @param string $principalId Canonical principal identifier (prn_...).
     * @param string $accessToken Short-lived signed Bearer JWT.
     * @param int $expiresAt Access token expiry Unix timestamp in seconds.
     * @param ?string $refreshToken Optional opaque refresh token (asr_...) for bearer transport.
     * @return void
     */
    public function hydrate(
        string $principalId,
        string $accessToken,
        int $expiresAt,
        ?string $refreshToken = null,
    ): void {
        $principalChanged = $this->principalId !== null && $this->principalId !== $principalId;
        if ($principalChanged || $this->claimed) {
            $this->generation++;
            $this->handoffGenerations = [];
        }

        $this->principalId = $principalId;
        $this->accessToken = $accessToken;
        $this->expiresAt = $expiresAt;
        $this->claimed = false;
        $this->claimOutcome = null;

        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            if ($refreshToken !== null && $refreshToken !== '') {
                $this->storage->setItem($this->storageKey, $refreshToken);
            } elseif ($principalChanged) {
                $this->storage->removeItem($this->storageKey);
            }
        }
    }

    /**
     * Ensures an active anonymous session exists, refreshing or minting as needed.
     *
     * Only falls through from refresh to mint on definitive 401 refresh-token authentication errors;
     * transient 5xx, 429, and network failures are rethrown so existing visitor identities are never replaced.
     *
     * @return SessionResult Active principal identifier, Bearer access JWT, and expiry timestamp.
     * @throws AnonSessionException When the session is already claimed, refresh encounters a transient error, or minting fails.
     */
    public function ensureSession(): SessionResult
    {
        if ($this->claimed) {
            throw new AnonSessionException(
                409,
                'session_already_claimed',
                'Anonymous session has already been claimed; authenticate with your full account provider or call reset()',
            );
        }

        $nowSec = ($this->clock)();

        if (
            $this->principalId !== null
            && $this->accessToken !== null
            && !Policy::shouldRefreshAccessToken(true, $this->expiresAt, $nowSec, $this->refreshLeewaySeconds)
        ) {
            return new SessionResult(
                principalId: $this->principalId,
                accessToken: $this->accessToken,
                expiresAt: $this->expiresAt,
            );
        }

        $startGen = $this->generation;
        $storedRefresh = $this->transport === AnonSession::TRANSPORT_BEARER
            ? $this->storage->getItem($this->storageKey)
            : null;

        if (
            $this->transport === AnonSession::TRANSPORT_COOKIE
            || ($storedRefresh !== null && $storedRefresh !== '')
        ) {
            try {
                return $this->refreshForGeneration($startGen);
            } catch (AnonSessionException $err) {
                if (!Policy::isDefinitiveRefreshAuthError($err->status, $err->errorCode)) {
                    throw $err;
                }

                if ($this->claimed) {
                    throw new AnonSessionException(
                        409,
                        'session_already_claimed',
                        'Anonymous session has already been claimed; authenticate with your full account provider or call reset()',
                        previous: $err,
                    );
                }

                if ($this->generation !== $startGen) {
                    throw $err;
                }

                if ($this->transport === AnonSession::TRANSPORT_BEARER) {
                    $this->storage->removeItem($this->storageKey);
                }
            }
        }

        $minted = $this->mintFreshSession();
        $this->commitIfCurrent(
            $startGen,
            $minted->principalId,
            $minted->accessToken,
            $minted->expiresAt,
            $minted->refreshToken,
        );

        return $minted;
    }

    /**
     * Returns a valid short-lived Bearer JWT, refreshing or minting if needed.
     *
     * @return string Signed Bearer access JWT string.
     * @throws AnonSessionException When the session is already claimed or refreshing/minting fails.
     */
    public function getAccessToken(): string
    {
        return $this->ensureSession()->accessToken;
    }

    /**
     * Rotates the opaque refresh token and updates the cached Bearer JWT.
     *
     * @return SessionResult Freshly rotated session payload from POST /v1/sessions/refresh.
     * @throws AnonSessionException When already claimed or refresh fails.
     */
    public function refresh(): SessionResult
    {
        if ($this->claimed) {
            throw new AnonSessionException(
                409,
                'session_already_claimed',
                'Anonymous session has already been claimed; authenticate with your full account provider or call reset()',
            );
        }

        return $this->refreshForGeneration($this->generation);
    }

    /**
     * Revokes the active anonymous refresh-token family on the server and clears local credentials.
     *
     * @return void
     * @throws AnonSessionException When the server revocation request fails (local credentials are still cleared).
     */
    public function revoke(): void
    {
        $body = [];
        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            $rt = $this->storage->getItem($this->storageKey);
            if ($rt !== null && $rt !== '') {
                $body['refresh_token'] = $rt;
            }
        }

        try {
            $this->http->request('POST', '/v1/sessions/revoke', $body);
        } finally {
            $this->generation++;
            $this->handoffGenerations = [];
            $this->principalId = null;
            $this->accessToken = null;
            $this->expiresAt = 0;

            if ($this->transport === AnonSession::TRANSPORT_BEARER) {
                $this->storage->removeItem($this->storageKey);
            } else {
                $this->http->clearCookies();
            }
        }
    }

    /**
     * Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
     *
     * @return RedirectClaim
     * @throws AnonSessionException When session acquisition or redirect claim creation fails.
     */
    public function startRedirectUpgrade(): RedirectClaim
    {
        $this->ensureSession();

        $body = [];
        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            $rt = $this->storage->getItem($this->storageKey);
            if ($rt !== null && $rt !== '') {
                $body['refresh_token'] = $rt;
            }
        }

        $res = $this->http->request('POST', '/v1/claims/redirect', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty RedirectClaim response body');
        }

        return RedirectClaim::fromArray($res['data']);
    }

    /**
     * Starts a PKCE cross-context handoff for CLIs, extensions, desktop apps, and autonomous agents.
     *
     * Generates a 32-byte random hex PKCE secret retained locally and sends its SHA-256 hex digest
     * as code_challenge to POST /v1/claims/handoff.
     *
     * @return HandoffSession
     * @throws AnonSessionException When session acquisition, RNG, or handoff creation fails.
     */
    public function startHandoff(): HandoffSession
    {
        $this->ensureSession();
        $startGen = $this->generation;

        try {
            $secret = bin2hex(random_bytes(32));
        } catch (\Throwable $e) {
            throw new AnonSessionException(500, 'rng_error', 'Failed to generate PKCE secret', previous: $e);
        }

        $challengeHex = hash('sha256', $secret);
        $body = ['code_challenge' => $challengeHex];

        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            $rt = $this->storage->getItem($this->storageKey);
            if ($rt !== null && $rt !== '') {
                $body['refresh_token'] = $rt;
            }
        }

        $res = $this->http->request('POST', '/v1/claims/handoff', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty HandoffClaim response body');
        }

        $data = $res['data'];
        $handoffId = $data['handoff_id'] ?? null;
        $claimCode = $data['claim_code'] ?? null;
        $expiresAt = $data['expires_at'] ?? null;

        if (!is_string($handoffId) || !is_string($claimCode) || !is_int($expiresAt)) {
            throw new AnonSessionException(502, 'invalid_response', 'Invalid HandoffClaim response payload');
        }

        if ($this->generation === $startGen) {
            $this->handoffGenerations[$handoffId] = $startGen;
        }

        return new HandoffSession(
            handoffId: $handoffId,
            claimCode: $claimCode,
            handoffSecret: $secret,
            expiresAt: $expiresAt,
        );
    }

    /**
     * Polls a PKCE cross-context handoff using the locally retained handoffSecret.
     *
     * When status is 'redeemed' and the handoff still belongs to the active session generation,
     * transitions this client into its terminal claimed state and clears anonymous credentials.
     *
     * @param HandoffSession $handoff Active handoff returned by startHandoff().
     * @return HandoffPollResult
     * @throws AnonSessionException When polling fails or the response is malformed.
     */
    public function pollHandoff(HandoffSession $handoff): HandoffPollResult
    {
        $expectedGen = $this->handoffGenerations[$handoff->handoffId] ?? null;

        $res = $this->http->request('POST', '/v1/claims/handoff/poll', [
            'handoff_id' => $handoff->handoffId,
            'handoff_secret' => $handoff->handoffSecret,
        ]);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty HandoffPoll response body');
        }

        $poll = HandoffPollResult::fromArray($res['data']);

        if ($poll->status === 'redeemed' && $poll->claim !== null) {
            if ($expectedGen !== null && $this->generation === $expectedGen) {
                $this->generation++;
                $this->handoffGenerations = [];
                $this->principalId = $poll->claim->principalId;
                $this->accessToken = null;
                $this->expiresAt = 0;
                $this->claimed = true;
                $this->claimOutcome = $poll->claim;

                if ($this->transport === AnonSession::TRANSPORT_BEARER) {
                    $this->storage->removeItem($this->storageKey);
                } else {
                    $this->http->clearCookies();
                }
            }
        }

        return $poll;
    }

    /**
     * Polls a PKCE handoff repeatedly until redeemed, expired, or $maxAttempts is reached.
     *
     * @param HandoffSession $handoff Active handoff returned by startHandoff().
     * @param int $intervalMs Delay in milliseconds between poll attempts (default: 1500).
     * @param ?int $maxAttempts Optional maximum poll attempts before returning null (null = poll until redeemed/expired).
     * @return ?ClaimOutcome Completed ClaimOutcome when redeemed, or null when expired or attempt limit reached.
     * @throws AnonSessionException When polling returns an API or network error.
     */
    public function waitForHandoff(
        HandoffSession $handoff,
        int $intervalMs = 1500,
        ?int $maxAttempts = null,
    ): ?ClaimOutcome {
        $attempt = 0;

        while ($maxAttempts === null || $attempt < $maxAttempts) {
            $attempt++;
            $res = $this->pollHandoff($handoff);

            if ($res->status === 'redeemed') {
                return $res->claim;
            }
            if ($res->status === 'expired') {
                return null;
            }

            if ($maxAttempts !== null && $attempt >= $maxAttempts) {
                return null;
            }

            if ($intervalMs > 0) {
                usleep($intervalMs * 1000);
            }
        }

        return null;
    }

    private function commitIfCurrent(
        int $startGen,
        string $principalId,
        string $accessToken,
        int $expiresAt,
        ?string $refreshToken,
    ): void {
        if ($this->claimed) {
            throw new AnonSessionException(
                409,
                'session_already_claimed',
                'Anonymous session has already been claimed; authenticate with your full account provider or call reset()',
            );
        }

        if ($this->generation !== $startGen) {
            return;
        }

        $principalChanged = $this->principalId !== null && $this->principalId !== $principalId;
        $this->principalId = $principalId;
        $this->accessToken = $accessToken;
        $this->expiresAt = $expiresAt;

        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            if ($refreshToken !== null && $refreshToken !== '') {
                $this->storage->setItem($this->storageKey, $refreshToken);
            } elseif ($principalChanged) {
                $this->storage->removeItem($this->storageKey);
            }
        }
    }

    private function refreshForGeneration(int $startGen): SessionResult
    {
        $body = ['transport' => $this->transport];
        if ($this->transport === AnonSession::TRANSPORT_BEARER) {
            $rt = $this->storage->getItem($this->storageKey);
            if ($rt !== null && $rt !== '') {
                $body['refresh_token'] = $rt;
            }
        }

        $res = $this->http->request('POST', '/v1/sessions/refresh', $body);
        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty refresh response body');
        }

        $session = SessionResult::fromArray($res['data'], $res['response']->getHeader('set-cookie'));
        $this->commitIfCurrent(
            $startGen,
            $session->principalId,
            $session->accessToken,
            $session->expiresAt,
            $session->refreshToken,
        );

        return $session;
    }

    private function mintFreshSession(): SessionResult
    {
        if ($this->mintEndpoint !== null && $this->mintEndpoint !== '') {
            try {
                $res = $this->http->requestUrl(
                    'POST',
                    $this->mintEndpoint,
                    ['transport' => $this->transport],
                    sendAuth: false,
                );
            } catch (AnonSessionException $e) {
                $code = $e->errorCode === "http_{$e->status}"
                    ? "mint_endpoint_{$e->status}"
                    : $e->errorCode;

                throw new AnonSessionException(
                    $e->status,
                    $code,
                    $e->getMessage(),
                    $e->requestId,
                    $e->retryAfter,
                    $e,
                );
            }

            if ($res['data'] === null) {
                throw new AnonSessionException(502, 'invalid_response', 'Empty mintEndpoint response body');
            }

            return SessionResult::fromArray($res['data'], $res['response']->getHeader('set-cookie'));
        }

        $turnstileToken = $this->getTurnstileToken !== null ? ($this->getTurnstileToken)() : null;
        $hasTurnstile = $turnstileToken !== null && $turnstileToken !== '';

        $body = ['transport' => $this->transport];
        if ($hasTurnstile) {
            $body['turnstile_token'] = $turnstileToken;
        }

        try {
            $res = $this->http->request('POST', '/v1/sessions', $body);
        } catch (AnonSessionException $err) {
            if (Policy::shouldRetryWithPow($this->autoPow, $hasTurnstile, $err->status, $err->errorCode)) {
                $pow = $this->requestPowChallenge();
                $nonce = Pow::solvePowChallenge($pow->challenge, $pow->difficulty);
                $retryRes = $this->http->request('POST', '/v1/sessions', [
                    'transport' => $this->transport,
                    'pow_challenge' => $pow->challenge,
                    'pow_nonce' => $nonce,
                ]);
                if ($retryRes['data'] === null) {
                    throw new AnonSessionException(502, 'invalid_response', 'Empty session response body');
                }

                return SessionResult::fromArray($retryRes['data'], $retryRes['response']->getHeader('set-cookie'));
            }

            throw $err;
        }

        if ($res['data'] === null) {
            throw new AnonSessionException(502, 'invalid_response', 'Empty session response body');
        }

        return SessionResult::fromArray($res['data'], $res['response']->getHeader('set-cookie'));
    }
}
