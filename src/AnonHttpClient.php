<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Internal authenticated HTTP client used by AnonSessionClient and AnonSessionServer.
 *
 * Keeps server and bearer clients completely stateless while offering an explicit per-client
 * in-memory as_refresh cookie jar exclusively for cookie-transport clients.
 */
final class AnonHttpClient
{
    /**
     * Normalized API base URL without a trailing slash.
     */
    public readonly string $baseUrl;

    private readonly string $apiKey;

    private readonly HttpTransportInterface $transport;

    private readonly bool $persistCookies;

    private ?string $refreshCookie = null;

    /**
     * Creates an authenticated AnonHttpClient.
     *
     * @param string $apiKey Publishable (pk_...) or secret (sk_...) API key.
     * @param string $baseUrl Base URL of the AnonSession API (default: https://api.anonsession.com).
     * @param ?HttpTransportInterface $transport Optional HTTP transport (defaults to stateless CurlHttpTransport).
     * @param bool $persistCookies True only for cookie-transport AnonSessionClient instances; false for servers and bearer clients.
     */
    public function __construct(
        string $apiKey,
        string $baseUrl = AnonSession::DEFAULT_BASE_URL,
        ?HttpTransportInterface $transport = null,
        bool $persistCookies = false,
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->apiKey = $apiKey;
        $this->transport = $transport ?? new CurlHttpTransport();
        $this->persistCookies = $persistCookies;
    }

    /**
     * Clears any in-memory as_refresh cookie held by this client instance.
     *
     * @return void
     */
    public function clearCookies(): void
    {
        $this->refreshCookie = null;
    }

    /**
     * Explicitly updates the in-memory as_refresh cookie value held by this client instance.
     *
     * @param ?string $value Non-empty refresh cookie value, or null to clear.
     * @return void
     */
    public function setRefreshCookie(?string $value): void
    {
        $this->refreshCookie = ($value !== null && $value !== '') ? $value : null;
    }

    /**
     * Returns the current in-memory as_refresh cookie value (for cookie-transport clients), or null.
     *
     * @return ?string
     */
    public function getRefreshCookie(): ?string
    {
        return $this->refreshCookie;
    }

    /**
     * Sends an authenticated JSON HTTP request relative to $baseUrl and decodes the response body.
     *
     * Never mutates cookie state automatically; callers that manage cookie transport should commit
     * the returned setCookieRefreshToken only after generation validation.
     *
     * @param string $method HTTP method (for example 'GET', 'POST', 'PATCH').
     * @param string $path Relative API path (for example '/v1/sessions').
     * @param ?array<string, mixed> $body Optional JSON object body to serialize.
     * @param array<string, string> $extraHeaders Optional additional request headers.
     * @param ?int $nowSec Optional Unix timestamp in seconds for evaluating Set-Cookie Expires attributes.
     * @return array{data: ?array<string, mixed>, response: HttpResponse, hasSetCookieRefreshToken: bool, setCookieRefreshToken: ?string}
     * @throws AnonSessionException On network, non-2xx HTTP status, or JSON decode failure.
     */
    public function request(
        string $method,
        string $path,
        ?array $body = null,
        array $extraHeaders = [],
        ?int $nowSec = null,
    ): array {
        return $this->requestUrl($method, $this->baseUrl . $path, $body, $extraHeaders, true, $nowSec);
    }

    /**
     * Sends a JSON HTTP request to an absolute URL (used both internally and for custom mintEndpoint proxies).
     *
     * Never mutates cookie state automatically; returns parsed as_refresh Set-Cookie metadata so callers
     * can commit cookies strictly after generation validation.
     *
     * @param string $method HTTP method.
     * @param string $url Absolute target URL.
     * @param ?array<string, mixed> $body Optional JSON object body.
     * @param array<string, string> $extraHeaders Optional additional request headers.
     * @param bool $sendAuth Whether to attach Authorization: Bearer <apiKey>.
     * @param ?int $nowSec Optional Unix timestamp in seconds for evaluating Set-Cookie Expires attributes.
     * @return array{data: ?array<string, mixed>, response: HttpResponse, hasSetCookieRefreshToken: bool, setCookieRefreshToken: ?string}
     * @throws AnonSessionException On network, non-2xx HTTP status, or JSON decode failure.
     */
    public function requestUrl(
        string $method,
        string $url,
        ?array $body = null,
        array $extraHeaders = [],
        bool $sendAuth = true,
        ?int $nowSec = null,
    ): array {
        $headers = $extraHeaders;
        if ($sendAuth) {
            $headers['Authorization'] = 'Bearer ' . $this->apiKey;
        }
        if (!self::hasHeader($headers, 'Accept')) {
            $headers['Accept'] = 'application/json';
        }

        $encodedBody = null;
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
            $encodedBody = self::encodeJsonObject($body);
        }

        if ($this->persistCookies && $this->refreshCookie !== null && $this->refreshCookie !== '' && !self::hasHeader($headers, 'Cookie')) {
            $headers['Cookie'] = 'as_refresh=' . $this->refreshCookie;
        }

        $response = $this->transport->send($method, $url, $headers, $encodedBody);
        $cookieUpdate = self::parseRefreshCookie($response, $nowSec);

        if ($response->status < 200 || $response->status >= 300) {
            [$code, $message] = self::readErrorDetails($response->body, $response->status);
            $requestId = $response->getHeader('x-request-id') ?? $response->getHeader('request-id');
            $retryAfterRaw = $response->getHeader('retry-after');
            $retryAfter = ($retryAfterRaw !== null && preg_match('/^\d+$/', trim($retryAfterRaw)) === 1)
                ? (int) trim($retryAfterRaw)
                : null;

            throw new AnonSessionException($response->status, $code, $message, $requestId, $retryAfter);
        }

        if (trim($response->body) === '') {
            return [
                'data' => null,
                'response' => $response,
                'hasSetCookieRefreshToken' => $cookieUpdate['present'],
                'setCookieRefreshToken' => $cookieUpdate['value'],
            ];
        }

        try {
            $decoded = json_decode($response->body, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new AnonSessionException(
                502,
                'invalid_response',
                'Failed to decode JSON response: ' . $e->getMessage(),
                previous: $e,
            );
        }

        if (!is_array($decoded)) {
            throw new AnonSessionException(502, 'invalid_response', 'Expected JSON object response');
        }

        /** @var array<string, mixed> $decoded */
        return [
            'data' => $decoded,
            'response' => $response,
            'hasSetCookieRefreshToken' => $cookieUpdate['present'],
            'setCookieRefreshToken' => $cookieUpdate['value'],
        ];
    }

    /**
     * Encodes an associative PHP array as a JSON object string (encoding empty arrays as '{}').
     *
     * @param array<string, mixed> $data JSON object payload.
     * @return string
     * @throws AnonSessionException When JSON encoding fails.
     */
    public static function encodeJsonObject(array $data): string
    {
        if ($data === []) {
            return '{}';
        }

        try {
            return json_encode($data, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new AnonSessionException(
                400,
                'invalid_request',
                'Failed to serialize JSON body: ' . $e->getMessage(),
                previous: $e,
            );
        }
    }

    /**
     * Parses a raw JSON context string into an associative array, returning an empty array on invalid input.
     *
     * @param string $raw Raw context_json string.
     * @return array<string, mixed>
     */
    public static function parseContextJson(string $raw): array
    {
        $trimmed = ltrim($raw);
        if ($trimmed === '' || $trimmed[0] !== '{') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * Extracts a named cookie value from incoming HTTP request headers.
     *
     * Accepts header arrays with either string values or lists of strings (for example PSR-7 getHeaders()).
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @param string $name Cookie name to extract (default: 'as_refresh').
     * @return ?string Cookie value when found and non-empty, otherwise null.
     */
    public static function extractCookieFromHeaders(array $headers, string $name = 'as_refresh'): ?string
    {
        if ($name === '') {
            $name = 'as_refresh';
        }

        $cookieValues = self::getHeaderValuesFromMap($headers, 'cookie');
        $prefix = $name . '=';

        foreach ($cookieValues as $headerVal) {
            foreach (explode(';', $headerVal) as $part) {
                $trimmed = trim($part);
                if (str_starts_with($trimmed, $prefix)) {
                    $val = substr($trimmed, strlen($prefix));

                    return $val !== '' ? $val : null;
                }
            }
        }

        return null;
    }

    /**
     * Extracts a Bearer token from the Authorization header of incoming HTTP request headers.
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP request headers.
     * @return ?string Trimmed Bearer token string, or null when missing or not a Bearer scheme.
     */
    public static function extractBearerFromHeaders(array $headers): ?string
    {
        $authValues = self::getHeaderValuesFromMap($headers, 'authorization');
        if ($authValues === []) {
            return null;
        }

        $auth = trim($authValues[0]);
        if (preg_match('/^Bearer\s+(.+)$/i', $auth, $matches) !== 1) {
            return null;
        }

        $token = trim($matches[1]);

        return $token !== '' ? $token : null;
    }

    /**
     * Extracts the first value of a header from an incoming header map (case-insensitive).
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP headers.
     * @param string $name Header name (case-insensitive).
     * @return ?string
     */
    public static function getHeaderFromMap(array $headers, string $name): ?string
    {
        $values = self::getHeaderValuesFromMap($headers, $name);

        return $values[0] ?? null;
    }

    /**
     * Extracts all values of a header from an incoming header map (case-insensitive).
     *
     * @param array<string, string|list<string>> $headers Incoming HTTP headers.
     * @param string $name Header name (case-insensitive).
     * @return list<string>
     */
    public static function getHeaderValuesFromMap(array $headers, string $name): array
    {
        $target = strtolower($name);
        $out = [];

        foreach ($headers as $key => $value) {
            if (strtolower($key) !== $target) {
                continue;
            }
            if (is_array($value)) {
                foreach ($value as $item) {
                    $out[] = $item;
                }
            } else {
                $out[] = $value;
            }
        }

        return $out;
    }

    /**
     * @param array<string, string> $headers
     */
    private static function hasHeader(array $headers, string $name): bool
    {
        $target = strtolower($name);
        foreach ($headers as $key => $_value) {
            if (strtolower($key) === $target) {
                return true;
            }
        }

        return false;
    }

    /**
     * Parses Set-Cookie headers on an HTTP response exclusively for the as_refresh cookie.
     *
     * Ignores all unrelated cookies. Returns present=true with value=null when as_refresh is explicitly
     * cleared via an empty value, Max-Age<=0, or an Expires timestamp in the past.
     *
     * @param HttpResponse $response HTTP response containing zero or more Set-Cookie headers.
     * @param ?int $nowSec Optional Unix timestamp in seconds (defaults to time()).
     * @return array{present: bool, value: ?string}
     */
    public static function parseRefreshCookie(HttpResponse $response, ?int $nowSec = null): array
    {
        $present = false;
        $latestValue = null;
        $effectiveNow = $nowSec ?? time();

        foreach ($response->getHeaderValues('set-cookie') as $setCookie) {
            $parts = explode(';', $setCookie);
            $pair = trim($parts[0]);
            $eqPos = strpos($pair, '=');
            if ($eqPos === false) {
                continue;
            }

            $cookieName = trim(substr($pair, 0, $eqPos));
            if ($cookieName !== 'as_refresh') {
                continue;
            }

            $cookieValue = trim(substr($pair, $eqPos + 1));
            $cleared = $cookieValue === '';

            $attributeCount = count($parts);
            for ($i = 1; $i < $attributeCount; $i++) {
                $attr = trim($parts[$i]);
                if (preg_match('/^max-age\s*=\s*(-?\d+)$/i', $attr, $m) === 1) {
                    if ((int) $m[1] <= 0) {
                        $cleared = true;
                    }
                } elseif (preg_match('/^expires\s*=\s*(.+)$/i', $attr, $m) === 1) {
                    $ts = strtotime(trim($m[1]));
                    if ($ts !== false && $ts <= $effectiveNow) {
                        $cleared = true;
                    }
                }
            }

            $present = true;
            $latestValue = $cleared ? null : $cookieValue;
        }

        return ['present' => $present, 'value' => $latestValue];
    }

    /**
     * @return array{0: string, 1: string}
     */
    private static function readErrorDetails(string $rawBody, int $status): array
    {
        $fallbackCode = "http_{$status}";
        $fallbackMessage = $rawBody !== '' ? $rawBody : "Request failed with status {$status}";

        $trimmed = ltrim($rawBody);
        if ($trimmed === '' || $trimmed[0] !== '{') {
            return [$fallbackCode, $fallbackMessage];
        }

        try {
            $parsed = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [$fallbackCode, $fallbackMessage];
        }

        if (!is_array($parsed)) {
            return [$fallbackCode, $fallbackMessage];
        }

        $code = is_string($parsed['code'] ?? null) && $parsed['code'] !== '' ? $parsed['code'] : null;
        $message = is_string($parsed['message'] ?? null) && $parsed['message'] !== '' ? $parsed['message'] : null;

        $nested = $parsed['error'] ?? null;
        if (is_array($nested)) {
            if (is_string($nested['code'] ?? null) && $nested['code'] !== '') {
                $code = $nested['code'];
            }
            if (is_string($nested['message'] ?? null) && $nested['message'] !== '') {
                $message = $nested['message'];
            }
        }

        return [
            $code ?? $fallbackCode,
            $message ?? $fallbackMessage,
        ];
    }
}
