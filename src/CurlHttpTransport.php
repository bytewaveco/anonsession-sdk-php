<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Stateless ext-curl HTTP transport with finite connection and request timeouts.
 *
 * Never enables CURLOPT_COOKIEFILE or CURLOPT_COOKIEJAR so server and bearer clients
 * cannot leak cookies across independent requests.
 */
final class CurlHttpTransport implements HttpTransportInterface
{
    /**
     * Default TCP/TLS connection timeout in seconds.
     */
    public const DEFAULT_CONNECT_TIMEOUT = 10;

    /**
     * Default total request timeout in seconds.
     */
    public const DEFAULT_TIMEOUT = 30;

    /**
     * Creates a stateless cURL HTTP transport.
     *
     * @param int $connectTimeoutSeconds Maximum seconds to wait while connecting (default: 10).
     * @param int $timeoutSeconds Maximum total seconds for the HTTP request (default: 30).
     */
    public function __construct(
        private readonly int $connectTimeoutSeconds = self::DEFAULT_CONNECT_TIMEOUT,
        private readonly int $timeoutSeconds = self::DEFAULT_TIMEOUT,
    ) {
    }

    /**
     * Sends a stateless HTTP request via ext-curl.
     *
     * @param string $method HTTP verb (for example 'GET', 'POST', 'PATCH').
     * @param string $url Absolute target URL.
     * @param array<string, string> $headers Request headers keyed by header name.
     * @param ?string $body Optional raw request body payload.
     * @return HttpResponse
     * @throws AnonSessionException When cURL initialization or execution fails.
     */
    public function send(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
    ): HttpResponse {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new AnonSessionException(503, 'network_error', 'Failed to initialize cURL handle');
        }

        $formattedHeaders = [];
        $hasUserAgent = false;
        foreach ($headers as $name => $value) {
            if (strtolower($name) === 'user-agent') {
                $hasUserAgent = true;
            }
            $formattedHeaders[] = "{$name}: {$value}";
        }
        if (!$hasUserAgent) {
            $formattedHeaders[] = 'User-Agent: anonsession-php/' . AnonSession::VERSION;
        }

        /** @var array<string, list<string>> $responseHeaders */
        $responseHeaders = [];

        if ($method === '') {
            throw new AnonSessionException(400, 'invalid_request', 'HTTP method must be non-empty');
        }
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, $this->connectTimeoutSeconds);
        curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeoutSeconds);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $formattedHeaders);
        curl_setopt(
            $ch,
            CURLOPT_HEADERFUNCTION,
            static function (\CurlHandle $curl, string $headerLine) use (&$responseHeaders): int {
                $len = strlen($headerLine);
                $colonPos = strpos($headerLine, ':');
                if ($colonPos !== false) {
                    $headerName = strtolower(trim(substr($headerLine, 0, $colonPos)));
                    $headerValue = trim(substr($headerLine, $colonPos + 1));
                    if ($headerName !== '') {
                        $responseHeaders[$headerName][] = $headerValue;
                    }
                }

                return $len;
            },
        );

        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }

        $rawBody = curl_exec($ch);
        if (!is_string($rawBody)) {
            $error = curl_error($ch);

            throw new AnonSessionException(
                503,
                'network_error',
                'AnonSession HTTP request failed: ' . ($error !== '' ? $error : 'unknown cURL error'),
            );
        }

        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);

        return new HttpResponse($status, $responseHeaders, $rawBody);
    }
}
