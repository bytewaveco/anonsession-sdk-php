<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Injectable HTTP transport abstraction allowing frameworks (PSR-18 adapters) and tests to replace cURL cleanly.
 */
interface HttpTransportInterface
{
    /**
     * Sends a single stateless HTTP request and returns the raw HTTP response.
     *
     * Implementations MUST NOT persist or replay cookies across independent requests;
     * cookie-transport clients manage their own isolated in-memory cookie jar.
     *
     * @param string $method HTTP verb (for example 'GET', 'POST', 'PATCH').
     * @param string $url Absolute target URL.
     * @param array<string, string> $headers Request headers keyed by header name.
     * @param ?string $body Optional raw request body payload.
     * @return HttpResponse
     * @throws AnonSessionException On transport, timeout, or network failure.
     */
    public function send(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
    ): HttpResponse;
}
