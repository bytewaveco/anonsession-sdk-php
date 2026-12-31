<?php

declare(strict_types=1);

namespace AnonSession\Tests\Support;

use AnonSession\HttpResponse;
use AnonSession\HttpTransportInterface;

/**
 * In-process mock HttpTransportInterface recording every outgoing request for assertions.
 */
final class MockHttpTransport implements HttpTransportInterface
{
    /**
     * All requests sent through this transport in invocation order.
     *
     * @var list<RecordedRequest>
     */
    public array $requests = [];

    /**
     * @var \Closure(RecordedRequest): HttpResponse
     */
    private readonly \Closure $handler;

    /**
     * Creates a MockHttpTransport backed by a handler callable.
     *
     * @param callable(RecordedRequest): HttpResponse $handler Request handler returning an HttpResponse or throwing.
     */
    public function __construct(callable $handler)
    {
        $this->handler = $handler(...);
    }

    /**
     * Records the request and delegates to the mock handler.
     *
     * @param string $method HTTP method.
     * @param string $url Target URL.
     * @param array<string, string> $headers Request headers.
     * @param ?string $body Optional raw body.
     * @return HttpResponse
     */
    public function send(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
    ): HttpResponse {
        $req = new RecordedRequest($method, $url, $headers, $body);
        $this->requests[] = $req;

        return ($this->handler)($req);
    }

    /**
     * Builds a JSON HttpResponse helper for tests.
     *
     * @param array<string, mixed> $payload JSON object payload.
     * @param int $status HTTP status code (default: 200).
     * @param array<string, list<string>> $headers Optional response headers.
     * @return HttpResponse
     */
    public static function jsonResponse(
        array $payload,
        int $status = 200,
        array $headers = [],
    ): HttpResponse {
        $body = $payload === [] ? '{}' : json_encode($payload, JSON_THROW_ON_ERROR);

        return new HttpResponse($status, $headers, $body);
    }

    /**
     * Returns the most recently recorded request.
     *
     * @return RecordedRequest
     */
    public function lastRequest(): RecordedRequest
    {
        $count = count($this->requests);
        if ($count === 0) {
            throw new \RuntimeException('No requests have been recorded');
        }

        return $this->requests[$count - 1];
    }
}
