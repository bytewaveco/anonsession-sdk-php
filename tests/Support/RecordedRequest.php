<?php

declare(strict_types=1);

namespace AnonSession\Tests\Support;

/**
 * Immutable record of a single outgoing HTTP request captured by MockHttpTransport.
 */
final readonly class RecordedRequest
{
    /**
     * Creates a RecordedRequest.
     *
     * @param string $method HTTP method.
     * @param string $url Target URL.
     * @param array<string, string> $headers Request headers.
     * @param ?string $body Raw request body, or null.
     */
    public function __construct(
        public string $method,
        public string $url,
        public array $headers,
        public ?string $body,
    ) {
    }

    /**
     * Returns a request header value using case-insensitive lookup, or null when absent.
     *
     * @param string $name Header name.
     * @return ?string
     */
    public function getHeader(string $name): ?string
    {
        $target = strtolower($name);
        foreach ($this->headers as $key => $value) {
            if (strtolower($key) === $target) {
                return $value;
            }
        }

        return null;
    }

    /**
     * Decodes the JSON request body into an associative array.
     *
     * @return array<string, mixed>
     */
    public function jsonBody(): array
    {
        if ($this->body === null || $this->body === '') {
            return [];
        }

        $decoded = json_decode($this->body, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            return [];
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }
}
