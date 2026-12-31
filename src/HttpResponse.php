<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Immutable HTTP response returned by an HttpTransportInterface implementation.
 */
final readonly class HttpResponse
{
    /**
     * Creates an HttpResponse value object.
     *
     * @param int $status HTTP status code (for example 200, 401, 403, 500).
     * @param array<string, list<string>> $headers Response headers mapped by header name to a list of values.
     * @param string $body Raw response body string.
     */
    public function __construct(
        public int $status,
        public array $headers,
        public string $body,
    ) {
    }

    /**
     * Returns all values for a response header using case-insensitive matching.
     *
     * @param string $name Header name (case-insensitive).
     * @return list<string>
     */
    public function getHeaderValues(string $name): array
    {
        $target = strtolower($name);
        $values = [];

        foreach ($this->headers as $key => $list) {
            if (strtolower($key) === $target) {
                foreach ($list as $value) {
                    $values[] = $value;
                }
            }
        }

        return $values;
    }

    /**
     * Returns the first value for a response header using case-insensitive matching, or null when absent.
     *
     * @param string $name Header name (case-insensitive).
     * @return ?string
     */
    public function getHeader(string $name): ?string
    {
        $values = $this->getHeaderValues($name);

        return $values[0] ?? null;
    }
}
