<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * In-memory TokenStorageInterface implementation used by default in bearer-mode AnonSessionClient instances.
 */
final class MemoryTokenStorage implements TokenStorageInterface
{
    /**
     * @var array<string, string>
     */
    private array $items = [];

    /**
     * Reads a stored value by key.
     *
     * @param string $key Storage key name.
     * @return ?string Stored value, or null when absent.
     */
    public function getItem(string $key): ?string
    {
        return $this->items[$key] ?? null;
    }

    /**
     * Persists a string value under $key.
     *
     * @param string $key Storage key name.
     * @param string $value Value to store.
     * @return void
     */
    public function setItem(string $key, string $value): void
    {
        $this->items[$key] = $value;
    }

    /**
     * Removes any stored value under $key.
     *
     * @param string $key Storage key name.
     * @return void
     */
    public function removeItem(string $key): void
    {
        unset($this->items[$key]);
    }
}
