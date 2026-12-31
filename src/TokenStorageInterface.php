<?php

declare(strict_types=1);

namespace AnonSession;

/**
 * Persistence adapter interface for storing opaque refresh tokens when transport is 'bearer'.
 */
interface TokenStorageInterface
{
    /**
     * Reads a stored value by key.
     *
     * @param string $key Storage key name.
     * @return ?string Stored value, or null when absent.
     */
    public function getItem(string $key): ?string;

    /**
     * Persists a string value under $key.
     *
     * @param string $key Storage key name.
     * @param string $value Value to store.
     * @return void
     */
    public function setItem(string $key, string $value): void;

    /**
     * Removes any stored value under $key.
     *
     * @param string $key Storage key name.
     * @return void
     */
    public function removeItem(string $key): void;
}
