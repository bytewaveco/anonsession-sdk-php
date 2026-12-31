# AnonSession PHP SDK

**Non-invasive anonymous sessions and progressive account upgrades for PHP 8.2+ backends, Laravel/Symfony apps, CLIs, and autonomous agents.**

Keep Laravel Sanctum, Symfony Security, WorkOS, Clerk, Auth0, custom auth, or no auth at all.
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and Post-Quantum RFC 9964 `ML-DSA-44` / `ML-DSA-65` with zero heavy Composer runtime dependencies.

## Requirements

- PHP `>= 8.2`
- Extensions: `ext-json`, `ext-openssl`, `ext-hash`, `ext-curl` (or inject any custom `HttpTransportInterface`, such as a PSR-18 wrapper)

## Install

```sh
composer require anonsession/anonsession
```

## Server Quickstart

`baseUrl` defaults to `https://api.anonsession.com`.

```php
<?php

declare(strict_types=1);

use AnonSession\AnonSessionServer;
use AnonSession\AuthenticatedUser;

$anon = new AnonSessionServer(
    projectId: getenv('ANONSESSION_PROJECT_ID') ?: '',
    secretKey: getenv('ANONSESSION_SECRET_KEY') ?: '',
    webhookSecret: getenv('ANONSESSION_WEBHOOK_SECRET') ?: null,
);

// 1. Standalone guest verification (zero network hops after JWKS cache fill)
$guest = $anon->verifyHeaders($requestHeaders);
if ($guest !== null) {
    // Stable prn_... owner key for your database rows
    $ownerId = $guest->principalId;
}

// 2. Unified session resolution with your existing auth provider
$actor = $anon->resolve($requestHeaders, new AuthenticatedUser(
    provider: 'workos',
    userId: $user->id,
    externalId: $user->externalId, // skips /v1/principals/resolve when prefixed with prn_
    email: $user->email,
    emailVerified: $user->emailVerified,
));

// 3. Atomic claim inside your post-login callback or signup route (all 4 claim modes)
$claim = $anon->claim(
    user: new AuthenticatedUser(
        provider: 'workos',
        userId: $user->id,
        email: $user->email,
        emailVerified: $user->emailVerified,
    ),
    headers: $requestHeaders,
    state: $oauthState, // or claimCode / deferredToken / omit for embedded flow
);

if ($claim->outcome === 'merged' && $claim->mergedFromPrincipalId !== null) {
    $db->migrateOwner($claim->mergedFromPrincipalId, $claim->principalId);
}
```

## Client & Autonomous Agents

```php
<?php

declare(strict_types=1);

use AnonSession\AnonSessionClient;

$client = new AnonSessionClient(
    publishableKey: getenv('ANONSESSION_PK') ?: '',
);

$session = $client->ensureSession();

// Hand off claiming to a human in a browser tab (PKCE SHA-256)
$handoff = $client->startHandoff();
echo "Claim at https://yourapp.com/claim?code={$handoff->claimCode}\n";

$outcome = $client->waitForHandoff($handoff);
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256 (`hash_equals`) and `±300s` replay protection:

```php
<?php

declare(strict_types=1);

use AnonSession\WebhookEvent;

$event = $anon->handleWebhook(
    headers: $requestHeaders,
    rawBody: $rawBody,
    onPromoted: static function (WebhookEvent $event): void {
        // Brand-new account adopted guest principalId
    },
    onMerged: static function (WebhookEvent $event) use ($db): void {
        if ($event->mergedFromPrincipalId !== null && $event->principalId !== null) {
            $db->migrateOwner($event->mergedFromPrincipalId, $event->principalId);
        }
    },
    onExpired: static function (WebhookEvent $event) use ($db): void {
        $db->deleteExpiredDrafts($event->principalIds);
    },
);
```

## Post-Quantum (`ML-DSA-44` / `ML-DSA-65`)

`JwksVerifier` builds RFC 9964 / SPKI PEM keys for `ML-DSA-44` and `ML-DSA-65` and attempts native `ext-openssl` verification when backed by OpenSSL 3.5+, throwing `AnonSessionException(501, 'pqc_runtime_unsupported')` on older runtimes. You can also pass a custom `verifyAlgorithm` callable to `JwksVerifier` or `AnonSessionServer`:

```php
$server = new AnonSessionServer(
    projectId: $projectId,
    secretKey: $secretKey,
    verifyAlgorithm: static function (string $alg, \AnonSession\JwkKey $jwk, string $signingInput, string $signature): bool {
        // Delegate ML-DSA-44 / ML-DSA-65 to an FFI or extension verifier
        return \AnonSession\JwksVerifier::verifySignatureWithKey($alg, $jwk, $signingInput, $signature);
    },
);
```

## Development

```sh
composer install
composer cs:check
composer analyse
composer test
```

## License

MIT — see [LICENSE](LICENSE).
