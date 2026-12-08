# Enterprise IAM, SCIM 2.0 & Sovereign Preflight Core (.NET 10)

A compact .NET 10 library implementing B2B directory provisioning (`SCIM 2.0`), `OIDC PKCE (S256)` session rotation with refresh-token replay revocation, and air-gapped deployment preflight checks. Built to run deterministically offline with zero external runtime dependencies beyond the .NET 10 SDK.

## Components

| Module | File | Responsibility |
|---|---|---|
| SCIM 2.0 Directory | [ScimDirectoryService.cs](src/IamCore/ScimDirectoryService.cs) | Idempotent user upserts, deactivation cleanup, RFC 7644 `eq` / `co` / `sw` filter queries, RBAC group sync plans |
| OIDC & Session Ledger | [OidcSessionService.cs](src/IamCore/OidcSessionService.cs) | `S256` constant-time PKCE verification, refresh token generation tracking, family-wide replay revocation, tenant consent audit |
| Sovereign Preflight | [SovereignPreflightValidator.cs](src/IamCore/SovereignPreflightValidator.cs) | Validates PostgreSQL TLS, SCIM bearer secret length (`>= 32`), HTTPS OIDC issuer, offline Root CA path, and JWT clock skew (`0..120s`) |
| Quickstart Smoke Flow | [IamQuickstartRunner.cs](src/IamCore/IamQuickstartRunner.cs) | Runs SCIM query + group reconciliation, PKCE + replay defense, and unsafe vs. hardened sovereign preflight end-to-end |

## Quick Start

Requires the **.NET 10 SDK** (`dotnet --version` `10.0.x`):

```bash
git clone https://github.com/itsoumya-d/enterprise-iam-scim-core.git
cd enterprise-iam-scim-core
dotnet test tests/IamCore.Tests/IamCore.Tests.csproj --verbosity normal
```

Using the library directly in C#:

```csharp
using IamCore;

var summary = IamQuickstartRunner.RunBaselineSmoke();
Console.WriteLine($"Active={summary.ActiveScopedUsers} Add={summary.GroupAdditions} Remove={summary.GroupRemovals} PKCE={summary.PkceVerified} ReplayRevoked={summary.ReplayRevokedSession} UnsafeBlockers={summary.UnsafeBlockerCount} HardenedReady={summary.HardenedPreflightReady}");
```

## Real Output

Observed output running `dotnet test tests/IamCore.Tests/IamCore.Tests.csproj --verbosity normal` on .NET `10.0.14` (`darwin` / `xUnit.net 2.8.2`):

```text
Test run for .../tests/IamCore.Tests/bin/Debug/net10.0/IamCore.Tests.dll (.NETCoreApp,Version=v10.0)
[xUnit.net 00:00:00.00] xUnit.net VSTest Adapter v2.8.2+699d445a1a (64-bit .NET 10.0.14)
  Passed IamCore.Tests.IamCoreTests.SovereignPreflightBlocksUnsafeAirGappedConfigAndPassesHardenedBundle [7 ms]
  Passed IamCore.Tests.IamCoreTests.ScimConflictEmptyUsernameAndMalformedFilterThrowExplicitErrors [1 ms]
  Passed IamCore.Tests.IamCoreTests.OidcShortVerifierUnknownRefreshTokenAndConsentAuditBehaveSafely [5 ms]
  Passed IamCore.Tests.IamCoreTests.ScimFilterAndGroupReconciliationWorkDeterministically [1 ms]
  Passed IamCore.Tests.IamCoreTests.OidcPkceAndRefreshFamilyReuseRevokesEntireFamily [1 ms]
  Passed IamCore.Tests.IamCoreTests.QuickstartRunnerExecutesScimOidcAndSovereignFlowsDeterministically [3 ms]

Test Run Successful.
Total tests: 6
     Passed: 6
 Total time: 0.8054 Seconds
```

`IamQuickstartRunner.RunBaselineSmoke()` produces:
- `ActiveScopedUsers = 1`, `GroupAdditions = 1`, `GroupRemovals = 1`
- `PkceVerified = true`, `ReplayRevokedSession = true`
- `UnsafePreflightBlocked = true` (`UnsafeBlockerCount = 5`), `HardenedPreflightReady = true`

## How It Is Tested

- **Suite**: [tests/IamCore.Tests/IamCoreTests.cs](tests/IamCore.Tests/IamCoreTests.cs) (`xUnit` `2.9.2` on `.NET 10`) covers deterministic SCIM filter/reconciliation, duplicate `userName` conflicts, empty/malformed inputs, fixed-time PKCE `S256`, full refresh-token family revocation on replay, tenant consent lookup, and sovereign air-gapped preflight checks.
- **CI**: [.github/workflows/ci.yml](.github/workflows/ci.yml) runs `dotnet test tests/IamCore.Tests/IamCore.Tests.csproj --verbosity normal` on `ubuntu-latest` (`dotnet-version: "10.0.x"`) on every pull request and push to `main`.

## Limits
- Uses in-memory dictionaries and lists; persistent PostgreSQL / Redis storage and live HTTP controller bindings are outside this core library scope.

## Integration with GovPass
- Together, `govpass` and `enterprise-iam-scim-core` gate applicant intake auto-submission on SCIM active status, OIDC PKCE/replay verification, and sovereign preflight compliance (`baseline=2/6 -> gated=6/6`).
- Run end-to-end from a sibling `govpass` checkout: `node integrations/enterprise-iam-scim-core/example.mjs --iam-dir=/path/to/enterprise-iam-scim-core`
- Adapter and Jest tests live in `govpass` under `integrations/enterprise-iam-scim-core/`.
