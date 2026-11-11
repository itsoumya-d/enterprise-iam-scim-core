# Enterprise IAM, SCIM 2.0 & Sovereign Preflight Core (.NET 10)

Reference implementation covering enterprise B2B authentication, directory provisioning, session replay defense, and air-gapped deployment readiness:

- **SCIM 2.0 Provisioning (`ScimDirectoryService.cs`)**: RFC 7644 `eq` / `co` / `sw` filter evaluation, conflict-safe upserts, deactivation cleanup, and RBAC group reconciliation plans.
- **OIDC PKCE & Session Tree (`OidcSessionService.cs`)**: `S256` fixed-time PKCE verifier, refresh-token rotation with automatic family-wide revocation on token replay, and tenant consent auditing.
- **Sovereign Deployment Preflight (`SovereignPreflightValidator.cs`)**: Checks air-gapped Root CA bundles, PostgreSQL TLS verification, secret entropy, and JWT skew bounds.

```bash
dotnet test
```
