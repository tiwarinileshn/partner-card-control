# Card Control API

This .NET 10 ASP.NET Core API lets an authenticated partner lock or unlock a corporate card. It validates OAuth 2.0/OIDC bearer tokens, decrypts the partner's JWE-protected PAN, exchanges the PAN for a card token, checks partner and card entitlement, forwards the initiating person to the card platform, and records OpenTelemetry signals.

## Requirements and implementation

- **Partner authentication:** `POST /api/v1/cards/control` requires a bearer JWT with the `CardControl.Write` role. Issuer, audience, lifetime, issuer signing key, and role are validated. The `azp` claim is used as the partner channel and is never accepted from the request body.
- **Encrypted PAN:** The request body carries an RSA-OAEP-256/A256GCM compact JWE. The API validates the protected header, key identifier, JWE structure, GCM authentication tag, PAN length and digit-only content. The plaintext PAN is kept in memory only and is not echoed or logged.
- **Entitlement:** `CORP-1001` and `CORP-2002` are enabled for `partner-app`. The API first checks the partner allowlist, then verifies that the resolved card's corporate ID matches the corporate ID in the request.
- **Downstream flow:** PAN to card token through the tokenisation stub, card lookup and state transition through the card platform stub. The initiating user from `X-Initiating-User` and the `azp` partner channel are passed on lock and unlock requests.
- **Errors:** RFC 9457 problem responses include a machine-readable `code` and `traceId`.

## API contract

```http
POST /api/v1/cards/control
Authorization: Bearer <JWT>
X-Initiating-User: jane.smith@acme.example
Content-Type: application/json
```

```json
{
  "corporateId": "CORP-1001",
  "encryptedPan": "<compact-jwe>",
  "action": "Lock"
}
```

`action` accepts `Lock` or `Unlock`. A successful response includes the card token, corporate ID, cardholder name, masked PAN, resulting status, action and update time.

## Run locally

### Docker Compose

From the repository root:

```bash
docker compose up --build
```

The API is available at `http://localhost:5050`. Scalar UI is at `http://localhost:5050/scalar/v1`.

Docker Compose starts the mock identity provider on `5090`, tokenisation stub on `5070`, and card platform stub on `5080`, and generates the development JWE key pair.

### Run without Docker

Start the three starter stubs in separate terminals:

```bash
dotnet run --project mock-identity-provider --urls http://localhost:5090
dotnet run --project tokenisation-stub --urls http://localhost:5070
dotnet run --project card-platform-stub --urls http://localhost:5080
```

Generate the development key pair, then start the API:

```bash
dotnet run tools/jwe-tool.cs -- keygen
dotnet run --project src/CardControl.Api
```

The API's local JWE key path and downstream URLs can be changed in `appsettings.json` or environment variables.

## Sample call

PowerShell:

```powershell
$token = (Invoke-RestMethod -Method Post `
  -Uri http://localhost:5090/oauth2/token `
  -Body @{
    grant_type = "client_credentials"
    client_id = "partner-app"
    client_secret = "dev-only-partner-app-secret"
    scope = "api://card-control/.default"
  }).access_token

$jwe = dotnet run tools/jwe-tool.cs -- encrypt `
  --key .dev-keys/bank-dev-1.public.pem `
  4111111111111111

Invoke-RestMethod -Method Post `
  -Uri http://localhost:5050/api/v1/cards/control `
  -Headers @{
    Authorization = "Bearer $token"
    "X-Initiating-User" = "jane.smith@acme.example"
  } `
  -ContentType "application/json" `
  -Body (@{
    corporateId = "CORP-1001"
    encryptedPan = $jwe
    action = "Lock"
  } | ConvertTo-Json)
```

Verify the audit trail at `http://localhost:5080/cards/ctok_8f3a1c2e9b7d4a01/audit`.

## Assumptions

- Local HTTP is for development only. In AKS, TLS termination is expected at the ingress/service mesh and downstream calls would use service-to-service authentication.
- The mock identity provider's `azp` claim identifies the OAuth client.
- Corporate IDs are treated as case-sensitive, exact configuration matches.
- The partner may act only on cards whose card-platform corporate ID exactly matches the requested and allowlisted corporate ID.
- The card platform is the audit system of record; the API forwards and does not independently maintain an audit trail.
- Masked PANs and card tokens are safe operational identifiers for API responses and telemetry.

## Shortcuts and future work

- Development key material and mock secrets are intentionally not production secrets.
- Retry, timeout and circuit resilience are implemented for downstream HTTP calls, but no distributed secrets manager or key rotation service is used.
- The implementation has unit and end-to-end tests but should gain load testing and formal contract tests before production.
- Production readiness would add AKS ingress TLS, mTLS or workload identity for downstream calls, Azure Key Vault/Managed HSM key integration, distributed tracing exports, alerting, non-repudiation-grade audit review, rate limiting and replay/idempotency controls.
- The JWE decryption implementation uses explicit compact-JWE parsing rather than a third-party JOSE library for this exercise.

## Tests

Run the full suite:

```bash
dotnet test tests/CardControl.Api.Tests/CardControl.Api.Tests.csproj
```

The suite includes authentication, role, entitlement, JWE, PAN privacy, downstream failure, lock/unlock, audit and OpenAPI coverage.

## Time spent

The repository did not contain an earlier, machine-verifiable time log, so the exercise time is not recorded numerically.

## AI tools

AI assistance was used for implementation, README drafting and test/README verification. Changes were checked by building and running the repository test suite.
