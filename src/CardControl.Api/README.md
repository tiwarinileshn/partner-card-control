# Card Control API

A security-sensitive **.NET 10 (ASP.NET Core)** API that enables an external partner platform to **lock and unlock** bank-issued corporate credit cards using OAuth 2.0 / OIDC bearer tokens, JWE-encrypted PANs, corporate entitlement checks, Polly downstream resilience, and OpenTelemetry observability.

---

## Running Locally Alongside the Starter Kit

### Option 1: Docker Compose

From the repository root (`PartnerCardControl/`):

```bash
docker compose up --build
```

This builds and starts all services with health checks and automatically generates `.dev-keys/` on first run:
- `mock-identity-provider` on `http://localhost:5090`
- `tokenisation-stub` on `http://localhost:5070`
- `card-platform-stub` on `http://localhost:5080`
- `card-control-api` on `http://localhost:5050` (waits until keys and all stubs are healthy)

### Option 2: Run Directly with .NET 10 SDK

From the repository root, start the three starter stubs in separate terminals:

```bash
dotnet run --project mock-identity-provider --urls http://localhost:5090
dotnet run --project tokenisation-stub --urls http://localhost:5070
dotnet run --project card-platform-stub --urls http://localhost:5080
```

Generate the development JWE key pair once, then start the API (listens on `http://localhost:5050` per `Properties/launchSettings.json`):

```bash
dotnet run tools/jwe-tool.cs -- keygen
dotnet run --project src/CardControl.Api
```

---

## Making a Sample Call

### Option A: Command Line (PowerShell / Bash)

**PowerShell**
```powershell
# 1. Get access token
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:5090/oauth2/token -Body @{
  grant_type    = 'client_credentials'
  client_id     = 'partner-app'
  client_secret = 'dev-only-partner-app-secret'
  scope         = 'api://card-control/.default'
}).access_token

# 2. Encrypt a seeded PAN (Active card in CORP-1001)
$jwe = dotnet run tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4111111111111111

# 3. Call Card Control API to lock the card
Invoke-RestMethod -Method Post `
  -Uri http://localhost:5050/api/v1/cards/control `
  -Headers @{
    Authorization       = "Bearer $token"
    'X-Initiating-User' = 'jane.smith@acme.example'
  } `
  -ContentType 'application/json' `
  -Body (@{
    corporateId  = 'CORP-1001'
    encryptedPan = $jwe
    action       = 'Lock'
  } | ConvertTo-Json)
```

**Bash** (requires `jq`)
```bash
# 1. Get access token
TOKEN=$(curl -s -X POST http://localhost:5090/oauth2/token \
  -d grant_type=client_credentials \
  -d client_id=partner-app \
  -d client_secret=dev-only-partner-app-secret \
  -d scope=api://card-control/.default | jq -r .access_token)

# 2. Encrypt a seeded PAN (Active card in CORP-1001)
PAN_JWE=$(dotnet run tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4111111111111111)

# 3. Call Card Control API to lock the card
curl -s -X POST http://localhost:5050/api/v1/cards/control \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Initiating-User: jane.smith@acme.example" \
  -H "Content-Type: application/json" \
  -d "{\"corporateId\":\"CORP-1001\",\"encryptedPan\":\"$PAN_JWE\",\"action\":\"Lock\"}"
```

Verify the recorded audit trail on the card platform stub:

`http://localhost:5080/cards/ctok_8f3a1c2e9b7d4a01/audit`

### Option B: Interactive Testing with Scalar UI

Once running in `Development`, open:

`http://localhost:5050/scalar/v1`

1. Generate the `access_token` and encrypted PAN using steps 1–2 above.
2. In Scalar UI, open `POST /api/v1/cards/control` -> **Test Request**.
3. Paste `access_token` into the **Bearer** authentication field.
4. Set header `X-Initiating-User` to `jane.smith@acme.example`.
5. Use the JSON body (`"action": "Lock"` or `"Unlock"`) and click **Send**.

---

## API Contract

### `POST /api/v1/cards/control`
- **Headers:** `Authorization: Bearer <JWT>`, `X-Initiating-User: <user-id>` (1–128 chars)
- **Body:**
  ```json
  {
    "corporateId": "CORP-1001",
    "encryptedPan": "<compact-jwe>",
    "action": "Lock"
  }
  ```
  `action` accepts `"Lock"` or `"Unlock"`.
- **200 OK:**
  ```json
  {
    "cardToken": "ctok_8f3a1c2e9b7d4a01",
    "corporateId": "CORP-1001",
    "cardholderName": "Aroha Ngata",
    "maskedPan": "411111******1111",
    "status": "Locked",
    "action": "Lock",
    "updatedAt": "2026-12-09T08:00:00+00:00"
  }
  ```
- **Error Format:** RFC 9457 `application/problem+json` with `code` and `traceId`:
  - `400 InvalidRequest` — missing/invalid `X-Initiating-User`, malformed JSON, missing `corporateId`/`encryptedPan`, or invalid `action`
  - `400 InvalidEncryptedPan` — malformed compact JWE, wrong `alg`/`enc`, unknown `kid`, or failed GCM tag
  - `400 InvalidPan` — decrypted value fails 12–19 ASCII digit or downstream Luhn validation (PAN is never echoed)
  - `401 Unauthorized` — missing, expired, malformed, invalid-signature, or wrong-audience JWT
  - `403 Forbidden` — valid JWT missing `CardControl.Write` role or `azp` claim
  - `403 CorporateNotEntitled` — partner not enabled for `corporateId`, or card's `corporateId` is `null` / mismatched
  - `404 CardNotFound` — card token unknown on card platform
  - `409 CardAlreadyLocked` / `CardNotLocked` — card already in target state
  - `422 CardCancelled` — card is cancelled
  - `503 DownstreamUnavailable` — tokenisation or card platform unavailable / timed out

Health endpoints: `GET /healthz` and `GET /readyz` (verifies at least one JWE private key is loaded).

---

## Running Automated Tests

Build and run the full unit + end-to-end test suite (which automatically spins up the real `mock-identity-provider`, `tokenisation-stub`, and `card-platform-stub` processes on ephemeral ports):

```bash
dotnet build CardControl.slnx
dotnet test tests/CardControl.Api.Tests/CardControl.Api.Tests.csproj --no-build
```

---

## Assumptions

- **Local HTTP vs. AKS TLS:** Plain HTTP (`Jwt:RequireHttpsMetadata = false` in `appsettings.Development.json`) is strictly for local development. In AKS, external TLS terminates at the ingress/service mesh (`RequireHttpsMetadata` remains `true` in `appsettings.json`), and service-to-service calls would use mTLS or workload identity.
- **Partner Identity via `azp` Claim:** The OAuth client ID is taken exclusively from the validated JWT's `azp` claim (`NameClaimType = "azp"`), never from request headers or payload fields. Tokens without `azp` are rejected with `403 Forbidden`.
- **Corporate Entitlements & Matching:** Partner-to-corporate allowlists (`CORP-1001` and `CORP-2002` for `partner-app`) are configured under `Entitlements:Partners` and matched case-sensitively (`StringComparer.Ordinal`). Both checks must pass: (1) the partner is allowlisted for the requested `corporateId` (checked fail-fast before JWE decryption), and (2) the card returned by the card platform belongs to that exact same `corporateId`.
- **PAN Handling & Privacy:** Incoming PANs are compact JWEs (`alg: RSA-OAEP-256`, `enc: A256GCM`) with a valid `kid`. Decrypted PANs are validated as 12–19 ASCII digits, held strictly in memory, zeroed out via `CryptographicOperations.ZeroMemory`, and never written to logs, telemetry tags, or error responses.
- **Audit Ownership:** The card platform is the audit system of record. This API validates `X-Initiating-User` (1–128 trimmed characters) and forwards both `initiatingUser` and the `azp`-derived `channel` to the card platform on every lock/unlock transition, without maintaining a separate local audit store.
- **Operational Identifiers:** Masked PANs and card tokens (`ctok_...`) are treated as safe operational identifiers for API responses, logs, and OpenTelemetry spans.

---

## Shortcuts Taken & What I'd Do With More Time

- **Key & Secret Management:** Development RSA private keys live on disk (`.dev-keys/`) and partner entitlements live in `appsettings.json`. For production on AKS, I would store JWE decryption keys in Azure Key Vault / Managed HSM (supporting automated `kid` rotation without restarts) and source partner entitlements from a managed store or policy service.
- **Custom Compact JWE Decryptor:** `JwePanDecryptor` parses and decrypts 5-part compact JWEs directly using .NET `RSA` and `AesGcm` instead of adding a third-party JOSE library. With more time, I would evaluate integrating Key Vault key-unwrap or a vetted JOSE library for broader algorithm/rotation lifecycle support.
- **Resilience & Idempotency:** Downstream calls currently include Polly per-attempt timeouts, total timeouts, and bounded exponential retries with jitter. With more time, I would add circuit breakers, rate limiting, and `Idempotency-Key` support for safe partner retries.
- **Production Observability & Deployment:** OpenTelemetry tracing and custom metrics are wired up (with optional OTLP/console exporters), along with Docker Compose and `/healthz` + `/readyz` probes. Next steps for AKS would include Kubernetes manifests/Helm charts, OTLP collector integration, dashboards/alerts, and load/contract testing.

---

## Time Spent

- **Total time spent:** 2 hours.

---

## Use of AI Tools

- **How AI was used:** Used an AI coding assistant as a productivity aid for boilerplate scaffolding, generating repetitive unit/integration test cases, refining Docker Compose configuration, and polishing README documentation.
- **Engineering ownership & verification:** All architecture, API contract design, security controls (JWT role/`azp` validation, fail-fast corporate entitlement checks, JWE decryption & memory zeroing, PAN privacy rules), and downstream error-handling decisions were designed, reviewed, and verified manually against the starter kit requirements and stubs.
