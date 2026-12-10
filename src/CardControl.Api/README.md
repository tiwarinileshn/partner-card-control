# Card Control API

A security-sensitive **.NET 10 (ASP.NET Core)** API that enables an external partner platform to **lock and unlock** bank-issued corporate credit cards using OAuth 2.0 / OIDC bearer tokens, JWE-encrypted PANs, corporate entitlement checks, and OpenTelemetry observability.

## Running Locally Alongside the Starter Kit

### Docker Compose

From the repository root (`starter/`):

```bash
docker compose up --build
```

This builds and starts all services with health checks and automatically generates `.dev-keys/` on first run:
- `mock-identity-provider` on `http://localhost:5090`
- `tokenisation-stub` on `http://localhost:5070`
- `card-platform-stub` on `http://localhost:5080`
- `card-control-api` on `http://localhost:5050` (waits until keys and all stubs are healthy)

## Testing with Scalar UI

Once the environment is running, open the interactive API documentation in your browser:

`http://localhost:5050/scalar/v1`

Because the API requires a signed OAuth 2.0 JWT and a JWE-encrypted PAN, generate those two inputs first:

**PowerShell**
```powershell
# 1. Get access token
(Invoke-RestMethod -Method Post -Uri http://localhost:5090/oauth2/token -Body @{
  grant_type    = 'client_credentials'
  client_id     = 'partner-app'
  client_secret = 'dev-only-partner-app-secret'
  scope         = 'api://card-control/.default'
}).access_token

# 2. Encrypt a seeded PAN (Active card in CORP-1001)
dotnet run tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4111111111111111
```

**Bash**
```bash
# 1. Get access token
curl -s -X POST http://localhost:5090/oauth2/token \
  -d grant_type=client_credentials \
  -d client_id=partner-app \
  -d client_secret=dev-only-partner-app-secret \
  -d scope=api://card-control/.default

# 2. Encrypt a seeded PAN (Active card in CORP-1001)
dotnet run tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4111111111111111
```

Then in **Scalar UI** (`POST /api/v1/cards/control` -> **Test Request**):
1. **Authentication (Bearer):** Paste the `access_token` into the **Bearer** token field.
2. **Headers:** Set `X-Initiating-User` to e.g. `jane.smith@acme.example`.
3. **Body:**
   ```json
   {
     "corporateId": "CORP-1001",
     "encryptedPan": "<paste-jwe-here>",
     "action": "Lock"
   }
   ```
4. Click **Send** to execute (and switch `"action"` to `"Unlock"` to unlock it again).
5. You can verify the recorded audit trail on the card platform stub at `http://localhost:5080/cards/ctok_8f3a1c2e9b7d4a01/audit`.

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
  - `400 InvalidRequest` — missing/invalid `X-Initiating-User`, malformed JSON, or invalid `action`
  - `400 InvalidEncryptedPan` — malformed compact JWE, wrong `alg`/`enc`, unknown `kid`, or failed GCM tag
  - `400 InvalidPan` — decrypted value fails 12–19 digit or downstream Luhn validation (PAN is never echoed)
  - `401 Unauthorized` — missing, expired, malformed, or wrong-audience JWT
  - `403 Forbidden` — valid JWT missing `CardControl.Write` role or `azp` claim
  - `403 CorporateNotEntitled` — partner not enabled for `corporateId`, or card's `corporateId` is `null` / mismatched
  - `404 CardNotFound` — card token unknown on card platform
  - `409 CardAlreadyLocked` / `CardNotLocked` — card already in target state
  - `422 CardCancelled` — card is cancelled
  - `503 DownstreamUnavailable` — tokenisation or card platform unavailable / timed out

---

## Running Automated Tests

Build and run the full unit + end-to-end test suite (which automatically spins up the real `mock-identity-provider`, `tokenisation-stub`, and `card-platform-stub` processes on ephemeral ports):

```bash
dotnet build CardControl.slnx
dotnet test tests/CardControl.Api.Tests/CardControl.Api.Tests.csproj --no-build
```

---