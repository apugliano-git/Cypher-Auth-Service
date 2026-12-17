# Cypher Auth Service

Cypher gives backend applications one place to handle sign-in. A client can register a user, sign in and renew a session. Other services can validate RS256 access tokens with Cypher's public JWKS without sharing its signing key. The service runs as a local engineering demo with Java 21, Spring Boot, PostgreSQL and Redis.

I built the authentication API and its session lifecycle, including the PostgreSQL transaction that rotates refresh tokens, the Redis attempt limits and the HTTP tests that check those decisions under concurrency and dependency failure. Spring Security, JJWT and Bouncy Castle provide the framework and cryptographic primitives.

**Recorded result.** The current suite has 61 Java test executions; the [hosted run for `2207d4d`](https://github.com/apugliano-git/Cypher-Auth-Service/actions/runs/49939457539) passed on 2026-12-16. The [October 2026 local test summary](docs/security/evidence/final-tests.log) records the 52 that existed then. The October [sustained workload record](docs/security/evidence/sustained-final.json) contains 240 admitted synthetic requests in 180 seconds at concurrency one, with zero unexpected responses, server errors or timeouts. The tests used disposable local infrastructure. The [workload methodology and recovery checks](docs/security/audit.md#measured-local-workload) describe the scenario and its capacity limits.

[Try the local API](#local-setup) · [Run the tests without a keystore or app setup](#verification)

## Start with the code

| Engineering decision | Implementation | Verification |
|---|---|---|
| Consume a refresh token once and keep the session's original expiry | [Refresh transaction](src/main/java/com/augustopugliano/cypher/service/RefreshTokenService.java), [PostgreSQL row lock](src/main/java/com/augustopugliano/cypher/repository/RefreshTokenRepository.java) | [Concurrent refresh over HTTP](src/test/java/com/augustopugliano/cypher/AuthIntegrationTest.java#L181), [reuse revokes the session](src/test/java/com/augustopugliano/cypher/AuthIntegrationTest.java#L478) and [signing failure rollback](src/test/java/com/augustopugliano/cypher/AuthIntegrationTest.java#L253) |
| Enforce a strict token contract and let consumers verify it with a public key | [JWT service](src/main/java/com/augustopugliano/cypher/service/JwtService.java), [JWKS endpoint](src/main/java/com/augustopugliano/cypher/controller/JwksController.java) | [JWT contract tests](src/test/java/com/augustopugliano/cypher/JwtContractTest.java) and an independent Spring Security/Nimbus verifier in the HTTP suite |

The current scope is a local JWT/JWKS authentication API. Full OAuth2/OIDC flows, production hardening and end-to-end consumer validation are outside that scope. See the [identity contract](docs/security/identity-contract.md), [security audit](docs/security/audit.md) and [operating procedure](docs/security/operations.md).

## Stack and behavior

Java 21, Maven Wrapper 3.9.16, Spring MVC/Security/Data JPA, PostgreSQL 16, Redis 7, JJWT 0.12.5, Bouncy Castle 1.86; test consumers use Spring Security/Nimbus. The POM is authoritative. Tomcat and Jackson patch overrides are explained in the audit.

- Registration accepts validated emails up to 255 characters and passwords of 12–128 Java characters. Registration also rejects guessable passwords: sequences, repeated blocks, a short list of common words with added digits or symbols, and passwords containing the account email. Login accepts existing passwords of 1–128 characters. Passwords are never trimmed or normalized. Email identity ignores case: new accounts are stored in lowercase. Older accounts stored with mixed case keep working and are never merged; if two differ only in case, each one signs in with its exact stored spelling.
- Argon2id uses 19 MiB memory, two iterations, parallelism one, 16-byte salt and 32-byte hash. Missing accounts also perform one dummy comparison; this mitigates a large timing difference without proving indistinguishability.
- Redis implements an **atomic fixed window from the first attempt**, not a sliding window. Login allows five attempts per IP and 50 per email across all IPs in five minutes, so a single source cannot lock an account (ten or more still can); registration five per IP; refresh 30 per IP. Successful login does not reset the budget. Shared NAT/proxy clients share an IP budget. A window boundary can allow twice the budget over a short interval.
- Access tokens last 900 seconds. Refresh sessions have a seven-day absolute expiry; successors inherit the original expiry. PostgreSQL locks enforce single consumption. Replaying a consumed token more than ten seconds after its rotation also revokes that session's live token; other sessions of the user stay active. Earlier replays count as client retries and are only rejected. There is no logout/admin/session cap endpoint. Revoking refresh does not revoke existing access tokens.
- Audit success means token issuance/persistence committed, not delivery acknowledged by a client. Admitted failed logins are recorded. 429 requests are represented by rate counters, not per-request SQL audit rows; refresh history is the persisted rotation chain.
- Impossible-travel detection is advisory: anomalies do not block login or enable MFA. Missing/corrupt GeoIP data or non-positive travel duration means unknown. Audit time uses the server's local zone; run in UTC consistently and preserve the original zone for legacy records.
- Anthropic explanations are off by default, and also off without a key. Enabling them sends only countries and coarse travel estimates, never credentials/tokens/IP/email. Two workers, a queue of 16, a two-second connect timeout, a five-second cancellable request deadline and response limits bound optional work. Queue saturation drops explanations without failing authentication. LLM text is untrusted and must be escaped by a UI.
- Authentication uses bearer headers and stateless security; no authentication cookies or open CORS are configured. Responses use `Cache-Control: no-store`, except the public JWKS, which consumers may cache for five minutes. Invalid protected requests return 401. Dependency failures return 503 and never silently disable limits.

## API

| Method and route | Input / output | Expected statuses |
|---|---|---|
| POST `/auth/register` | `{ "email": "user@example.com", "password": "SyntheticPassword123!" }` | 201, 400, 409 duplicate, 429, 503 |
| POST `/auth/login` | Same fields; returns `access_token`, `refresh_token`, `expires_in` | 200, 400, 401 credentials, 429, 503 |
| POST `/auth/refresh` | `{ "refresh_token": "<43-character Base64url token>" }`; returns same token fields | 200, 400 format, 401 invalid/replayed/expired, 429, 503 |
| GET `/auth/me` | Bearer token; returns only `id`, `email`, `role` | 200, 401 |
| GET `/.well-known/jwks.json` | Active public RSA key | 200 |

Registration intentionally exposes an existing email (ignoring case) via 409. Login failures do not distinguish missing accounts from incorrect passwords in their status/body. JWT roles are exactly `USER`/`ANALYST`; registration always creates `USER`, with analyst provision described in the identity contract. No granular role-protected endpoint exists, so a positive/negative role authorization (403) contract is not claimed.

POST bodies are capped at 16 KiB, including chunked bodies. Headers are capped at 8 KiB and bearer tokens at 4096 characters. Invalid payloads are rejected before Argon2/DB work. Header/address information from `Forwarded` or `X-Forwarded-For` is ignored; only the socket peer is counted. A trusted proxy deployment requires explicit separate configuration and verification (see contract).

## Pending

- **Logout:** no endpoint ends a session before its refresh token expires.
- **PostgreSQL user:** the app connects as the `postgres` superuser instead of a restricted role.
- **Unpinned versions:** the `Dockerfile` base images and the GitHub Actions use mutable tags.

The [audit](docs/security/audit.md#pending-work) describes the risk and expected change for each one.

## Local setup

The Compose demo requires Docker with Compose, `keytool` (from a JDK) and `curl`. Start in a fresh checkout. The build can download images and Maven dependencies. The service can run locally without cloud accounts, API keys or GeoIP data.

1. Copy `.env.example` to `.env`, choose unique `DB_PASSWORD` and `KEYSTORE_PASSWORD`, leave `ANTHROPIC_ENABLED=false` and `ANTHROPIC_API_KEY` empty.
2. Create a development keystore. The password entered at the prompt must match `.env`; never reuse a personal key:

```bash
umask 077
mkdir -p secrets
chmod 700 secrets
keytool -genkeypair -alias cypher-key -keyalg RSA -keysize 3072 \
  -storetype PKCS12 -keystore secrets/cypher-keystore.p12 \
  -dname "CN=Cypher Development" -validity 365
chmod 600 .env secrets/cypher-keystore.p12
```

3. Optionally obtain a licensed GeoLite2 City database and place it in `secrets/GeoLite2-City.mmdb`. Its absence disables geolocation, not authentication.
4. Run `APP_UID=$(id -u) docker compose up -d --build` as a non-root user. The API binds **127.0.0.1:8080**, PostgreSQL **127.0.0.1:5433** and Redis stays internal. The app reads the keystore from a read-only mount. PostgreSQL and Redis are pinned by digest. The application base images use mutable tags.
5. Once `curl -fsS http://127.0.0.1:8080/.well-known/jwks.json` returns a public RSA key, try a registration against the fresh local database:

```bash
curl -fsS -o /dev/null -w '%{http_code}\n' \
  -H 'Content-Type: application/json' \
  -d '{"email":"reader@example.com","password":"ExampleOnly-2026!"}' \
  http://127.0.0.1:8080/auth/register
```

Expect `201` on the first run. The API table shows how to sign in with the same synthetic account. Run `docker compose down` to stop the demo and retain its volume.

Do not delete an existing PostgreSQL volume to upgrade. The schema script only adds a non-unique index on `lower(email)`; `ddl-auto=validate` remains active. Read the operating procedure for retention, backups, key replacement and exposure prerequisites. Compose's database superuser is a local-demo default, not a least-privilege public deployment.

## Verification

Run the full suite on Linux with Java 21, Python 3 and a local Docker engine accessible to Testcontainers. The workload tests read `/proc`, require more than 2 GiB of available RAM and enforce HTTP and wall-clock deadlines. Run them on an otherwise idle host. The tests generate their own signing keys and start disposable PostgreSQL and Redis containers without Compose setup, a local `.env`, GeoIP files or an Anthropic key.

```bash
./mvnw clean verify
```

This runs JWT, validation and optional-work checks, real HTTP/PostgreSQL/Redis flows, races, failure recovery, independent Java verification, synthetic backup/restore and bounded load tests with attempt limits active. Local Mockito instrumentation is required. Maven writes fresh results to `target/surefire-reports/`, `target/security-load.json` and `target/security-sustained.json`. The [GitHub Actions workflow](.github/workflows/tests.yml) runs the same Java suite and checks the privacy of public evidence. See [hosted runs](https://github.com/apugliano-git/Cypher-Auth-Service/actions/workflows/tests.yml) for commit-specific results.

To repeat only the local campaign:

```bash
./mvnw -Dtest=AuthIntegrationTest#boundedLoadPreservesDatabaseInvariantsAndRecovers test
```

Never point this campaign at public/personal services. The suite also runs three minutes of admitted traffic at concurrency one (60 synthetic source/account workflows; 240 measured requests) with limits active, resource/latency budgets and recovery assertions. The JUnit fixture creates its target and Redis cleanup is limited to its own ephemeral container. Ratchet's preauthenticated load test is not a Cypher authentication benchmark. .NET and full consumer integration are separate pending checks.

## License / author

[MIT](LICENSE). Augusto Pugliano — [GitHub](https://github.com/apugliano-git).
