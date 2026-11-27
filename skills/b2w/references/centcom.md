# Repo playbook: `malaiinfra/centcom` (Centcom / Mal SuperApp)

Read this before Phase 2 when the target is this repo. It is a map, not an
assessment — every claim here still needs verification against the current
commit.

## What the system is

A Go monolith that is the central command for the Mal SuperApp: customer
onboarding (KYC/KYB via Sumsub), identity documents, cases and compliance
review, product/card lifecycle, screening (adverse media, sanctions), referrals,
notifications, payments, staff back-office, and a customer/staff web portal.
It calls the **product-gate** service over Connect RPC for the product catalog
and eligibility rules, and an **ai-agents** service for LLM-backed work
(Document AI verdicts, adverse-media review, AI campaigns, PIR review).

Trust model in one line: **customers are untrusted internet users; staff are
corporate-VPN users on a separate listener; agents are machine identities on
internal APIs.**

## Layout → report sections

| Path | What it is | Report relevance |
|---|---|---|
| `services/api/api.go` | Listener construction: public `:9090` vs staff `:9094` (ADR-0068) | Attack surface, trust boundaries |
| `services/{customer,staff,control,public,s2s,internal,txauth}/routes.go` | Connect RPC service registration + interceptor chains per service | **The API surface** — enumerate every service here |
| `proto/**/v1/*.proto` | Service + event + request/response schemas | Input vectors, field constraints (protovalidate) |
| `pkg/domain/**` | All business logic; `pkg/domain/internal/**` is private | Authz, validation, write paths |
| `pkg/domain/internal/policies/*.cedar` | Cedar authorization policies (customer, service, global, staff, onboarding, …) | Authorization model |
| `pkg/auth/**` | Interceptors: JWT/OIDC (Clerk + Okta), API key, dual, admin, boundary, step-up | Auth model, session handling |
| `pkg/httpmw/**` | HTTP middleware: access level, route tagging, token redaction, deadlines, referrer | Reachable-path analysis, log hygiene |
| `pkg/ratelimit/` | Rate limiting | Abuse surface |
| `pkg/vault/`, `pkg/postgres/` | Secrets/KMS, DB pools, DDL runner | Key management, secrets in env |
| `pkg/domain/internal/encryption` (see `docs/reference/encryption.md`) | PII envelope encryption, DEK per subject, crypto-shredding | Data protection |
| `pkg/logredact/` | Log redaction | PII leakage checks |
| `pkg/featureflags/` | Process-wide flags from mal-experimentation | Bypass surface: flag-gated controls |
| `pkg/signals/` | CEL rule engine over events | Rule injection / misconfiguration |
| `pkg/eventstore/**`, `pkg/domain/internal/es/**` | Event sourcing, projections (`proj_*`) | Trust in projected state, replay |
| `pkg/adaptors/aiagents/` | HTTP client to the ai-agents LLM service | **AI ingress/egress** |
| `services/adversemediaagent/`, `services/aireviewsweep/`, `services/piragent/` | AI-triggering handlers and sweeps | AI ingress reachability |
| `services/workflows/**` | DBOS durable workflows (activation, campaigns, screening review) | Async re-entry, replay, identity rebuild |
| `pkg/adaptors/**`, `pkg/ingest/**` | Outbound adapters, NATS/SQS consumers, mailboxes | SSRF, message injection |
| `services/webhooks/**` | Inbound webhooks: Clerk, Sumsub, Shufti, Oscilar, Resend | Unauthenticated internet-facing input |
| `services/uploads/`, `services/downloads/` | Token-authenticated file upload/download | Unauthenticated-ish file input |
| `services/{txauth,mailbox,otpguardretention,ratelimitsweep,identityclaimsweep,…}` | Sweeps and side services | Scheduled attack surface |
| `web/portal/**` | React SPA (staff/customer portal) | DOM XSS, auth token handling, CORS |
| `clients/{java,python}/` | Generated SDKs | Consumer-side validation gaps |
| `cmd/*` | CLIs: `centcom`, `centcom-dev`, `centcom-consumer`, `esdocs`, `efr-live/replay`, devicerisk-* | Ops surface, seed data, credential handling in CLIs |
| `.github/workflows/**` | CI: CodeQL, Sonar, agentic review, image scan, vendor scan | Supply chain |
| `docker/`, `Dockerfile` | Container build, compose | Base image age, non-root, secrets in build |
| `docs/adr/`, `docs/reference/` | Intended controls | Documented-vs-implemented gaps |

## The API surfaces (Phase 3 head start)

Enumerate the protos, but here is the shape:

- **Customer API** (public listener, Clerk session JWT): `customer.v1.*` — waitlist,
  products, questionnaires, device risk, EFR, uploads, documents.
- **Public API** (public listener, `PUBLIC_API_KEY` bearer): `public.v1.*` —
  reference data. If `PUBLIC_API_KEY` is empty or has a shipped default, that is
  an unauthenticated-data finding.
- **Staff API** (staff listener, Okta OIDC): `staff.v1.*`, `control.v1.*` —
  the highest-value target: bulk case operations, feature/config, pricing,
  card issuance settings, campaigns.
- **S2S / agent API** (`s2s.v1.*`, API key): `CustomerAuthService`,
  `PayoutDetailsService`, `CustomerProfileService`, `DeviceRiskService`,
  `OtpGuardService`, `DocumentDownloadService`, `DocumentService`,
  `LoanDetailsService`, `DocumentClaimsService`, `ProductEligibilityService`,
  `CustomerSnapshotService`, `ScreeningAgentService`, `DocumentInventoryService`,
  `RFIService`, `CaseService`, `QuestionnaireService`, `CustomerCaseService`,
  `SumsubService`, `HouseholdCardService`. Note the **agent surfaces** —
  services an LLM agent can call. Those are the highest-risk RPCs.
- **TxAuth** (`txauth.v1.*`): transaction authentication / step-up challenges.
- **Non-RPC HTTP**: `POST /uploads/{token}`, `GET /downloads/{...}`,
  `POST /email/verify`, `GET /admin/privacy-catalog.json`,
  `POST /staff/ai-feedback`, `GET /openapi.yaml`, `GET /docs`,
  `GET /config.json`, `GET /healthz`, `GET /health`, plus the SPA at `/`.

Two listeners on one binary, separated by **ingress** (ADR-0068) — an assessor
must confirm the staff listener is not reachable from the public ingress.

## Authorization model (Phase 5 head start)

Two layers, per the repo's rule 2 and ADR-0067:

1. Every `domain.Client` method calls `policies.Authorize` **before** any DB
   work (Cedar policies in `pkg/domain/internal/policies/`).
2. `control.v1` also goes through a Connect interceptor.

Consequences worth testing:

- A new `domain.Client` method that forgets `Authorize` is an
  **authorization-bypass finding**. Grep for `func (c *Client)` methods and
  check each has an `Authorize` call before the first query.
- Cedar policies are allow/deny by role and resource — enumerate the roles and
  check whether a customer role can reach a staff-only action, and whether
  `service.cedar`'s system-role wildcard is reachable from a customer-scoped
  identity.
- `pkg/control/internal/policies/` is a **second, separate** Cedar engine for
  the control plane — do not assume control-plane authorization is covered by
  the domain engine.

Object-level authz: for each handler that takes an id, verify the id is used
as a *predicate* (owner/tenant filter) rather than a bare lookup key. The
domain layer is where the tenant filter must live — check that
`customer_id`/`party_id` scoping is present in the query, not just in the
handler's precondition.

## Data protection (Phase 10 head start)

- PII is marked in code with `// PII: description` — grep for that marker to
  build the PII inventory mechanically:
  `grep -rn '// PII:' --include=*.go .`
- Envelope encryption, one DEK per subject, crypto-shredding via a `PIIForgotten`
  event appended **before** the DEK is zeroed
  (`pkg/domain/internal/es/forget.go`). Check ordering — reversing it destroys
  the erasure audit trail.
- Logging: `slog.{Info,Warn,Error}Context` only, IDs not PII (rule 22). Look
  for `fmt.Printf`, `log.Print`, `slog.Info` with a struct, and any `%v` of a
  PII struct.
- Secrets come from env (`services/config/config.go` is the full list). Any
  env var with a **default value** that looks like a credential is a finding.
  Check `PUBLIC_API_KEY`, `DOCS_BASIC_AUTH`, `PRODUCT_GATE_API_KEY`, the
  webhook signing secret, `IDENTITY_KEY_PEPPERS`, and the vault config.

## AI / LLM surface (Phase 6 head start)

Known ingress paths — verify each and determine reachability:

| Ingress | Where | Who can reach it |
|---|---|---|
| AI campaign prompt (≤4000 runes, trimmed) | `pkg/domain/ai_campaign.go`, `pkg/domain/internal/aicampaign/store.go`, `services/control/ai_campaign.go` | Staff operator; prompt ends up in generated email body |
| Document AI verdict | `services/documentreview/`, `services/verdicts/`, ai-agents | Uploaded document content (customer-controlled) → model verdict → **authoritative business decision** (document accepted/rejected, account opening) |
| Adverse-media review request | `services/workflows/ai_screening_review.go`, `pkg/adversemediasqs/`, `services/adversemediaagent/` | Staff press → SQS → ai-agents |
| AI feedback proxy | `services/staff/ai_feedback_proxy.go` → `pkg/adaptors/aiagents` (`POST /ai/centcom/feedback`) | Staff; **customer PII (document id, customer id) is proxied to a third-party LLM service** |
| PIR agent | `services/piragent/` | Staff-triggered |
| Segment prompts | `services/control/segment.go` (`Prompt` field) | Staff |
| AI sweep | `services/aireviewsweep/` | Scheduled |

The highest-value AI finding in this codebase is almost certainly:
**customer-supplied document content reaches a model whose verdict gates
account opening and document acceptance.** Test whether the guardrail can be
made to emit a false verdict, and whether the verdict is re-validated
deterministically before it becomes a state change.

Also verify:
- `pkg/adaptors/aiagents/client.go` — same-host redirect check, 16 KiB response
  cap, `X-Feedback-Api-Key` header. Check that the API key cannot be exfiltrated
  via a redirect and that the proxy does not let the caller choose the URL.
- Whether PII is redacted before being sent to the third party
  (`docs/reference/privacy-catalog.md` / `pkg/privacycatalog/catalog.json`
  exist — use them).
- Whether model output is parsed and used in a sink (SQL, email body, URL, or
  a state change) without validation.

## Architecture weaknesses (Phase 12 head start)

These are design-level and are the most valuable findings a black-box tester
would miss. Check each:

- **Two listeners, one binary** (ADR-0068): the ingress separation is the
  security boundary. Verify the public ingress does not route to the staff
  listener and that `public.v1` is not mounted on the staff path by mistake.
- **Event-sourced writes + `proj_*` projections**: a projection that is
  authoritative for a decision (eligibility, restriction, hold) can be stale
  or tampered via event replay. Check that security decisions read canonical
  state at evaluation time (repo rule 36) and not a copied tag.
- **DBOS workflows re-enter with a rebuilt principal**: an async step that
  reconstructs identity from serialized input can be replayed by an attacker
  who controls the workflow input, or can run with elevated scope.
- **Feature flags gate controls** (rule 37): a flag read as "off" in the
  service but "on" in the UI (or vice versa) is a bypass. Look for flags around
  authz, rate limiting, step-up, and cooling-off periods.
- **Single public API key** for all S2S traffic: no per-client scoping, no
  rotation, no mTLS. A leaked key is a full agent-surface compromise. Check
  `services/s2s/routes.go` for which services share one key.
- **Product-gate as a remote dependency**: eligibility rules and a CEL
  requirement string. Rule 35: a CEL string starting with `!` must be
  double-quoted in the YAML — a quoting bug becomes an eligibility bypass.
- **Queue/outbox**: `business_events_outbox` publishes externally. Who can
  publish? Does the consumer trust the payload shape?
- **Uploads by one-time token**: tokens are encrypted and single-use. Test
  replay, cross-document token reuse, content-type mismatch
  (`services/uploads/evidence_content.go` compares declared MIME to bytes),
  and whether a token from one customer can be replayed after ownership
  change.

## Dependencies & supply chain (Phase 13 head start)

- Go: `go.mod` pins `go 1.26.10`. Check every dependency against the latest
  release; `mise.toml` deliberately pins `go = "1.26.9"` because `osv-scanner`'s
  bundled govulncheck and CodeQL's extractor both fail on go1.27 — do not
  "fix" that by bumping, it is a documented trade-off and belongs in the
  report as an accepted risk.
- Node: `web/portal/package.json`, `clients/*` — check `npm audit`.
- Python: `clients/python` via uv; `pip-audit`.
- Containers: `Dockerfile`, `docker/docker-compose.yaml` — base image age, user,
  whether the toolchain stays in the image.
- CI: `.github/workflows/` — CodeQL (`codeql.yaml`), Sonar, `image-pr-scan.yml`,
  `on-nightly-vendor.yml`, `agentic-review.yml`. Check whether they run on
  PRs from forks, whether they have `permissions:` blocks, and whether any
  workflow interpolates an untrusted `${{ github.event.* }}` into a shell.

## Report conventions for this repo

Cite the repo's own numbered rules when a finding contradicts them — it makes
the finding actionable for the team:

- rule 1 pointers, rule 7 nil guards, rule 8 error wrapping
- rule 2 permissions (Cedar two layers), rule 11 PII marking, rule 12 sealing /
  crypto-shredding
- rule 15 migrations, rule 17 single schema, rule 18 hard FKs, rule 19
  cross-entity transactions, rule 20 projections
- rule 21 validation (collect all errors), rule 24 error mapping, rule 25 proto
  events, rule 26 enum mapping, rule 28 timestamps
- rule 22 logging, rule 23 observability, rule 37 feature flags
- rules 35–36 product-gate

Remediation advice that matches the repo's idiom ("the fix belongs in the
domain layer behind a Decider, not in the handler") lands better than generic
advice.

## Fast recon commands

```bash
# Every RPC surface (service + method), from the protos
grep -rn 'rpc \|service ' --include=*.proto proto | sed 's/:.*rpc /  /' | head -200

# Every domain.Client method — check each for an Authorize call
grep -rn '^func (c \*Client)' pkg/domain/*.go | wc -l

# PII inventory (mechanical)
grep -rn '// PII:' --include=*.go . | wc -l

# Cedar policies
ls pkg/domain/internal/policies/ pkg/control/internal/policies/

# Interceptors per surface
grep -rn 'Interceptor' services/*/routes.go | head -40

# Env config and defaults
grep -rn 'os.Getenv' services/config/config.go | head -60
```
