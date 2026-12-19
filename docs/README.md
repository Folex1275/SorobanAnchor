# Documentation Index

This page is the categorized entry point for the `docs/` directory. Each table
lists a page and when to read it. The module-level architecture map lives in
[ARCHITECTURE.md](ARCHITECTURE.md), contribution and validation rules in
[CONTRIBUTING.md](CONTRIBUTING.md), and the repository overview in the root
[README.md](../README.md).

Validate every documentation change before opening a PR:

```bash
bash scripts/validate-docs.sh
```

## Start here

| Page | Purpose |
|---|---|
| [ONBOARDING.md](ONBOARDING.md) | Local setup, prerequisites, glossary, and the first-contribution path |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Module responsibilities, native vs. WASM split, cryptographic boundary |
| [CONTRIBUTING.md](CONTRIBUTING.md) | PR checks, documentation standards, ownership map |
| [BUILD_TARGETS.md](BUILD_TARGETS.md) | Build outputs and commands at a glance |

## Protocol references

| Page | Purpose |
|---|---|
| [sep6-field-mapping.md](sep6-field-mapping.md) | Raw-to-normalized field mapping for SEP-6 deposit, withdrawal, and transaction status |
| [sep6-status-normalization.md](sep6-status-normalization.md) | SEP-6 status strings, casing, and classification rules |
| [vendor-status-mapping.md](vendor-status-mapping.md) | Registering proprietary anchor status strings |
| [sep10-validation-matrix.md](sep10-validation-matrix.md) | SEP-10 JWT verification cases |
| [sep10-identity-relationships.md](sep10-identity-relationships.md) | SEP-10 issuers, attestors, and subjects |
| [sep24-origin-pinning.md](sep24-origin-pinning.md) | Pinning SEP-24 interactive URLs to an expected origin |
| [sep24-url-validation.md](sep24-url-validation.md) | SEP-24 URL validation and open-redirect rejection |
| [sep24-response-troubleshooting.md](sep24-response-troubleshooting.md) | Diagnosing rejected SEP-24 responses |
| [sep31-field-reference.md](sep31-field-reference.md) | SEP-31 direct payment fields |
| [sep38-quote-lifecycle.md](sep38-quote-lifecycle.md) | Quote lifecycle states, expiry boundary, and freshness |
| [asset-code-normalization.md](asset-code-normalization.md) | Asset code validation and normalization |
| [stellar-toml-discovery.md](stellar-toml-discovery.md) | Anchor discovery via `stellar.toml` |
| [domain-validation-errors.md](domain-validation-errors.md) | Anchor domain validation failure modes |

Focused tests for protocol behavior live under `tests/` (for example,
`tests/sep6_field_mapping_tests.rs`, `tests/sep10_validation_tests.rs`, and
`tests/sep24_origin_pinning_tests.rs`); see each page for its specific test
reference.

## Contract reference and lifecycle

| Page | Purpose |
|---|---|
| [CONTRACT_FUNCTIONS.md](CONTRACT_FUNCTIONS.md) | Contract entry points and authorization model |
| [error-codes.md](error-codes.md) | Stable contract error codes |
| [replay-protection-boundaries.md](replay-protection-boundaries.md) | Replay protection scope for attestations and webhooks |
| [attestor-roles.md](attestor-roles.md) | Attestor registration, revocation, and roles |
| [key-rotation-scope.md](key-rotation-scope.md) | SEP-10 key rotation procedures |
| [admin-audit-log.md](admin-audit-log.md) | Admin audit log semantics |
| [audit-log-sensitive-fields.md](audit-log-sensitive-fields.md) | Redaction of sensitive fields in audit records |
| [migration-guide.md](migration-guide.md) | Schema versioning and data-preserving migrations |
| [upgrade-playbook.md](upgrade-playbook.md) | Production upgrade and rollback runbook |
| [gas-and-storage-costs.md](gas-and-storage-costs.md) | On-chain cost characteristics |
| [ledger-boundary-testing.md](ledger-boundary-testing.md) | Ledger timestamp boundary tests |

## Testing and fixtures

| Page | Purpose |
|---|---|
| [mock/README.md](mock/README.md) | Catalog of every deposit, withdrawal, transaction, quote, price, and capability fixture behind `mock-only` |
| [snapshot-testing.md](snapshot-testing.md) | Snapshot fixtures and review procedure |
| [benchmarks.md](benchmarks.md) | Benchmark suites and interpretation |
| [coverage-metrics.md](coverage-metrics.md) | Coverage thresholds and regression baselines |
| [live-smoke-tests.md](live-smoke-tests.md) | Opt-in live testnet smoke tests and required environment variables |
| [environment-abstraction-verification.md](environment-abstraction-verification.md) | Verifying std/WASM environment separation |

## Build, release, and quality

| Page | Purpose |
|---|---|
| [build-matrix.md](build-matrix.md) | Feature-flag matrix, CI jobs, and local reproduction of failures |
| [REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md) | Reproducible WASM build procedure |
| [artifact-provenance.md](artifact-provenance.md) | Inspecting release artifact provenance |
| [release-checklist.md](release-checklist.md) | Pre-tag release checklist |
| [release-signing.md](release-signing.md) | Signing and verifying release artifacts |
| [api-contract-snapshots.md](api-contract-snapshots.md) | API snapshot capture and diff workflow |
| [changelog-generation.md](changelog-generation.md) | Conventional-commit changelog generation |
| [CODE_QUALITY.md](CODE_QUALITY.md) | Lint, complexity, and coverage standards |
| [branch-pr-hygiene.md](branch-pr-hygiene.md) | Branch naming and PR workflow |
| [cli-exit-status.md](cli-exit-status.md) | CLI exit code contract |
| [doctor-command.md](doctor-command.md) | Environment diagnostics command |

## Operations and observability

| Page | Purpose |
|---|---|
| [RUNBOOK.md](RUNBOOK.md) | Operator runbook, including configuration validation and admin capability management |
| [service-management.md](service-management.md) | Service state, maintenance windows, dependencies, and templates |
| [health-checks.md](health-checks.md) | Health check definitions |
| [health-metrics.md](health-metrics.md) | Health metrics collection |
| [metrics.md](metrics.md) | Operational metrics surface |
| [structured-logging.md](structured-logging.md) | Structured JSON-line logging |
| [alert-routing.md](alert-routing.md) | Alert routing rules |
| [alert-deduplication.md](alert-deduplication.md) | Alert deduplication and suppression |
| [polling-guide.md](polling-guide.md) | Transaction status polling configuration |
| [cache-policy.md](cache-policy.md) | Metadata and capability cache policy |
| [metadata-cache-version-history.md](metadata-cache-version-history.md) | Cache entry version history |
| [request-id-deduplication.md](request-id-deduplication.md) | Request deduplication semantics |
| [transport-http-retry-classification.md](transport-http-retry-classification.md) | Retryable transport and HTTP failures |
| [connection-policy-timeouts.md](connection-policy-timeouts.md) | Connection policy timeout tuning |
| [multi-asset-routing-guide.md](multi-asset-routing-guide.md) | Multi-asset quote routing across corridors |
| [deployment-drift-guide.md](deployment-drift-guide.md) | Detecting deployment drift |
| [config-reference.md](config-reference.md) | Anchor configuration reference |
| [config-change-impact.md](config-change-impact.md) | Assessing configuration change impact |

## Security and governance

| Page | Purpose |
|---|---|
| [SECURITY_REVIEW_CHECKLIST.md](SECURITY_REVIEW_CHECKLIST.md) | Security review checklist for sensitive changes |
| [governance-and-security.md](governance-and-security.md) | Roles, approvals, disclosure policy |
| [credential-lifecycle.md](credential-lifecycle.md) | Credential storage operations, including destructive ones |
| [proxy-and-credentials.md](proxy-and-credentials.md) | Proxy credential configuration (focused tests: [tests/outbound_proxy_credentials_tests.rs](../tests/outbound_proxy_credentials_tests.rs)) |
| [secret-file-encryption.md](secret-file-encryption.md) | Encrypting secret files at rest |

## Planning

| Page | Purpose |
|---|---|
| [ROADMAP.md](ROADMAP.md) | Milestone phases and status |
| [TRIAGE.md](TRIAGE.md) | Issue triage and prioritization process |
| [adr/README.md](adr/README.md) | Index of Architecture Decision Records |
