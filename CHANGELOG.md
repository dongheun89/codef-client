# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-08

### Fixed

- Ship the `py.typed` marker (PEP 561) so type checkers use the package's annotations.

### Changed

- Development: `ruff` and `mypy` configuration, checked in CI. No behaviour change.

## [0.1.0] - 2026-12-07

First public release.

### Added

- `issue_token()` — OAuth client-credentials token, returned for in-memory use only.
- `build_approval_payload()` / `query_approvals()` — card approval-list lookup for
  six issuers (Samsung, Hyundai, KB, Shinhan, Lotte, Woori) with RSA-encrypted
  passwords and issuer-specific fields.
- Two-way authentication (SMS/PIN) follow-up, at most 3 challenges, no automatic
  retry after a login failure.
- `summarize_approvals()` — counts by approval status without keeping merchant,
  card number or amount.
- `CardApprovalClient` — the same flow with token, environment and timeout held once.
- `CodefError` with stable `ErrorCode`, provider code and `ProviderHint`; issuer
  message text is classified in memory and never surfaced.
- Korean and English message catalogs (`codef_client.messages`).

[Unreleased]: https://github.com/dongheun89/codef-client/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/dongheun89/codef-client/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/dongheun89/codef-client/releases/tag/v0.1.0
