# klaws Roadmap

## MVP (current)
- [x] 3 regex-based detectors (logging, encryption, consent)
- [x] CLI with scan, detectors, law commands
- [x] MCP server with 4 tools (stdio transport)
- [x] Bundled law provisions with 39 articles across 4 Korean laws (go:embed)
- [x] Optional live law fetch from law.go.kr
- [x] JSON and text report output

## v0.2 — More Detectors
- [x] PIPA-RET-001: Data retention without TTL/expiry
- [x] PIPA-XBR-001: Third-party / cross-border data transfer indicators
- [ ] Configurable personal data field patterns
- [x] PIPA-FLOW-001: Intra-file personal data-flow tracing (source → sink with trace path)

## Data-flow Tracing Follow-ups
Scanning eleven real codebases with PIPA-FLOW-001 showed where name-based, intra-file tracing falls short. In rough priority order:
- [ ] Labelled evaluation set from real-codebase scans, so each rule change is measured for findings lost and noise removed
- [ ] Source-name precision: identifiers that only mention a personal-data word (`emailCampaign`, `accountNumberFormat`, `bankAccountRepository`) and network addresses (`remoteAddress`, `hostAddress`)
- [ ] Do not carry taint through lookup calls to unrelated results (`existsByEmail(email)`, `findByEmail(email).getUserNumber()`)
- [ ] Object-level taint: an entity or DTO with personal-data fields passed whole to a sink
- [ ] More sink styles (e.g. MyBatis mappers) and bindings that survive the block they were made in
- [ ] Cross-file / inter-procedural tracing

## v0.3 — Multi-language Support
- [ ] Python detector patterns
- [ ] JavaScript/TypeScript detector patterns
- [ ] Language-agnostic detection framework

## v0.4 — Additional Korean Laws
- [x] 정보통신망법 (Network Act) provisions
- [x] 신용정보법 (Credit Information Act) provisions
- [x] 전자상거래법 (E-Commerce Act) provisions
- [ ] Auto-sync laws.yaml from law.go.kr API

## v0.5 — CI/CD Integration
- [x] GitHub Action for PR scanning
- [x] Severity thresholds and exit codes (`--fail-on`)
- [x] SARIF output format (with `codeFlows` for data-flow traces)

## Future
- [ ] Configuration file for custom patterns
- [ ] Web dashboard for scan results
- [ ] IDE plugins (VS Code, IntelliJ)
