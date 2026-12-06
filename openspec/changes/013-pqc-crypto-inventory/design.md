# Design: 013-pqc-crypto-inventory

## Package Layout

- `pkg/plugin/crypto-inventory/` - core domain types, PQC policy classifier,
  Tier 1 artifact/cert/key inspector, Tier 2 lockfile/dependency & TLS/IaC
  config analyzer, Tier 3 prefiltered Go AST (`go/ast`) & polyglot structural
  source analyzers, `.gitignore`-aware parallel scanner, governed time-boxed
  waiver evaluator, CycloneDX 1.6 CBOM generator, and SARIF 2.1.0 / text /
  JSON / agent renderers.
- `pkg/sdk/crypto.go` - public Go library (`CryptoScanner`, `NewCryptoScanner`,
  `ScanPath`, `ScanStream`, `ExportCBOM`) embeddable by Trawl and CI tools.
- `cmd/crypto.go` - `checkmate crypto scan` CLI subcommand + `cmd/describe.go`
  manifest integration.
- `pkg/lsp/` - live IDE diagnostics for non-PQC and classically broken crypto.
- `pkg/mcp/` - `checkmate_crypto_scan` MCP tool for AI coding agents.
