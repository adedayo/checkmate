# Tasks: 013-pqc-crypto-inventory

- [x] Define shared PQC taxonomy, policy profiles (`nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`), and CycloneDX 1.6 CBOM builder in `pkg/plugin/crypto-inventory`
- [x] Implement Tier 1 cryptographic artifact parser (X.509 PEM/DER, PKCS#12/JKS, OpenSSH keys) without retaining secret material
- [x] Implement Tier 2 lockfile/dependency and TLS/IaC config analyzers (go.mod, npm, Python, Cargo, Maven/Gradle, Dockerfile, Nginx, Apache, Envoy, HAProxy, Terraform, Kubernetes)
- [x] Implement Tier 3 prefiltered Go AST (`go/ast`) and polyglot structural analyzers (Java, Python, JS/TS, C/C++, C#)
- [x] Implement governed time-boxed PQC migration waivers, SARIF 2.1.0, CBOM, JSON, text and agent formatters
- [x] Expose `sdk.CryptoScanner` and `checkmate crypto scan` CLI + update `checkmate describe`
- [x] Wire crypto diagnostics into CheckMate LSP 3.17 server and `checkmate_crypto_scan` MCP tool
- [x] Verify with unit tests, `go vet`, `tools/prosecheck`, and build
