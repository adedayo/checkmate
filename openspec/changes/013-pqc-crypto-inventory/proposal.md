# OpenSpec Proposal: 013-pqc-crypto-inventory

**Status:** In Progress
**Capabilities:** `crypto-inventory` (new), `sdk`, `lsp-server`, `agent-mcp`, `pre-commit-cli`
**Type:** Feature

## Goal

Provide a deterministic, offline codebase cryptographic inventory (CBOM) and
Post-Quantum Cryptography (PQC) readiness scanner inside CheckMate as a
first-class sibling analyzer to `secrets-finder`, sharing CheckMate's Git
acquisition, `.gitignore`-aware parallel traversal, governed time-boxed
exceptions/waivers, SARIF 2.1.0, LSP 3.17 IDE diagnostics, MCP server, and
embeddable Go SDK.

## Guardrails

1. **Clean domain separation.** Cryptographic assets and findings use their own
   domain types (`CryptoAsset`, `CryptoFinding`, `CBOMDocument`) rather than
   being shoehorned into `SecretFinding`. Private key material parsed during
   Tier 1 artifact inspection is never persisted or emitted.
2. **Deterministic identity and ordering.** Every finding has a stable SHA-256
   identity (`ruleID + filePath + line + algorithm + assetType`) and results
   are canonically sorted regardless of parallel worker order.
3. **Shared quantum taxonomy.** Uses the exact same `QuantumStatus`,
   `ThreatCategory`, `PolicyProfile` (`nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`),
   and CycloneDX 1.6 CBOM contract as Vantage and Trawl.
4. **Tiered precision.** Prefer exact artifact parsing, lockfile/config
   inspection, and prefiltered AST/structural source parsing over naive regex.
