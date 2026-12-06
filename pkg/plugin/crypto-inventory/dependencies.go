package cryptoinventory

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	goDirectiveRe = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)(?:\.(\d+))?`)
	semverRe      = regexp.MustCompile(`v?(\d+)\.(\d+)(?:\.(\d+))?`)
)

type depRule struct {
	needle      string
	name        string
	status      QuantumStatus
	threat      ThreatCategory
	severity    Severity
	ruleID      string
	title       string
	description string
	remediation string
	actionable  bool
}

var knownCryptoDeps = []depRule{
	{
		needle: "pycrypto", name: "pycrypto",
		status: StatusClassicallyBroken, threat: ThreatClassicalBroken, severity: SeverityHigh,
		ruleID: "PQC-DEP-001", title: "Unmaintained legacy crypto library (pycrypto)",
		description: "pycrypto is unmaintained and lacks modern AEAD and PQC algorithms.",
		remediation: "Migrate to pyca/cryptography or a PQC-capable cryptographic library.",
		actionable:  true,
	},
	{
		needle: "node-rsa", name: "node-rsa",
		status: StatusQuantumVulnerableKEX, threat: ThreatHNDLKEX, severity: SeverityMedium,
		ruleID: "PQC-DEP-002", title: "Classical RSA-only JavaScript dependency (node-rsa)",
		description: "node-rsa implements classical RSA only without post-quantum migration path.",
		remediation: "Adopt Node.js crypto / WebCrypto or PQC-capable KEM libraries for key establishment.",
		actionable:  true,
	},
	{
		needle: "crypto-js", name: "crypto-js",
		status: StatusUnknown, threat: ThreatCryptoAgility, severity: SeverityLow,
		ruleID: "PQC-DEP-003", title: "Discontinued JavaScript crypto library (crypto-js)",
		description: "crypto-js is discontinued and hinders migration to modern and post-quantum primitives.",
		remediation: "Migrate to native Web Crypto API / node:crypto.",
		actionable:  true,
	},
	{
		needle: "jsonwebtoken", name: "jsonwebtoken",
		status: StatusQuantumVulnerableSig, threat: ThreatSignatureMigration, severity: SeverityLow,
		ruleID: "PQC-DEP-004", title: "Classical asymmetric JWT dependency (jsonwebtoken)",
		description: "jsonwebtoken relies on classical RSA/ECDSA JWT signing algorithms (RS*/ES*/PS*).",
		remediation: "Track JWT signing keys in CBOM and monitor jose / PQC JWS adoption.",
		actionable:  true,
	},
	{
		needle: "cloudflare/circl", name: "cloudflare/circl",
		status: StatusPQCHybrid, threat: ThreatPQCReady,
		actionable: false,
	},
	{
		needle: "ml-kem", name: "ml-kem",
		status: StatusPQCPure, threat: ThreatPQCReady,
		actionable: false,
	},
	{
		needle: "pqcrypto", name: "pqcrypto",
		status: StatusPQCPure, threat: ThreatPQCReady,
		actionable: false,
	},
	{
		needle: "liboqs", name: "liboqs",
		status: StatusPQCPure, threat: ThreatPQCReady,
		actionable: false,
	},
}

// inspectDependencyManifest inspects Tier 2 dependency manifests, lockfiles,
// and Dockerfiles for cryptographic library versions and runtime PQC readiness.
func inspectDependencyManifest(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	base := strings.ToLower(filepath.Base(relPath))
	switch base {
	case "go.mod":
		return inspectGoMod(relPath, string(content), policy)
	case "package.json", "requirements.txt", "pyproject.toml", "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts":
		return inspectGenericManifest(relPath, base, string(content), policy)
	case "dockerfile":
		return inspectDockerfile(relPath, string(content), policy)
	}
	if strings.HasPrefix(base, "dockerfile.") {
		return inspectDockerfile(relPath, string(content), policy)
	}
	return nil, nil
}

func inspectGoMod(relPath, text string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	lines := strings.Split(text, "\n")
	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if m := goDirectiveRe.FindStringSubmatch(trimmed); m != nil {
			major, _ := strconv.Atoi(m[1])
			minor, _ := strconv.Atoi(m[2])
			ver := fmt.Sprintf("go%d.%d", major, minor)
			if major < 1 || (major == 1 && minor < 24) {
				assets = append(assets, CryptoAsset{
					ID:             StableAssetID("library", "runtime", ver, relPath, lineNum),
					Name:           ver,
					AssetType:      "library",
					Role:           "runtime",
					Language:       "go",
					Tier:           TierDependency,
					FilePath:       relPath,
					Line:           lineNum,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatCryptoAgility,
					PolicyProfile:  policy,
					AgilitySignal:  "go_runtime_pre_mlkem",
					Detail:         "Go versions prior to 1.24 do not include stdlib crypto/mlkem or default TLS X25519MLKEM768.",
				})
				findings = append(findings, CryptoFinding{
					ID:             StableFindingID("PQC-DEP-005", relPath, lineNum, ver, "library"),
					RuleID:         "PQC-DEP-005",
					Title:          "Go toolchain floor predates stdlib ML-KEM hybrid TLS support",
					Description:    fmt.Sprintf("%s declares %s. Native crypto/mlkem and default TLS 1.3 X25519MLKEM768 arrived in Go 1.24.", relPath, ver),
					Remediation:    "Upgrade the Go toolchain floor in go.mod to Go 1.24 or newer.",
					Severity:       SeverityMedium,
					Algorithm:      ver,
					AssetType:      "library",
					Role:           "runtime",
					Tier:           TierDependency,
					FilePath:       relPath,
					Line:           lineNum,
					Evidence:       trimmed,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatCryptoAgility,
					PolicyProfile:  policy,
					AgilitySignal:  "go_runtime_pre_mlkem",
				})
			} else {
				assets = append(assets, CryptoAsset{
					ID:             StableAssetID("library", "runtime", ver, relPath, lineNum),
					Name:           ver,
					AssetType:      "library",
					Role:           "runtime",
					Language:       "go",
					Tier:           TierDependency,
					FilePath:       relPath,
					Line:           lineNum,
					QuantumStatus:  StatusPQCHybrid,
					ThreatCategory: ThreatPQCReady,
					PolicyProfile:  policy,
					Detail:         "Go 1.24+ stdlib supports crypto/mlkem and TLS 1.3 X25519MLKEM768.",
				})
			}
		}

		lower := strings.ToLower(trimmed)
		for _, rule := range knownCryptoDeps {
			if strings.Contains(lower, rule.needle) {
				a, f := buildDepHit(relPath, lineNum, trimmed, "go", rule, policy)
				assets = append(assets, a)
				if f != nil {
					findings = append(findings, *f)
				}
			}
		}
	}
	return assets, findings
}

func inspectGenericManifest(relPath, base, text string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	lang := manifestLanguage(base)
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	lines := strings.Split(text, "\n")
	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		lower := strings.ToLower(trimmed)
		for _, rule := range knownCryptoDeps {
			if strings.Contains(lower, rule.needle) {
				a, f := buildDepHit(relPath, lineNum, trimmed, lang, rule, policy)
				assets = append(assets, a)
				if f != nil {
					findings = append(findings, *f)
				}
			}
		}
		// BouncyCastle older than 1.79 lacks finalized FIPS 203/204 ML-KEM/ML-DSA.
		if strings.Contains(lower, "bcprov") {
			if m := semverRe.FindStringSubmatch(lower); m != nil {
				maj, _ := strconv.Atoi(m[1])
				min, _ := strconv.Atoi(m[2])
				ver := fmt.Sprintf("bcprov-%d.%d", maj, min)
				if maj < 1 || (maj == 1 && min < 79) {
					assets = append(assets, CryptoAsset{
						ID:             StableAssetID("library", "library", ver, relPath, lineNum),
						Name:           ver,
						AssetType:      "library",
						Role:           "library",
						Language:       lang,
						Tier:           TierDependency,
						FilePath:       relPath,
						Line:           lineNum,
						QuantumStatus:  StatusQuantumVulnerableKEX,
						ThreatCategory: ThreatCryptoAgility,
						PolicyProfile:  policy,
						AgilitySignal:  "bouncycastle_pre_fips203",
					})
					findings = append(findings, CryptoFinding{
						ID:             StableFindingID("PQC-DEP-006", relPath, lineNum, ver, "library"),
						RuleID:         "PQC-DEP-006",
						Title:          "BouncyCastle version predates finalized FIPS 203/204 PQC support",
						Description:    fmt.Sprintf("%s references %s; upgrade to BouncyCastle 1.79+ for finalized ML-KEM and ML-DSA.", relPath, ver),
						Remediation:    "Upgrade bcprov to 1.79 or newer.",
						Severity:       SeverityMedium,
						Algorithm:      ver,
						AssetType:      "library",
						Role:           "library",
						Tier:           TierDependency,
						FilePath:       relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						QuantumStatus:  StatusQuantumVulnerableKEX,
						ThreatCategory: ThreatCryptoAgility,
						PolicyProfile:  policy,
						AgilitySignal:  "bouncycastle_pre_fips203",
					})
				}
			}
		}
	}
	return assets, findings
}

func inspectDockerfile(relPath, text string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	lines := strings.Split(text, "\n")
	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "from ") {
			continue
		}
		// Flag legacy base images shipping OpenSSL < 3.5 (e.g. ubuntu:20.04, 22.04, debian:buster/bullseye, alpine:3.18/3.19)
		legacyBases := []string{"ubuntu:18", "ubuntu:20", "ubuntu:22", "debian:buster", "debian:bullseye", "alpine:3.16", "alpine:3.17", "alpine:3.18", "alpine:3.19", "golang:1.20", "golang:1.21", "golang:1.22", "golang:1.23"}
		for _, lb := range legacyBases {
			if strings.Contains(lower, lb) {
				assets = append(assets, CryptoAsset{
					ID:             StableAssetID("library", "container_base", lb, relPath, lineNum),
					Name:           lb,
					AssetType:      "library",
					Role:           "container_base",
					Language:       "dockerfile",
					Tier:           TierDependency,
					FilePath:       relPath,
					Line:           lineNum,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatCryptoAgility,
					PolicyProfile:  policy,
					AgilitySignal:  "legacy_base_image_openssl",
				})
				findings = append(findings, CryptoFinding{
					ID:             StableFindingID("PQC-DEP-007", relPath, lineNum, lb, "library"),
					RuleID:         "PQC-DEP-007",
					Title:          "Container base image ships crypto stack without native ML-KEM support",
					Description:    fmt.Sprintf("Dockerfile base image %s predates OpenSSL 3.5 / Go 1.24 native ML-KEM support.", lb),
					Remediation:    "Upgrade the base image to a release shipping OpenSSL 3.5+ or Go 1.24+.",
					Severity:       SeverityLow,
					Algorithm:      lb,
					AssetType:      "library",
					Role:           "container_base",
					Tier:           TierDependency,
					FilePath:       relPath,
					Line:           lineNum,
					Evidence:       trimmed,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatCryptoAgility,
					PolicyProfile:  policy,
					AgilitySignal:  "legacy_base_image_openssl",
				})
				break
			}
		}
	}
	return assets, findings
}

func buildDepHit(relPath string, lineNum int, evidence, lang string, rule depRule, policy PolicyProfile) (CryptoAsset, *CryptoFinding) {
	asset := CryptoAsset{
		ID:             StableAssetID("library", "library", rule.name, relPath, lineNum),
		Name:           rule.name,
		AssetType:      "library",
		Role:           "library",
		Language:       lang,
		Tier:           TierDependency,
		FilePath:       relPath,
		Line:           lineNum,
		QuantumStatus:  rule.status,
		ThreatCategory: rule.threat,
		PolicyProfile:  policy,
		Detail:         rule.description,
	}
	if !rule.actionable {
		return asset, nil
	}
	f := CryptoFinding{
		ID:             StableFindingID(rule.ruleID, relPath, lineNum, rule.name, "library"),
		RuleID:         rule.ruleID,
		Title:          rule.title,
		Description:    rule.description,
		Remediation:    rule.remediation,
		Severity:       rule.severity,
		Algorithm:      rule.name,
		AssetType:      "library",
		Role:           "library",
		Tier:           TierDependency,
		FilePath:       relPath,
		Line:           lineNum,
		Evidence:       evidence,
		QuantumStatus:  rule.status,
		ThreatCategory: rule.threat,
		PolicyProfile:  policy,
	}
	return asset, &f
}

func manifestLanguage(base string) string {
	switch base {
	case "go.mod":
		return "go"
	case "package.json":
		return "javascript"
	case "requirements.txt", "pyproject.toml":
		return "python"
	case "cargo.toml":
		return "rust"
	case "pom.xml", "build.gradle", "build.gradle.kts":
		return "java"
	default:
		return "unknown"
	}
}
