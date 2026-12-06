// Package cryptoinventory implements CheckMate's offline codebase cryptographic
// inventory (CBOM) and Post-Quantum Cryptography (PQC) readiness analyzer.
//
// It is kept distinct from credential findings so private key bytes are never
// retained, while cryptographic primitives, libraries, configurations, and
// certificates are catalogued deterministically into CycloneDX 1.6 CBOM and
// SARIF 2.1.0 outputs.
package cryptoinventory

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"time"
)

// QuantumStatus classifies a cryptographic primitive against both classical
// cryptanalysis and cryptographically relevant quantum computers (CRQCs).
type QuantumStatus string

const (
	StatusPQCPure              QuantumStatus = "pqc_pure"
	StatusPQCHybrid            QuantumStatus = "pqc_hybrid"
	StatusQuantumVulnerableKEX QuantumStatus = "quantum_vulnerable_kex"
	StatusQuantumVulnerableSig QuantumStatus = "quantum_vulnerable_sig"
	StatusSymmetricQuantumWeak QuantumStatus = "symmetric_quantum_weak"
	StatusSymmetricQuantumSafe QuantumStatus = "symmetric_quantum_safe"
	StatusClassicallyBroken    QuantumStatus = "classically_broken"
	StatusUnknown              QuantumStatus = "unknown"
)

// ThreatCategory separates urgent HNDL key-exchange/encryption exposure from
// signature migration, symmetric Grover margins, classical breaks, and agility.
type ThreatCategory string

const (
	ThreatHNDLKEX            ThreatCategory = "hndl_kex"
	ThreatSignatureMigration ThreatCategory = "signature_migration"
	ThreatSymmetricGrover    ThreatCategory = "symmetric_grover"
	ThreatClassicalBroken    ThreatCategory = "classical_broken"
	ThreatCryptoAgility      ThreatCategory = "crypto_agility"
	ThreatPQCReady           ThreatCategory = "pqc_ready"
)

// PolicyProfile selects the governing PQC baseline.
type PolicyProfile string

const (
	PolicyNISTIR8547 PolicyProfile = "nist-ir-8547"
	PolicyCNSA20     PolicyProfile = "cnsa-2.0"
	PolicyNCSCUK     PolicyProfile = "ncsc-uk"
)

// Severity expresses deterministic urgency for a crypto finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// SeverityRank returns an integer ordering where higher is more severe.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a severity string case-insensitively.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return SeverityInfo, nil
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("unknown severity %q (want info, low, medium, high, or critical)", s)
	}
}

// DetectionTier indicates which analysis tier produced an asset or finding.
type DetectionTier string

const (
	TierArtifact   DetectionTier = "artifact"
	TierDependency DetectionTier = "dependency"
	TierConfig     DetectionTier = "config"
	TierSourceAST  DetectionTier = "source_ast"
	TierSourceCode DetectionTier = "source_code"
)

// CryptoAsset records a discovered cryptographic primitive, certificate,
// protocol policy, or library in the codebase inventory (CBOM).
type CryptoAsset struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	AssetType      string         `json:"assetType"` // algorithm, certificate, protocol, library, related-crypto-material
	Role           string         `json:"role"`      // kex, signature, encryption, hash, cipher, protocol, library, certificate, key
	KeyBits        int            `json:"keyBits,omitempty"`
	Curve          string         `json:"curve,omitempty"`
	OID            string         `json:"oid,omitempty"`
	Language       string         `json:"language,omitempty"`
	Tier           DetectionTier  `json:"tier"`
	FilePath       string         `json:"filePath"`
	Line           int            `json:"line,omitempty"`
	Column         int            `json:"column,omitempty"`
	QuantumStatus  QuantumStatus  `json:"quantumStatus"`
	ThreatCategory ThreatCategory `json:"threatCategory"`
	PolicyProfile  PolicyProfile  `json:"policyProfile"`
	AgilitySignal  string         `json:"agilitySignal,omitempty"`
	Detail         string         `json:"detail,omitempty"`
}

// CryptoFinding represents an actionable PQC readiness, crypto-agility, or
// classical-weakness finding tied to a specific codebase location.
type CryptoFinding struct {
	ID             string         `json:"id"`
	RuleID         string         `json:"ruleId"`
	Title          string         `json:"title"`
	Description    string         `json:"description"`
	Remediation    string         `json:"remediation"`
	Severity       Severity       `json:"severity"`
	Algorithm      string         `json:"algorithm"`
	AssetType      string         `json:"assetType"`
	Role           string         `json:"role"`
	Tier           DetectionTier  `json:"tier"`
	FilePath       string         `json:"filePath"`
	Line           int            `json:"line"`
	Column         int            `json:"column,omitempty"`
	Evidence       string         `json:"evidence,omitempty"`
	QuantumStatus  QuantumStatus  `json:"quantumStatus"`
	ThreatCategory ThreatCategory `json:"threatCategory"`
	PolicyProfile  PolicyProfile  `json:"policyProfile"`
	AgilitySignal  string         `json:"agilitySignal,omitempty"`
	Waived         bool           `json:"waived,omitempty"`
	WaiverID       string         `json:"waiverId,omitempty"`
	WaiverReason   string         `json:"waiverReason,omitempty"`
}

// Summary aggregates deterministic counts over a ScanResult.
type Summary struct {
	FilesScanned       int            `json:"filesScanned"`
	TotalAssets        int            `json:"totalAssets"`
	TotalFindings      int            `json:"totalFindings"`
	ActiveFindings     int            `json:"activeFindings"`
	WaivedFindings     int            `json:"waivedFindings"`
	ByQuantumStatus    map[string]int `json:"byQuantumStatus"`
	ByThreatCategory   map[string]int `json:"byThreatCategory"`
	BySeverity         map[string]int `json:"bySeverity"`
	ByTier             map[string]int `json:"byTier"`
	ExpiredWaiverCount int            `json:"expiredWaiverCount,omitempty"`
}

// ScanResult is the complete, deterministically ordered result of a codebase
// crypto inventory scan.
type ScanResult struct {
	Target        string          `json:"target"`
	PolicyProfile PolicyProfile   `json:"policyProfile"`
	ScannedAt     time.Time       `json:"scannedAt"`
	Assets        []CryptoAsset   `json:"assets"`
	Findings      []CryptoFinding `json:"findings"`
	Summary       Summary         `json:"summary"`
}

// StableAssetID derives a deterministic ID for an observed crypto asset.
func StableAssetID(assetType, role, name, filePath string, line int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("asset|%s|%s|%s|%s|%d", assetType, role, name, filePath, line)))
	return fmt.Sprintf("ca_%x", sum[:10])
}

// StableFindingID derives CheckMate's stable finding identity:
// sha256(ruleID + filePath + line + algorithm + assetType).
func StableFindingID(ruleID, filePath string, line int, algorithm, assetType string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("cf|%s|%s|%d|%s|%s", ruleID, filePath, line, algorithm, assetType)))
	return fmt.Sprintf("cf_%x", sum[:12])
}

// Canonicalize sorts assets and findings deterministically and computes Summary.
func (r *ScanResult) Canonicalize() {
	sort.Slice(r.Assets, func(i, j int) bool {
		if r.Assets[i].FilePath != r.Assets[j].FilePath {
			return r.Assets[i].FilePath < r.Assets[j].FilePath
		}
		if r.Assets[i].Line != r.Assets[j].Line {
			return r.Assets[i].Line < r.Assets[j].Line
		}
		if r.Assets[i].Name != r.Assets[j].Name {
			return r.Assets[i].Name < r.Assets[j].Name
		}
		return r.Assets[i].ID < r.Assets[j].ID
	})

	sort.Slice(r.Findings, func(i, j int) bool {
		if ri, rj := SeverityRank(r.Findings[i].Severity), SeverityRank(r.Findings[j].Severity); ri != rj {
			return ri > rj
		}
		if r.Findings[i].FilePath != r.Findings[j].FilePath {
			return r.Findings[i].FilePath < r.Findings[j].FilePath
		}
		if r.Findings[i].Line != r.Findings[j].Line {
			return r.Findings[i].Line < r.Findings[j].Line
		}
		if r.Findings[i].RuleID != r.Findings[j].RuleID {
			return r.Findings[i].RuleID < r.Findings[j].RuleID
		}
		return r.Findings[i].ID < r.Findings[j].ID
	})

	byStatus := map[string]int{}
	byThreat := map[string]int{}
	bySev := map[string]int{}
	byTier := map[string]int{}

	for _, a := range r.Assets {
		byStatus[string(a.QuantumStatus)]++
		byThreat[string(a.ThreatCategory)]++
		byTier[string(a.Tier)]++
	}

	active, waived := 0, 0
	for _, f := range r.Findings {
		if f.Waived {
			waived++
		} else {
			active++
			bySev[string(f.Severity)]++
		}
	}

	r.Summary.TotalAssets = len(r.Assets)
	r.Summary.TotalFindings = len(r.Findings)
	r.Summary.ActiveFindings = active
	r.Summary.WaivedFindings = waived
	r.Summary.ByQuantumStatus = byStatus
	r.Summary.ByThreatCategory = byThreat
	r.Summary.BySeverity = bySev
	r.Summary.ByTier = byTier
}
