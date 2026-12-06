package cryptoinventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CBOMDocument models the CycloneDX 1.6 Cryptographic Bill of Materials JSON
// interchange format shared with Vantage and Trawl.
type CBOMDocument struct {
	BOMFormat   string          `json:"bomFormat"`
	SpecVersion string          `json:"specVersion"`
	Version     int             `json:"version"`
	Metadata    CBOMMetadata    `json:"metadata"`
	Components  []CBOMComponent `json:"components"`
}

// CBOMMetadata identifies the generating CheckMate instance and scanned target.
type CBOMMetadata struct {
	Timestamp string         `json:"timestamp"`
	Tools     []CBOMTool     `json:"tools,omitempty"`
	Component *CBOMComponent `json:"component,omitempty"`
}

// CBOMTool describes the producing tool.
type CBOMTool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// CBOMComponent represents one cryptographic-asset component.
type CBOMComponent struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *CBOMEvidence     `json:"evidence,omitempty"`
	Properties       []CBOMProperty    `json:"properties,omitempty"`
}

// CryptoProperties mirrors CycloneDX 1.6 cryptoProperties.
type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	OID                 string               `json:"oid,omitempty"`
}

// AlgorithmProperties carries CycloneDX 1.6 algorithm attributes.
type AlgorithmProperties struct {
	Primitive       string `json:"primitive,omitempty"`
	ParameterSetID  string `json:"parameterSetIdentifier,omitempty"`
	Curve           string `json:"curve,omitempty"`
	NISTQuantumLvl  int    `json:"nistQuantumSecurityLevel"`
	ClassicalSecBit int    `json:"classicalSecurityLevel,omitempty"`
}

// CBOMEvidence records source file and line occurrences.
type CBOMEvidence struct {
	Occurrences []CBOMOccurrence `json:"occurrences,omitempty"`
}

// CBOMOccurrence pinpoints one occurrence of a cryptographic asset.
type CBOMOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

// CBOMProperty stores namespaced PQC classification metadata.
type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BuildCBOM converts a canonical ScanResult into a CycloneDX 1.6 CBOM document.
func BuildCBOM(res *ScanResult, toolVersion string) CBOMDocument {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	ts := res.ScannedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	components := make([]CBOMComponent, 0, len(res.Assets))
	for _, a := range res.Assets {
		props := []CBOMProperty{
			{Name: "pqc:quantum_status", Value: string(a.QuantumStatus)},
			{Name: "pqc:threat_category", Value: string(a.ThreatCategory)},
			{Name: "pqc:policy_profile", Value: string(a.PolicyProfile)},
			{Name: "pqc:source_layer", Value: "codebase"},
			{Name: "pqc:tier", Value: string(a.Tier)},
			{Name: "pqc:role", Value: a.Role},
		}
		if a.Language != "" {
			props = append(props, CBOMProperty{Name: "pqc:language", Value: a.Language})
		}
		if a.AgilitySignal != "" {
			props = append(props, CBOMProperty{Name: "pqc:agility_signal", Value: a.AgilitySignal})
		}
		if a.Detail != "" {
			props = append(props, CBOMProperty{Name: "pqc:detail", Value: a.Detail})
		}

		paramSet := ""
		if a.KeyBits > 0 {
			paramSet = fmt.Sprintf("%d", a.KeyBits)
		}
		components = append(components, CBOMComponent{
			Type:   "cryptographic-asset",
			BOMRef: a.ID,
			Name:   a.Name,
			CryptoProperties: &CryptoProperties{
				AssetType: a.AssetType,
				OID:       a.OID,
				AlgorithmProperties: &AlgorithmProperties{
					Primitive:       cbomPrimitive(a.Role),
					ParameterSetID:  paramSet,
					Curve:           a.Curve,
					NISTQuantumLvl:  quantumSecurityLevel(a.QuantumStatus, a.Name),
					ClassicalSecBit: a.KeyBits,
				},
			},
			Evidence: &CBOMEvidence{
				Occurrences: []CBOMOccurrence{{Location: a.FilePath, Line: a.Line}},
			},
			Properties: props,
		})
	}

	return CBOMDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: CBOMMetadata{
			Timestamp: ts.UTC().Format(time.RFC3339),
			Tools: []CBOMTool{
				{Vendor: "adedayo", Name: "checkmate", Version: toolVersion},
			},
			Component: &CBOMComponent{
				Type: "application",
				Name: res.Target,
			},
		},
		Components: components,
	}
}

// MarshalCBOM renders a ScanResult as indented CycloneDX 1.6 CBOM JSON.
func MarshalCBOM(res *ScanResult, toolVersion string) ([]byte, error) {
	return json.MarshalIndent(BuildCBOM(res, toolVersion), "", "  ")
}

func cbomPrimitive(role string) string {
	switch role {
	case "kex":
		return "key-agree"
	case "encryption":
		return "pke"
	case "signature", "ssh_key":
		return "signature"
	case "hash":
		return "hash"
	case "cipher":
		return "ae"
	default:
		return "other"
	}
}

func quantumSecurityLevel(status QuantumStatus, name string) int {
	switch status {
	case StatusPQCPure, StatusPQCHybrid:
		if strings.Contains(name, "1024") || strings.Contains(name, "87") {
			return 5
		}
		return 3
	case StatusSymmetricQuantumSafe:
		return 1
	default:
		return 0
	}
}
