package cryptoinventory

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// RenderSARIF writes a ScanResult as SARIF 2.1.0 with stable partialFingerprints
// so GitHub Code Scanning and SIEM pipelines can track PQC findings over time.
func RenderSARIF(w io.Writer, res *ScanResult, toolVersion string) error {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine,omitempty"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
		Region           *sarifRegion     `json:"region,omitempty"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		ShortDescription sarifMsg `json:"shortDescription"`
		Help             sarifMsg `json:"help"`
	}
	type sarifResult struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             sarifMsg          `json:"message"`
		Locations           []sarifLocation   `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties,omitempty"`
	}

	seenRules := map[string]bool{}
	var rules []sarifRule
	results := make([]sarifResult, 0, len(res.Findings))

	for _, f := range res.Findings {
		if f.Waived {
			continue
		}
		if !seenRules[f.RuleID] {
			seenRules[f.RuleID] = true
			rules = append(rules, sarifRule{
				ID:               f.RuleID,
				ShortDescription: sarifMsg{Text: f.Title},
				Help:             sarifMsg{Text: f.Remediation},
			})
		}
		level := "note"
		switch f.Severity {
		case SeverityCritical, SeverityHigh:
			level = "error"
		case SeverityMedium:
			level = "warning"
		}
		var region *sarifRegion
		if f.Line > 0 {
			region = &sarifRegion{StartLine: f.Line}
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMsg{Text: f.Description},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysLoc{
						ArtifactLocation: sarifArtifactLoc{URI: f.FilePath},
						Region:           region,
					},
				},
			},
			PartialFingerprints: map[string]string{
				"checkmateCryptoFindingId/v1": f.ID,
			},
			Properties: map[string]any{
				"algorithm":      f.Algorithm,
				"quantumStatus":  f.QuantumStatus,
				"threatCategory": f.ThreatCategory,
				"policyProfile":  f.PolicyProfile,
				"tier":           f.Tier,
			},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "CheckMate Crypto Inventory",
						"version":        toolVersion,
						"informationUri": "https://github.com/adedayo/checkmate",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// RenderText writes a concise, readable terminal report of crypto assets and
// PQC findings without em dashes.
func RenderText(w io.Writer, res *ScanResult) error {
	_, err := fmt.Fprintf(w, "CheckMate PQC Crypto Inventory (%s)\n", res.PolicyProfile)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w, "Target: %s | Files: %d | Assets: %d | Active Findings: %d | Waived: %d\n\n",
		res.Target, res.Summary.FilesScanned, res.Summary.TotalAssets, res.Summary.ActiveFindings, res.Summary.WaivedFindings)

	if len(res.Findings) == 0 {
		_, err = fmt.Fprintln(w, "No non-PQC or weak cryptographic findings detected.")
		return err
	}

	for _, f := range res.Findings {
		statusTag := strings.ToUpper(string(f.Severity))
		if f.Waived {
			statusTag = "WAIVED(" + f.WaiverID + ")"
		}
		_, _ = fmt.Fprintf(w, "[%-8s] %s  %s:%d  (%s / %s)\n",
			statusTag, f.RuleID, f.FilePath, f.Line, f.Algorithm, f.ThreatCategory)
		_, _ = fmt.Fprintf(w, "           %s\n", f.Title)
		if f.Remediation != "" {
			_, _ = fmt.Fprintf(w, "           Fix: %s\n", f.Remediation)
		}
	}
	return nil
}

// RenderAgent writes compact AI-agent oriented JSON with prioritized findings
// and nextSteps.
func RenderAgent(w io.Writer, res *ScanResult) error {
	status := "clean"
	if res.Summary.ActiveFindings > 0 {
		status = "findings_detected"
	}
	nextSteps := []string{
		"Export CycloneDX CBOM with 'checkmate crypto scan --format cbom <target>' for Trawl ingestion or compliance evidence.",
	}
	if res.Summary.ActiveFindings > 0 {
		nextSteps = append([]string{
			"Prioritise hndl_kex and classical_broken findings first; record approved migration timelines as time-boxed waivers.",
		}, nextSteps...)
	}
	payload := map[string]any{
		"status":        status,
		"target":        res.Target,
		"policyProfile": res.PolicyProfile,
		"summary":       res.Summary,
		"findings":      res.Findings,
		"nextSteps":     nextSteps,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}
