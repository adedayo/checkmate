package cryptoinventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// WaiverFile is the YAML schema for governed, time-boxed PQC migration waivers.
type WaiverFile struct {
	Version string   `yaml:"version" json:"version"`
	Waivers []Waiver `yaml:"waivers" json:"waivers"`
}

// Waiver suppresses matching crypto findings only when it carries a non-empty
// justification and has not passed its expiry date.
type Waiver struct {
	ID            string `yaml:"id" json:"id"`
	RuleID        string `yaml:"ruleId,omitempty" json:"ruleId,omitempty"`
	Algorithm     string `yaml:"algorithm,omitempty" json:"algorithm,omitempty"`
	PathGlob      string `yaml:"pathGlob,omitempty" json:"pathGlob,omitempty"`
	Justification string `yaml:"justification" json:"justification"`
	Owner         string `yaml:"owner,omitempty" json:"owner,omitempty"`
	ExpiresAt     string `yaml:"expiresAt" json:"expiresAt"` // RFC3339 or YYYY-MM-DD
}

// LoadWaiverFile parses and validates a governed PQC waiver YAML file.
func LoadWaiverFile(path string) ([]Waiver, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read waiver file %s: %w", path, err)
	}
	var wf WaiverFile
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, fmt.Errorf("parse waiver file %s: %w", path, err)
	}
	for i, w := range wf.Waivers {
		if strings.TrimSpace(w.ID) == "" {
			return nil, fmt.Errorf("waiver[%d] is missing required id", i)
		}
		if strings.TrimSpace(w.Justification) == "" {
			return nil, fmt.Errorf("waiver %q is missing required justification", w.ID)
		}
		if _, err := parseWaiverExpiry(w.ExpiresAt); err != nil {
			return nil, fmt.Errorf("waiver %q has invalid expiresAt: %w", w.ID, err)
		}
	}
	return wf.Waivers, nil
}

// ApplyWaivers marks matching findings as waived for non-expired governed
// waivers, returning the number of expired waivers encountered so callers can
// surface expired-waiver drift.
func ApplyWaivers(findings []CryptoFinding, waivers []Waiver, now time.Time) int {
	if len(waivers) == 0 {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var active []Waiver
	expired := 0
	for _, w := range waivers {
		if strings.TrimSpace(w.Justification) == "" {
			continue
		}
		exp, err := parseWaiverExpiry(w.ExpiresAt)
		if err != nil || !exp.After(now) {
			expired++
			continue
		}
		active = append(active, w)
	}

	for i := range findings {
		for _, w := range active {
			if waiverMatches(w, findings[i]) {
				findings[i].Waived = true
				findings[i].WaiverID = w.ID
				findings[i].WaiverReason = w.Justification
				break
			}
		}
	}
	return expired
}

func waiverMatches(w Waiver, f CryptoFinding) bool {
	if w.RuleID != "" && !strings.EqualFold(w.RuleID, f.RuleID) {
		return false
	}
	if w.Algorithm != "" && !strings.EqualFold(w.Algorithm, f.Algorithm) {
		return false
	}
	if w.PathGlob != "" {
		matched, err := filepath.Match(w.PathGlob, f.FilePath)
		if err != nil || (!matched && !strings.Contains(f.FilePath, strings.Trim(w.PathGlob, "*"))) {
			return false
		}
	}
	return w.RuleID != "" || w.Algorithm != "" || w.PathGlob != ""
}

func parseWaiverExpiry(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("expiresAt is required for governed PQC waivers")
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return t.Add(24 * time.Hour).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unparseable expiry %q (use YYYY-MM-DD or RFC3339)", raw)
}
