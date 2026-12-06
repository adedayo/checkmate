package cryptoinventory

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	nginxProtocolsRe = regexp.MustCompile(`(?i)^\s*ssl_protocols\s+([^;]+);`)
	nginxCurveRe     = regexp.MustCompile(`(?i)^\s*ssl_ecdh_curve\s+([^;]+);`)
	apacheProtoRe    = regexp.MustCompile(`(?i)^\s*SSLProtocol\s+(.+)$`)
	envoyMinTLSRe    = regexp.MustCompile(`(?i)tls_minimum_protocol_version\s*:\s*["']?([A-Za-z0-9_.-]+)["']?`)
	haproxyMinTLSRe  = regexp.MustCompile(`(?i)ssl-min-ver\s+([A-Za-z0-9.-]+)`)
	tfKMSKeySpecRe   = regexp.MustCompile(`(?i)(?:customer_master_key_spec|key_spec)\s*=\s*"([^"]+)"`)
	tfLBSSLPolicyRe  = regexp.MustCompile(`(?i)ssl_policy\s*=\s*"([^"]+)"`)
	tfKeyTypeRe      = regexp.MustCompile(`(?i)(?:key_type|algorithm)\s*=\s*"(RSA|EC|ECDSA|RSA-HSM|EC-HSM|RSA_SIGN_[^"]+|RSA_DECRYPT_[^"]+|EC_SIGN_[^"]+)"`)
	k8sCertAlgRe     = regexp.MustCompile(`(?i)^\s*algorithm\s*:\s*["']?(RSA|ECDSA|Ed25519)["']?`)
	k8sTLSMinVerRe   = regexp.MustCompile(`(?i)ssl-protocols\s*:\s*["']?([^"']+)["']?`)
)

// inspectConfigFile inspects Tier 2 server TLS and cloud IaC configurations
// (Nginx, Apache, Envoy, HAProxy, Terraform, Kubernetes YAML).
func inspectConfigFile(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	ext := strings.ToLower(filepath.Ext(relPath))
	base := strings.ToLower(filepath.Base(relPath))
	text := string(content)

	switch {
	case ext == ".tf" || ext == ".tfvars":
		return inspectTerraformConfig(relPath, text, policy)
	case ext == ".conf" || strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "httpd") || strings.Contains(base, "apache"):
		return inspectWebServerConfig(relPath, text, policy)
	case ext == ".yaml" || ext == ".yml":
		return inspectYAMLInfraConfig(relPath, text, policy)
	}
	return nil, nil
}

func inspectWebServerConfig(relPath, text string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	lines := strings.Split(text, "\n")
	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if m := nginxProtocolsRe.FindStringSubmatch(trimmed); m != nil {
			a, f := evaluateTLSProtocolDirective(relPath, lineNum, trimmed, m[1], policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
		}
		if m := apacheProtoRe.FindStringSubmatch(trimmed); m != nil {
			a, f := evaluateTLSProtocolDirective(relPath, lineNum, trimmed, m[1], policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
		}
		if m := haproxyMinTLSRe.FindStringSubmatch(trimmed); m != nil {
			a, f := evaluateTLSProtocolDirective(relPath, lineNum, trimmed, m[1], policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
		}
		if m := nginxCurveRe.FindStringSubmatch(trimmed); m != nil {
			curves := strings.TrimSpace(m[1])
			lower := strings.ToLower(curves)
			if !strings.Contains(lower, "mlkem") && !strings.Contains(lower, "kyber") && lower != "auto" {
				assets = append(assets, CryptoAsset{
					ID:             StableAssetID("protocol", "kex", curves, relPath, lineNum),
					Name:           curves,
					AssetType:      "protocol",
					Role:           "kex",
					Tier:           TierConfig,
					FilePath:       relPath,
					Line:           lineNum,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatHNDLKEX,
					PolicyProfile:  policy,
					AgilitySignal:  "hardcoded_classical_curves",
				})
				findings = append(findings, CryptoFinding{
					ID:             StableFindingID("PQC-CFG-001", relPath, lineNum, curves, "protocol"),
					RuleID:         "PQC-CFG-001",
					Title:          "TLS config pins classical key-exchange curves, blocking hybrid ML-KEM",
					Description:    fmt.Sprintf("%s:%d pins ssl_ecdh_curve to classical curves (%s) without ML-KEM hybrid groups.", relPath, lineNum, curves),
					Remediation:    "Add X25519MLKEM768 (or SecP384r1MLKEM1024 for CNSA 2.0) to ssl_ecdh_curve / ssl_conf_command Groups, or use 'auto' on OpenSSL 3.5+.",
					Severity:       SeverityHigh,
					Algorithm:      curves,
					AssetType:      "protocol",
					Role:           "kex",
					Tier:           TierConfig,
					FilePath:       relPath,
					Line:           lineNum,
					Evidence:       trimmed,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatHNDLKEX,
					PolicyProfile:  policy,
					AgilitySignal:  "hardcoded_classical_curves",
				})
			}
		}
	}
	return assets, findings
}

func evaluateTLSProtocolDirective(relPath string, lineNum int, evidence, spec string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	lower := strings.ToLower(spec)
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	if strings.Contains(lower, "tlsv1 ") || strings.HasSuffix(lower, "tlsv1") ||
		strings.Contains(lower, "tlsv1.0") || strings.Contains(lower, "tlsv1.1") ||
		strings.Contains(lower, "sslv3") || strings.Contains(lower, "tls1_0") || strings.Contains(lower, "tls1_1") {
		assets = append(assets, CryptoAsset{
			ID:             StableAssetID("protocol", "protocol", spec, relPath, lineNum),
			Name:           spec,
			AssetType:      "protocol",
			Role:           "protocol",
			Tier:           TierConfig,
			FilePath:       relPath,
			Line:           lineNum,
			QuantumStatus:  StatusClassicallyBroken,
			ThreatCategory: ThreatClassicalBroken,
			PolicyProfile:  policy,
		})
		findings = append(findings, CryptoFinding{
			ID:             StableFindingID("PQC-CFG-002", relPath, lineNum, spec, "protocol"),
			RuleID:         "PQC-CFG-002",
			Title:          "TLS configuration enables obsolete TLS 1.0/1.1 or SSLv3 protocol",
			Description:    fmt.Sprintf("%s:%d allows deprecated protocol versions (%s).", relPath, lineNum, spec),
			Remediation:    "Disable SSLv3, TLS 1.0, and TLS 1.1; enable TLSv1.3 (and TLSv1.2 only if needed).",
			Severity:       SeverityHigh,
			Algorithm:      spec,
			AssetType:      "protocol",
			Role:           "protocol",
			Tier:           TierConfig,
			FilePath:       relPath,
			Line:           lineNum,
			Evidence:       evidence,
			QuantumStatus:  StatusClassicallyBroken,
			ThreatCategory: ThreatClassicalBroken,
			PolicyProfile:  policy,
		})
		return assets, findings
	}

	if (strings.Contains(lower, "tlsv1.2") || strings.Contains(lower, "tls1_2") || strings.Contains(lower, "tls12")) &&
		!strings.Contains(lower, "tlsv1.3") && !strings.Contains(lower, "tls1_3") && !strings.Contains(lower, "tls13") {
		assets = append(assets, CryptoAsset{
			ID:             StableAssetID("protocol", "protocol", "TLSv1.2-only", relPath, lineNum),
			Name:           "TLSv1.2-only",
			AssetType:      "protocol",
			Role:           "protocol",
			Tier:           TierConfig,
			FilePath:       relPath,
			Line:           lineNum,
			QuantumStatus:  StatusQuantumVulnerableKEX,
			ThreatCategory: ThreatCryptoAgility,
			PolicyProfile:  policy,
			AgilitySignal:  "tls12_only_config",
		})
		findings = append(findings, CryptoFinding{
			ID:             StableFindingID("PQC-CFG-003", relPath, lineNum, "TLSv1.2-only", "protocol"),
			RuleID:         "PQC-CFG-003",
			Title:          "TLS configuration restricts server to TLS 1.2, preventing ML-KEM hybrid KEX",
			Description:    fmt.Sprintf("%s:%d configures TLS 1.2 without TLS 1.3 (%s).", relPath, lineNum, spec),
			Remediation:    "Add TLSv1.3 to the protocol configuration to enable post-quantum hybrid key exchange.",
			Severity:       SeverityMedium,
			Algorithm:      "TLSv1.2-only",
			AssetType:      "protocol",
			Role:           "protocol",
			Tier:           TierConfig,
			FilePath:       relPath,
			Line:           lineNum,
			Evidence:       evidence,
			QuantumStatus:  StatusQuantumVulnerableKEX,
			ThreatCategory: ThreatCryptoAgility,
			PolicyProfile:  policy,
			AgilitySignal:  "tls12_only_config",
		})
	}
	return assets, findings
}

func inspectTerraformConfig(relPath, text string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	lines := strings.Split(text, "\n")
	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}

		if m := tfKMSKeySpecRe.FindStringSubmatch(trimmed); m != nil {
			spec := m[1]
			if !strings.EqualFold(spec, "SYMMETRIC_DEFAULT") {
				role := "signature"
				if strings.Contains(strings.ToUpper(spec), "DECRYPT") || strings.Contains(strings.ToUpper(spec), "RSA") {
					role = "encryption"
				}
				eval := EvaluateAlgorithm(spec, role, 0, policy)
				assets = append(assets, CryptoAsset{
					ID:             StableAssetID("algorithm", role, spec, relPath, lineNum),
					Name:           spec,
					AssetType:      "algorithm",
					Role:           role,
					Language:       "hcl",
					Tier:           TierConfig,
					FilePath:       relPath,
					Line:           lineNum,
					QuantumStatus:  eval.QuantumStatus,
					ThreatCategory: eval.ThreatCategory,
					PolicyProfile:  policy,
				})
				if eval.Actionable {
					findings = append(findings, CryptoFinding{
						ID:             StableFindingID(eval.RuleID, relPath, lineNum, spec, "algorithm"),
						RuleID:         eval.RuleID,
						Title:          eval.Title,
						Description:    fmt.Sprintf("Terraform KMS configuration %s:%d provisions %s. %s", relPath, lineNum, spec, eval.Description),
						Remediation:    eval.Remediation,
						Severity:       eval.Severity,
						Algorithm:      spec,
						AssetType:      "algorithm",
						Role:           role,
						Tier:           TierConfig,
						FilePath:       relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						QuantumStatus:  eval.QuantumStatus,
						ThreatCategory: eval.ThreatCategory,
						PolicyProfile:  policy,
					})
				}
			}
		}

		if m := tfLBSSLPolicyRe.FindStringSubmatch(trimmed); m != nil {
			sslPolicy := m[1]
			upper := strings.ToUpper(sslPolicy)
			if !strings.Contains(upper, "TLS13") && !strings.Contains(upper, "PQ") {
				assets = append(assets, CryptoAsset{
					ID:             StableAssetID("protocol", "protocol", sslPolicy, relPath, lineNum),
					Name:           sslPolicy,
					AssetType:      "protocol",
					Role:           "protocol",
					Language:       "hcl",
					Tier:           TierConfig,
					FilePath:       relPath,
					Line:           lineNum,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatCryptoAgility,
					PolicyProfile:  policy,
					AgilitySignal:  "cloud_lb_non_tls13_policy",
				})
				findings = append(findings, CryptoFinding{
					ID:             StableFindingID("PQC-CFG-004", relPath, lineNum, sslPolicy, "protocol"),
					RuleID:         "PQC-CFG-004",
					Title:          "Cloud load-balancer SSL policy does not enable TLS 1.3 or hybrid PQC",
					Description:    fmt.Sprintf("Terraform listener %s:%d uses ssl_policy %q which does not negotiate TLS 1.3 hybrid PQC.", relPath, lineNum, sslPolicy),
					Remediation:    "Upgrade ssl_policy to a TLS 1.3 post-quantum policy (for example ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09).",
					Severity:       SeverityMedium,
					Algorithm:      sslPolicy,
					AssetType:      "protocol",
					Role:           "protocol",
					Tier:           TierConfig,
					FilePath:       relPath,
					Line:           lineNum,
					Evidence:       trimmed,
					QuantumStatus:  StatusQuantumVulnerableKEX,
					ThreatCategory: ThreatCryptoAgility,
					PolicyProfile:  policy,
					AgilitySignal:  "cloud_lb_non_tls13_policy",
				})
			}
		}

		if m := tfKeyTypeRe.FindStringSubmatch(trimmed); m != nil && !strings.Contains(trimmed, "key_spec") {
			alg := m[1]
			eval := EvaluateAlgorithm(alg, "signature", 0, policy)
			assets = append(assets, CryptoAsset{
				ID:             StableAssetID("algorithm", "key", alg, relPath, lineNum),
				Name:           alg,
				AssetType:      "algorithm",
				Role:           "key",
				Language:       "hcl",
				Tier:           TierConfig,
				FilePath:       relPath,
				Line:           lineNum,
				QuantumStatus:  eval.QuantumStatus,
				ThreatCategory: eval.ThreatCategory,
				PolicyProfile:  policy,
			})
		}
	}
	return assets, findings
}

func inspectYAMLInfraConfig(relPath, text string, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	lines := strings.Split(text, "\n")
	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := envoyMinTLSRe.FindStringSubmatch(trimmed); m != nil {
			a, f := evaluateTLSProtocolDirective(relPath, lineNum, trimmed, m[1], policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
		}
		if m := k8sTLSMinVerRe.FindStringSubmatch(trimmed); m != nil {
			a, f := evaluateTLSProtocolDirective(relPath, lineNum, trimmed, m[1], policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
		}
		if m := k8sCertAlgRe.FindStringSubmatch(trimmed); m != nil {
			alg := m[1]
			eval := EvaluateAlgorithm(alg, "signature", 0, policy)
			assets = append(assets, CryptoAsset{
				ID:             StableAssetID("certificate", "certificate", alg, relPath, lineNum),
				Name:           alg,
				AssetType:      "certificate",
				Role:           "certificate",
				Language:       "yaml",
				Tier:           TierConfig,
				FilePath:       relPath,
				Line:           lineNum,
				QuantumStatus:  eval.QuantumStatus,
				ThreatCategory: eval.ThreatCategory,
				PolicyProfile:  policy,
			})
		}
	}
	return assets, findings
}
