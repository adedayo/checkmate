package cryptoinventory

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// inspectArtifact inspects Tier 1 cryptographic files: X.509 certificates,
// PEM/DER keys, OpenSSH keys, and PKCS#12/JKS keystores.
// Raw key material is never persisted or emitted in assets or findings.
func inspectArtifact(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	ext := strings.ToLower(filepath.Ext(relPath))
	base := strings.ToLower(filepath.Base(relPath))

	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)

	// 1. Keystore files (.p12, .pfx, .jks, .keystore, .bks)
	switch ext {
	case ".p12", ".pfx", ".jks", ".keystore", ".bks":
		assetName := strings.TrimPrefix(strings.ToUpper(ext), ".") + "-KEYSTORE"
		a := CryptoAsset{
			ID:             StableAssetID("related-crypto-material", "keystore", assetName, relPath, 1),
			Name:           assetName,
			AssetType:      "related-crypto-material",
			Role:           "keystore",
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           1,
			QuantumStatus:  StatusUnknown,
			ThreatCategory: ThreatCryptoAgility,
			PolicyProfile:  policy,
			AgilitySignal:  "embedded_keystore_artifact",
			Detail:         fmt.Sprintf("Keystore file (%s) embedded in repository; inspect key algorithms and externalise from source.", ext),
		}
		assets = append(assets, a)
		findings = append(findings, CryptoFinding{
			ID:             StableFindingID("PQC-ART-002", relPath, 1, assetName, "related-crypto-material"),
			RuleID:         "PQC-ART-002",
			Title:          "Embedded binary keystore hinders cryptographic inventory and rotation",
			Description:    fmt.Sprintf("Keystore file %s is committed in the codebase. Binary keystores often hold legacy classical RSA/EC keys and impede automated rotation.", relPath),
			Remediation:    "Audit contained key algorithms, rotate to short-lived dynamically issued certificates, and remove binary keystores from source control.",
			Severity:       SeverityMedium,
			Algorithm:      assetName,
			AssetType:      "related-crypto-material",
			Role:           "keystore",
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           1,
			Evidence:       filepath.Base(relPath),
			QuantumStatus:  StatusUnknown,
			ThreatCategory: ThreatCryptoAgility,
			PolicyProfile:  policy,
			AgilitySignal:  "embedded_keystore_artifact",
		})
		return assets, findings
	}

	// 2. OpenSSH public keys (id_*.pub, *.pub, authorized_keys)
	if strings.HasSuffix(base, ".pub") || base == "authorized_keys" || bytes.HasPrefix(bytes.TrimSpace(content), []byte("ssh-")) || bytes.HasPrefix(bytes.TrimSpace(content), []byte("ecdsa-sha2-")) {
		a, f := inspectOpenSSHPublicKeys(relPath, content, policy)
		assets = append(assets, a...)
		findings = append(findings, f...)
		if len(assets) > 0 {
			return assets, findings
		}
	}

	// 3. PEM-encoded certificates and keys
	if bytes.Contains(content, []byte("-----BEGIN ")) {
		rest := content
		blockIndex := 0
		for {
			block, next := pem.Decode(rest)
			if block == nil {
				break
			}
			blockIndex++
			line := findPEMBlockLine(content, block.Type, blockIndex)
			a, f := inspectPEMBlock(relPath, line, block, policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
			rest = next
		}
		if len(assets) > 0 {
			return assets, findings
		}
	}

	// 4. Raw DER X.509 certificate (.der, .crt, .cer)
	if ext == ".der" || ext == ".crt" || ext == ".cer" {
		if cert, err := x509.ParseCertificate(content); err == nil {
			a, f := inspectX509Certificate(relPath, 1, cert, policy)
			assets = append(assets, a...)
			findings = append(findings, f...)
		}
	}

	return assets, findings
}

func inspectPEMBlock(relPath string, line int, block *pem.Block, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	blockType := strings.ToUpper(strings.TrimSpace(block.Type))
	switch {
	case blockType == "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil
		}
		return inspectX509Certificate(relPath, line, cert, policy)

	case strings.Contains(blockType, "PRIVATE KEY") || strings.Contains(blockType, "PUBLIC KEY"):
		alg, bits, curve := parsePEMKeyMetadata(blockType, block.Bytes)
		if alg == "" {
			return nil, nil
		}
		label := alg
		if bits > 0 {
			label = fmt.Sprintf("%s-%d", alg, bits)
		} else if curve != "" {
			label = fmt.Sprintf("%s-%s", alg, curve)
		}
		eval := EvaluateAlgorithm(alg, "signature", bits, policy)
		asset := CryptoAsset{
			ID:             StableAssetID("related-crypto-material", "key", label, relPath, line),
			Name:           label,
			AssetType:      "related-crypto-material",
			Role:           "key",
			KeyBits:        bits,
			Curve:          curve,
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           line,
			QuantumStatus:  eval.QuantumStatus,
			ThreatCategory: eval.ThreatCategory,
			PolicyProfile:  policy,
			Detail:         fmt.Sprintf("PEM %s (%s)", blockType, label),
		}
		var findings []CryptoFinding
		if eval.Actionable {
			findings = append(findings, CryptoFinding{
				ID:             StableFindingID(eval.RuleID, relPath, line, label, "related-crypto-material"),
				RuleID:         eval.RuleID,
				Title:          eval.Title,
				Description:    fmt.Sprintf("PEM %s in %s uses %s. %s", blockType, relPath, label, eval.Description),
				Remediation:    eval.Remediation,
				Severity:       eval.Severity,
				Algorithm:      label,
				AssetType:      "related-crypto-material",
				Role:           "key",
				Tier:           TierArtifact,
				FilePath:       relPath,
				Line:           line,
				Evidence:       fmt.Sprintf("PEM block: %s (%s)", blockType, label),
				QuantumStatus:  eval.QuantumStatus,
				ThreatCategory: eval.ThreatCategory,
				PolicyProfile:  policy,
			})
		}
		return []CryptoAsset{asset}, findings
	}
	return nil, nil
}

func parsePEMKeyMetadata(blockType string, der []byte) (alg string, bits int, curve string) {
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return "RSA", key.N.BitLen(), ""
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		p := key.Params()
		return "ECDSA", p.BitSize, p.Name
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return inspectGoKey(key)
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		return inspectGoKey(pub)
	}
	if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return "RSA", pub.N.BitLen(), ""
	}
	switch {
	case strings.Contains(blockType, "RSA"):
		return "RSA", 0, ""
	case strings.Contains(blockType, "EC "):
		return "ECDSA", 0, ""
	case strings.Contains(blockType, "DSA"):
		return "DSA", 0, ""
	case strings.Contains(blockType, "OPENSSH"):
		return "OPENSSH-KEY", 0, ""
	}
	return "", 0, ""
}

func inspectGoKey(k any) (string, int, string) {
	switch v := k.(type) {
	case *rsa.PrivateKey:
		return "RSA", v.N.BitLen(), ""
	case *rsa.PublicKey:
		return "RSA", v.N.BitLen(), ""
	case *ecdsa.PrivateKey:
		p := v.Params()
		return "ECDSA", p.BitSize, p.Name
	case *ecdsa.PublicKey:
		p := v.Params()
		return "ECDSA", p.BitSize, p.Name
	case ed25519.PrivateKey, ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519"
	default:
		return "", 0, ""
	}
}

func inspectX509Certificate(relPath string, line int, cert *x509.Certificate, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	alg, bits, curve := inspectGoKey(cert.PublicKey)
	if alg == "" {
		alg = cert.PublicKeyAlgorithm.String()
	}
	label := alg
	if bits > 0 {
		label = fmt.Sprintf("%s-%d", alg, bits)
	} else if curve != "" {
		label = fmt.Sprintf("%s-%s", alg, curve)
	}

	eval := EvaluateAlgorithm(alg, "signature", bits, policy)
	sigAlg := cert.SignatureAlgorithm.String()
	sigEval := EvaluateAlgorithm(sigAlg, "signature", 0, policy)

	lifetimeDays := 0
	if !cert.NotBefore.IsZero() && !cert.NotAfter.IsZero() && cert.NotAfter.After(cert.NotBefore) {
		lifetimeDays = int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24)
	}
	agility := ""
	if lifetimeDays > 90 {
		agility = fmt.Sprintf("long_cert_lifetime_%dd", lifetimeDays)
	}

	asset := CryptoAsset{
		ID:             StableAssetID("certificate", "certificate", label, relPath, line),
		Name:           label,
		AssetType:      "certificate",
		Role:           "certificate",
		KeyBits:        bits,
		Curve:          curve,
		Tier:           TierArtifact,
		FilePath:       relPath,
		Line:           line,
		QuantumStatus:  eval.QuantumStatus,
		ThreatCategory: eval.ThreatCategory,
		PolicyProfile:  policy,
		AgilitySignal:  agility,
		Detail:         fmt.Sprintf("X.509 cert CN=%s sig=%s lifetime=%dd", cert.Subject.CommonName, sigAlg, lifetimeDays),
	}

	var findings []CryptoFinding
	if eval.Actionable {
		findings = append(findings, CryptoFinding{
			ID:             StableFindingID(eval.RuleID, relPath, line, label, "certificate"),
			RuleID:         eval.RuleID,
			Title:          eval.Title,
			Description:    fmt.Sprintf("Certificate in %s (CN=%s) uses %s with signature %s. %s", relPath, cert.Subject.CommonName, label, sigAlg, eval.Description),
			Remediation:    eval.Remediation,
			Severity:       eval.Severity,
			Algorithm:      label,
			AssetType:      "certificate",
			Role:           "certificate",
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           line,
			Evidence:       fmt.Sprintf("X.509 CN=%s pub=%s sig=%s", cert.Subject.CommonName, label, sigAlg),
			QuantumStatus:  eval.QuantumStatus,
			ThreatCategory: eval.ThreatCategory,
			PolicyProfile:  policy,
			AgilitySignal:  agility,
		})
	}
	if sigEval.QuantumStatus == StatusClassicallyBroken {
		findings = append(findings, CryptoFinding{
			ID:             StableFindingID("PQC-BROKEN-001", relPath, line, sigAlg, "certificate"),
			RuleID:         "PQC-BROKEN-001",
			Title:          "X.509 certificate uses classically broken signature algorithm",
			Description:    fmt.Sprintf("Certificate in %s is signed with %s.", relPath, sigAlg),
			Remediation:    "Re-issue certificate using SHA-256/SHA-384 signatures and prepare for ML-DSA migration.",
			Severity:       SeverityHigh,
			Algorithm:      sigAlg,
			AssetType:      "certificate",
			Role:           "signature",
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           line,
			Evidence:       fmt.Sprintf("SignatureAlgorithm=%s", sigAlg),
			QuantumStatus:  StatusClassicallyBroken,
			ThreatCategory: ThreatClassicalBroken,
			PolicyProfile:  policy,
		})
	}
	if lifetimeDays > 398 {
		findings = append(findings, CryptoFinding{
			ID:             StableFindingID("PQC-AGILITY-001", relPath, line, label, "certificate"),
			RuleID:         "PQC-AGILITY-001",
			Title:          "Long-lived static certificate in repository reduces crypto-agility",
			Description:    fmt.Sprintf("Certificate in %s has a %d-day validity window, slowing cryptographic rotation.", relPath, lifetimeDays),
			Remediation:    "Replace static long-lived certificates with short-lived automated issuance (ACME / SPIFFE / cert-manager).",
			Severity:       SeverityLow,
			Algorithm:      label,
			AssetType:      "certificate",
			Role:           "certificate",
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           line,
			Evidence:       fmt.Sprintf("Validity=%d days", lifetimeDays),
			QuantumStatus:  eval.QuantumStatus,
			ThreatCategory: ThreatCryptoAgility,
			PolicyProfile:  policy,
			AgilitySignal:  agility,
		})
	}
	return []CryptoAsset{asset}, findings
}

func inspectOpenSSHPublicKeys(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	lines := strings.Split(string(content), "\n")
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		if err != nil {
			continue
		}
		lineNum := i + 1
		keyType := pub.Type()
		alg := keyType
		bits := 0
		curve := ""
		if cp, ok := pub.(ssh.CryptoPublicKey); ok {
			if kAlg, kBits, kCurve := inspectGoKey(cp.CryptoPublicKey()); kAlg != "" {
				alg, bits, curve = kAlg, kBits, kCurve
			}
		}
		label := keyType
		if bits > 0 {
			label = fmt.Sprintf("%s-%d", alg, bits)
		}
		eval := EvaluateAlgorithm(alg, "signature", bits, policy)
		assets = append(assets, CryptoAsset{
			ID:             StableAssetID("related-crypto-material", "ssh_key", label, relPath, lineNum),
			Name:           label,
			AssetType:      "related-crypto-material",
			Role:           "ssh_key",
			KeyBits:        bits,
			Curve:          curve,
			Tier:           TierArtifact,
			FilePath:       relPath,
			Line:           lineNum,
			QuantumStatus:  eval.QuantumStatus,
			ThreatCategory: eval.ThreatCategory,
			PolicyProfile:  policy,
			Detail:         fmt.Sprintf("OpenSSH public key (%s)", keyType),
		})
		if eval.Actionable {
			findings = append(findings, CryptoFinding{
				ID:             StableFindingID(eval.RuleID, relPath, lineNum, label, "related-crypto-material"),
				RuleID:         eval.RuleID,
				Title:          eval.Title,
				Description:    fmt.Sprintf("OpenSSH key in %s:%d uses %s. %s", relPath, lineNum, label, eval.Description),
				Remediation:    eval.Remediation,
				Severity:       eval.Severity,
				Algorithm:      label,
				AssetType:      "related-crypto-material",
				Role:           "ssh_key",
				Tier:           TierArtifact,
				FilePath:       relPath,
				Line:           lineNum,
				Evidence:       fmt.Sprintf("OpenSSH key type: %s", keyType),
				QuantumStatus:  eval.QuantumStatus,
				ThreatCategory: eval.ThreatCategory,
				PolicyProfile:  policy,
			})
		}
	}
	return assets, findings
}

func findPEMBlockLine(content []byte, blockType string, occurrence int) int {
	marker := "-----BEGIN " + blockType + "-----"
	lines := strings.Split(string(content), "\n")
	seen := 0
	for idx, line := range lines {
		if strings.Contains(line, marker) {
			seen++
			if seen == occurrence {
				return idx + 1
			}
		}
	}
	return 1
}
