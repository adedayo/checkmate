package cryptoinventory

import (
	"fmt"
	"strings"
)

// ParsePolicyProfile validates a PQC policy name, defaulting empty to nist-ir-8547.
func ParsePolicyProfile(s string) (PolicyProfile, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(PolicyNISTIR8547), "nist":
		return PolicyNISTIR8547, nil
	case string(PolicyCNSA20), "cnsa2", "cnsa":
		return PolicyCNSA20, nil
	case string(PolicyNCSCUK), "ncsc":
		return PolicyNCSCUK, nil
	default:
		return "", fmt.Errorf("unknown PQC policy profile %q (want one of: %s, %s, %s)",
			s, PolicyNISTIR8547, PolicyCNSA20, PolicyNCSCUK)
	}
}

// RuleEvaluation is the deterministic outcome of evaluating one algorithm or
// primitive under a PolicyProfile.
type RuleEvaluation struct {
	RuleID         string
	Title          string
	Description    string
	Remediation    string
	Severity       Severity
	QuantumStatus  QuantumStatus
	ThreatCategory ThreatCategory
	Actionable     bool
}

// EvaluateAlgorithm classifies an algorithm name, role, and optional key size
// under policy.
func EvaluateAlgorithm(alg, role string, keyBits int, policy PolicyProfile) RuleEvaluation {
	if policy == "" {
		policy = PolicyNISTIR8547
	}
	upper := strings.ToUpper(strings.TrimSpace(alg))
	roleLower := strings.ToLower(strings.TrimSpace(role))

	// --- Pure & Hybrid PQC (Positive Inventory) ---
	if strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "MLKEM") ||
		strings.Contains(upper, "KYBER") || strings.Contains(upper, "SNTRUP761") {
		status := StatusPQCPure
		if strings.Contains(upper, "X25519") || strings.Contains(upper, "P256") ||
			strings.Contains(upper, "P384") || strings.Contains(upper, "SNTRUP761") {
			status = StatusPQCHybrid
		}
		if policy == PolicyCNSA20 && (strings.Contains(upper, "768") || strings.Contains(upper, "512") || strings.Contains(upper, "SNTRUP")) {
			return RuleEvaluation{
				RuleID:         "PQC-KEX-002",
				Title:          "Hybrid PQC key exchange below CNSA 2.0 parameter level",
				Description:    fmt.Sprintf("%s mitigates HNDL but CNSA 2.0 specifies ML-KEM-1024.", alg),
				Remediation:    "Upgrade key encapsulation parameter set to ML-KEM-1024 / SecP384r1MLKEM1024 for CNSA 2.0.",
				Severity:       SeverityLow,
				QuantumStatus:  status,
				ThreatCategory: ThreatHNDLKEX,
				Actionable:     true,
			}
		}
		return RuleEvaluation{
			QuantumStatus:  status,
			ThreatCategory: ThreatPQCReady,
			Actionable:     false,
		}
	}

	if strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "MLDSA") ||
		strings.Contains(upper, "SLH-DSA") || strings.Contains(upper, "SPHINCS") ||
		strings.Contains(upper, "DILITHIUM") || strings.Contains(upper, "FALCON") ||
		strings.Contains(upper, "LMS") || strings.Contains(upper, "XMSS") {
		return RuleEvaluation{
			QuantumStatus:  StatusPQCPure,
			ThreatCategory: ThreatPQCReady,
			Actionable:     false,
		}
	}

	// --- Classically Broken Algorithms (Immediate Remediation) ---
	switch {
	case upper == "MD5" || upper == "MD4" || upper == "MD2" ||
		strings.Contains(upper, "SHA1") || strings.Contains(upper, "SHA-1") ||
		upper == "DES" || upper == "3DES" || upper == "TRIPLE-DES" || upper == "DESEDE" ||
		upper == "RC4" || upper == "RC2" || upper == "BLOWFISH" ||
		strings.Contains(upper, "/ECB") || strings.HasSuffix(upper, "-ECB") ||
		upper == "DSA" || upper == "SSH-DSS":
		return RuleEvaluation{
			RuleID:         "PQC-BROKEN-001",
			Title:          "Classically broken cryptographic algorithm in use",
			Description:    fmt.Sprintf("%s is cryptographically broken classically and must be replaced immediately.", alg),
			Remediation:    "Replace with modern AEAD ciphers (AES-256-GCM), SHA-256/SHA-384, and PQC-ready asymmetric primitives.",
			Severity:       SeverityHigh,
			QuantumStatus:  StatusClassicallyBroken,
			ThreatCategory: ThreatClassicalBroken,
			Actionable:     true,
		}
	}

	// --- RSA / DH / ECDH / ECDSA / Ed25519 ---
	if strings.Contains(upper, "RSA") {
		if keyBits > 0 && keyBits < 2048 {
			return RuleEvaluation{
				RuleID:         "PQC-BROKEN-002",
				Title:          "Undersized RSA key below 2048-bit classical minimum",
				Description:    fmt.Sprintf("RSA-%d is below the 2048-bit minimum classical security threshold.", keyBits),
				Remediation:    "Immediately rotate to at least RSA-3072 or ECDSA P-256 while planning migration to ML-DSA / ML-KEM.",
				Severity:       SeverityHigh,
				QuantumStatus:  StatusClassicallyBroken,
				ThreatCategory: ThreatClassicalBroken,
				Actionable:     true,
			}
		}
		if roleLower == "kex" || roleLower == "encryption" || strings.Contains(upper, "OAEP") || strings.Contains(upper, "PKCS1V15_ENC") {
			return RuleEvaluation{
				RuleID:         "PQC-HNDL-001",
				Title:          "Quantum-vulnerable RSA key exchange or asymmetric encryption (HNDL risk)",
				Description:    fmt.Sprintf("%s is vulnerable to Shor's algorithm; ciphertext captured today can be decrypted later.", alg),
				Remediation:    "Migrate key establishment and asymmetric encryption to hybrid ML-KEM (e.g. X25519MLKEM768 or ML-KEM-1024).",
				Severity:       SeverityHigh,
				QuantumStatus:  StatusQuantumVulnerableKEX,
				ThreatCategory: ThreatHNDLKEX,
				Actionable:     true,
			}
		}
		return RuleEvaluation{
			RuleID:         "PQC-SIG-001",
			Title:          "Quantum-vulnerable classical RSA signature or key material",
			Description:    fmt.Sprintf("%s relies on integer factorisation and is vulnerable to future quantum computers (NIST IR 8547 / CNSA 2.0).", alg),
			Remediation:    "Inventory in CBOM, abstract behind a crypto-agile interface, and plan migration to ML-DSA or SLH-DSA.",
			Severity:       SeverityMedium,
			QuantumStatus:  StatusQuantumVulnerableSig,
			ThreatCategory: ThreatSignatureMigration,
			Actionable:     true,
		}
	}

	if strings.Contains(upper, "ECDH") || strings.Contains(upper, "X25519") || strings.Contains(upper, "X448") ||
		upper == "DH" || strings.Contains(upper, "DIFFIE") || strings.Contains(upper, "FFDHE") {
		return RuleEvaluation{
			RuleID:         "PQC-HNDL-002",
			Title:          "Classical key exchange without post-quantum hybrid protection (HNDL risk)",
			Description:    fmt.Sprintf("%s key agreement is vulnerable to Harvest Now, Decrypt Later attacks.", alg),
			Remediation:    "Upgrade to hybrid ML-KEM key exchange (X25519MLKEM768 or SecP384r1MLKEM1024).",
			Severity:       SeverityHigh,
			QuantumStatus:  StatusQuantumVulnerableKEX,
			ThreatCategory: ThreatHNDLKEX,
			Actionable:     true,
		}
	}

	if strings.Contains(upper, "ECDSA") || strings.Contains(upper, "ED25519") || strings.Contains(upper, "ED448") ||
		strings.Contains(upper, "ES256") || strings.Contains(upper, "ES384") || strings.Contains(upper, "ES512") ||
		strings.Contains(upper, "ECC_NIST") || strings.Contains(upper, "SECP256") || strings.Contains(upper, "SECP384") {
		if keyBits > 0 && keyBits < 256 {
			return RuleEvaluation{
				RuleID:         "PQC-BROKEN-002",
				Title:          "Undersized elliptic-curve key below 256-bit minimum",
				Description:    fmt.Sprintf("%s (%d-bit) falls below the 256-bit classical elliptic-curve minimum.", alg, keyBits),
				Remediation:    "Rotate immediately to P-256/P-384/Ed25519 and plan migration to ML-DSA.",
				Severity:       SeverityHigh,
				QuantumStatus:  StatusClassicallyBroken,
				ThreatCategory: ThreatClassicalBroken,
				Actionable:     true,
			}
		}
		return RuleEvaluation{
			RuleID:         "PQC-SIG-002",
			Title:          "Quantum-vulnerable classical elliptic-curve signature or key",
			Description:    fmt.Sprintf("%s relies on the elliptic-curve discrete logarithm problem and must migrate to PQC signatures.", alg),
			Remediation:    "Track in CBOM, maintain crypto-agility (automated key rotation, no hardcoded pins), and plan ML-DSA migration.",
			Severity:       SeverityMedium,
			QuantumStatus:  StatusQuantumVulnerableSig,
			ThreatCategory: ThreatSignatureMigration,
			Actionable:     true,
		}
	}

	// --- Symmetric Ciphers & Hashes ---
	if strings.Contains(upper, "AES-128") || strings.Contains(upper, "AES128") || (upper == "AES" && keyBits == 128) {
		if policy == PolicyCNSA20 {
			return RuleEvaluation{
				RuleID:         "PQC-SYM-001",
				Title:          "AES-128 does not meet CNSA 2.0 256-bit symmetric requirement",
				Description:    "Under CNSA 2.0, AES-128 provides insufficient post-quantum Grover margin; AES-256 is required.",
				Remediation:    "Upgrade symmetric encryption key size from AES-128 to AES-256-GCM.",
				Severity:       SeverityMedium,
				QuantumStatus:  StatusSymmetricQuantumWeak,
				ThreatCategory: ThreatSymmetricGrover,
				Actionable:     true,
			}
		}
		return RuleEvaluation{
			QuantumStatus:  StatusSymmetricQuantumSafe,
			ThreatCategory: ThreatPQCReady,
			Actionable:     false,
		}
	}

	if strings.Contains(upper, "AES-256") || strings.Contains(upper, "AES256") ||
		strings.Contains(upper, "CHACHA20") || (upper == "AES" && keyBits == 256) ||
		strings.Contains(upper, "SHA-384") || strings.Contains(upper, "SHA384") ||
		strings.Contains(upper, "SHA-512") || strings.Contains(upper, "SHA512") ||
		strings.Contains(upper, "SHA3-384") || strings.Contains(upper, "SHA3-512") {
		return RuleEvaluation{
			QuantumStatus:  StatusSymmetricQuantumSafe,
			ThreatCategory: ThreatPQCReady,
			Actionable:     false,
		}
	}

	if strings.Contains(upper, "SHA-256") || strings.Contains(upper, "SHA256") {
		if policy == PolicyCNSA20 {
			return RuleEvaluation{
				RuleID:         "PQC-SYM-002",
				Title:          "SHA-256 does not meet CNSA 2.0 digest length requirement",
				Description:    "CNSA 2.0 specifies SHA-384 or SHA-512 for post-quantum collision resistance margins.",
				Remediation:    "Migrate hash digests to SHA-384 or SHA-512 when targeting CNSA 2.0 compliance.",
				Severity:       SeverityLow,
				QuantumStatus:  StatusSymmetricQuantumWeak,
				ThreatCategory: ThreatSymmetricGrover,
				Actionable:     true,
			}
		}
		return RuleEvaluation{
			QuantumStatus:  StatusSymmetricQuantumSafe,
			ThreatCategory: ThreatPQCReady,
			Actionable:     false,
		}
	}

	return RuleEvaluation{
		QuantumStatus:  StatusUnknown,
		ThreatCategory: ThreatCryptoAgility,
		Actionable:     false,
	}
}
