package cryptoinventory

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// goPrefilterTokens cheaply reject Go files that do not reference any crypto
// package before invoking go/parser.
var goPrefilterTokens = [][]byte{
	[]byte("crypto/"),
	[]byte("x/crypto/"),
	[]byte("circl/"),
}

func hasGoCryptoImportHint(content []byte) bool {
	for _, tok := range goPrefilterTokens {
		if bytes.Contains(content, tok) {
			return true
		}
	}
	return false
}

// inspectGoSource parses Go source via go/parser + go/ast to accurately detect
// cryptographic imports, key generation bit lengths, TLS MinVersion/CurvePreferences
// pins, and PQC ML-KEM adoption while ignoring comments and unrelated strings.
func inspectGoSource(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	if !hasGoCryptoImportHint(content) {
		return nil, nil
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, content, 0)
	if err != nil {
		return nil, nil
	}

	// Track local package aliases for crypto imports.
	importByAlias := map[string]string{}
	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)

	for _, imp := range file.Imports {
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := defaultGoImportAlias(pkgPath)
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		importByAlias[alias] = pkgPath
		line := fset.Position(imp.Pos()).Line

		switch pkgPath {
		case "crypto/md5":
			a, f := makeSourceHit(relPath, line, "MD5", "hash", "go", pkgPath, 0, TierSourceAST, policy)
			assets = append(assets, a)
			if f != nil {
				findings = append(findings, *f)
			}
		case "crypto/sha1":
			a, f := makeSourceHit(relPath, line, "SHA-1", "hash", "go", pkgPath, 0, TierSourceAST, policy)
			assets = append(assets, a)
			if f != nil {
				findings = append(findings, *f)
			}
		case "crypto/des":
			a, f := makeSourceHit(relPath, line, "DES", "cipher", "go", pkgPath, 0, TierSourceAST, policy)
			assets = append(assets, a)
			if f != nil {
				findings = append(findings, *f)
			}
		case "crypto/rc4":
			a, f := makeSourceHit(relPath, line, "RC4", "cipher", "go", pkgPath, 0, TierSourceAST, policy)
			assets = append(assets, a)
			if f != nil {
				findings = append(findings, *f)
			}
		case "crypto/dsa":
			a, f := makeSourceHit(relPath, line, "DSA", "signature", "go", pkgPath, 0, TierSourceAST, policy)
			assets = append(assets, a)
			if f != nil {
				findings = append(findings, *f)
			}
		case "crypto/mlkem":
			a, _ := makeSourceHit(relPath, line, "ML-KEM", "kex", "go", pkgPath, 0, TierSourceAST, policy)
			assets = append(assets, a)
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkgPath := importByAlias[ident.Name]
			if pkgPath == "" {
				return true
			}
			line := fset.Position(node.Pos()).Line
			fn := sel.Sel.Name

			switch pkgPath {
			case "crypto/rsa":
				switch fn {
				case "GenerateKey":
					bits := 0
					if len(node.Args) >= 2 {
						bits = intLiteral(node.Args[1])
					}
					name := "RSA"
					if bits > 0 {
						name = fmt.Sprintf("RSA-%d", bits)
					}
					a, f := makeSourceHit(relPath, line, name, "signature", "go", fmt.Sprintf("rsa.GenerateKey(..., %d)", bits), bits, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				case "EncryptOAEP", "DecryptOAEP", "EncryptPKCS1v15", "DecryptPKCS1v15":
					a, f := makeSourceHit(relPath, line, "RSA-"+fn, "encryption", "go", "rsa."+fn, 0, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				case "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15", "VerifyPSS":
					a, f := makeSourceHit(relPath, line, "RSA-"+fn, "signature", "go", "rsa."+fn, 0, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				}
			case "crypto/ecdsa":
				if fn == "GenerateKey" || fn == "SignASN1" || fn == "Sign" {
					a, f := makeSourceHit(relPath, line, "ECDSA", "signature", "go", "ecdsa."+fn, 0, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				}
			case "crypto/ed25519":
				if fn == "GenerateKey" || fn == "Sign" {
					a, f := makeSourceHit(relPath, line, "Ed25519", "signature", "go", "ed25519."+fn, 256, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				}
			case "crypto/ecdh":
				if fn == "X25519" || fn == "P256" || fn == "P384" || fn == "P521" {
					a, f := makeSourceHit(relPath, line, "ECDH-"+fn, "kex", "go", "ecdh."+fn, 0, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				}
			case "crypto/sha256":
				if fn == "New" || fn == "Sum256" {
					a, f := makeSourceHit(relPath, line, "SHA-256", "hash", "go", "sha256."+fn, 256, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				}
			case "crypto/mlkem":
				if strings.Contains(fn, "768") || strings.Contains(fn, "1024") {
					a, f := makeSourceHit(relPath, line, "ML-KEM-"+extractDigits(fn), "kex", "go", "mlkem."+fn, 0, TierSourceAST, policy)
					assets = append(assets, a)
					if f != nil {
						findings = append(findings, *f)
					}
				}
			}

		case *ast.CompositeLit:
			// Inspect &tls.Config{MinVersion: ..., MaxVersion: ..., CurvePreferences: ...}
			sel, ok := node.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || importByAlias[ident.Name] != "crypto/tls" || sel.Sel.Name != "Config" {
				return true
			}
			for _, elt := range node.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				keyIdent, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				line := fset.Position(kv.Pos()).Line
				switch keyIdent.Name {
				case "MinVersion", "MaxVersion":
					valName := selectorName(kv.Value)
					if valName == "VersionTLS10" || valName == "VersionTLS11" || valName == "VersionSSL30" {
						assets = append(assets, CryptoAsset{
							ID:             StableAssetID("protocol", "protocol", valName, relPath, line),
							Name:           valName,
							AssetType:      "protocol",
							Role:           "protocol",
							Language:       "go",
							Tier:           TierSourceAST,
							FilePath:       relPath,
							Line:           line,
							QuantumStatus:  StatusClassicallyBroken,
							ThreatCategory: ThreatClassicalBroken,
							PolicyProfile:  policy,
						})
						findings = append(findings, CryptoFinding{
							ID:             StableFindingID("PQC-SRC-001", relPath, line, valName, "protocol"),
							RuleID:         "PQC-SRC-001",
							Title:          "Go tls.Config permits obsolete TLS 1.0/1.1 protocol",
							Description:    fmt.Sprintf("tls.Config.%s is set to tls.%s in %s:%d.", keyIdent.Name, valName, relPath, line),
							Remediation:    "Set MinVersion to tls.VersionTLS13 (or tls.VersionTLS12 where legacy interop is required).",
							Severity:       SeverityHigh,
							Algorithm:      valName,
							AssetType:      "protocol",
							Role:           "protocol",
							Tier:           TierSourceAST,
							FilePath:       relPath,
							Line:           line,
							Evidence:       fmt.Sprintf("%s: tls.%s", keyIdent.Name, valName),
							QuantumStatus:  StatusClassicallyBroken,
							ThreatCategory: ThreatClassicalBroken,
							PolicyProfile:  policy,
						})
					} else if keyIdent.Name == "MaxVersion" && valName == "VersionTLS12" {
						assets = append(assets, CryptoAsset{
							ID:             StableAssetID("protocol", "protocol", "TLS1.2-max", relPath, line),
							Name:           "TLS1.2-max",
							AssetType:      "protocol",
							Role:           "protocol",
							Language:       "go",
							Tier:           TierSourceAST,
							FilePath:       relPath,
							Line:           line,
							QuantumStatus:  StatusQuantumVulnerableKEX,
							ThreatCategory: ThreatCryptoAgility,
							PolicyProfile:  policy,
							AgilitySignal:  "tls12_cap_blocks_mlkem",
						})
						findings = append(findings, CryptoFinding{
							ID:             StableFindingID("PQC-SRC-002", relPath, line, "TLS1.2-max", "protocol"),
							RuleID:         "PQC-SRC-002",
							Title:          "Go tls.Config caps MaxVersion at TLS 1.2, blocking ML-KEM hybrid KEX",
							Description:    fmt.Sprintf("tls.Config.MaxVersion is pinned to tls.VersionTLS12 in %s:%d.", relPath, line),
							Remediation:    "Remove MaxVersion cap so Go 1.24+ negotiates TLS 1.3 with X25519MLKEM768 by default.",
							Severity:       SeverityMedium,
							Algorithm:      "TLS1.2-max",
							AssetType:      "protocol",
							Role:           "protocol",
							Tier:           TierSourceAST,
							FilePath:       relPath,
							Line:           line,
							Evidence:       "MaxVersion: tls.VersionTLS12",
							QuantumStatus:  StatusQuantumVulnerableKEX,
							ThreatCategory: ThreatCryptoAgility,
							PolicyProfile:  policy,
							AgilitySignal:  "tls12_cap_blocks_mlkem",
						})
					}
				case "CurvePreferences":
					curves := extractCurveLiterals(kv.Value)
					if len(curves) > 0 && !hasPQCCurve(curves) {
						joined := strings.Join(curves, ",")
						assets = append(assets, CryptoAsset{
							ID:             StableAssetID("protocol", "kex", joined, relPath, line),
							Name:           joined,
							AssetType:      "protocol",
							Role:           "kex",
							Language:       "go",
							Tier:           TierSourceAST,
							FilePath:       relPath,
							Line:           line,
							QuantumStatus:  StatusQuantumVulnerableKEX,
							ThreatCategory: ThreatHNDLKEX,
							PolicyProfile:  policy,
							AgilitySignal:  "hardcoded_classical_curves",
						})
						findings = append(findings, CryptoFinding{
							ID:             StableFindingID("PQC-SRC-003", relPath, line, joined, "protocol"),
							RuleID:         "PQC-SRC-003",
							Title:          "Go tls.Config CurvePreferences disables default ML-KEM hybrid key exchange",
							Description:    fmt.Sprintf("Hardcoded CurvePreferences (%s) overrides Go's default X25519MLKEM768 hybrid group.", joined),
							Remediation:    "Include tls.X25519MLKEM768 / tls.SecP384r1MLKEM1024 or omit CurvePreferences to inherit Go's PQC defaults.",
							Severity:       SeverityHigh,
							Algorithm:      joined,
							AssetType:      "protocol",
							Role:           "kex",
							Tier:           TierSourceAST,
							FilePath:       relPath,
							Line:           line,
							Evidence:       "CurvePreferences: " + joined,
							QuantumStatus:  StatusQuantumVulnerableKEX,
							ThreatCategory: ThreatHNDLKEX,
							PolicyProfile:  policy,
							AgilitySignal:  "hardcoded_classical_curves",
						})
					}
				}
			}
		}
		return true
	})

	return assets, findings
}

func makeSourceHit(relPath string, line int, alg, role, lang, evidence string, keyBits int, tier DetectionTier, policy PolicyProfile) (CryptoAsset, *CryptoFinding) {
	eval := EvaluateAlgorithm(alg, role, keyBits, policy)
	asset := CryptoAsset{
		ID:             StableAssetID("algorithm", role, alg, relPath, line),
		Name:           alg,
		AssetType:      "algorithm",
		Role:           role,
		KeyBits:        keyBits,
		Language:       lang,
		Tier:           tier,
		FilePath:       relPath,
		Line:           line,
		QuantumStatus:  eval.QuantumStatus,
		ThreatCategory: eval.ThreatCategory,
		PolicyProfile:  policy,
		Detail:         evidence,
	}
	if !eval.Actionable {
		return asset, nil
	}
	f := CryptoFinding{
		ID:             StableFindingID(eval.RuleID, relPath, line, alg, "algorithm"),
		RuleID:         eval.RuleID,
		Title:          eval.Title,
		Description:    eval.Description,
		Remediation:    eval.Remediation,
		Severity:       eval.Severity,
		Algorithm:      alg,
		AssetType:      "algorithm",
		Role:           role,
		Tier:           tier,
		FilePath:       relPath,
		Line:           line,
		Evidence:       evidence,
		QuantumStatus:  eval.QuantumStatus,
		ThreatCategory: eval.ThreatCategory,
		PolicyProfile:  policy,
	}
	return asset, &f
}

func defaultGoImportAlias(pkgPath string) string {
	idx := strings.LastIndex(pkgPath, "/")
	if idx == -1 {
		return pkgPath
	}
	return pkgPath[idx+1:]
}

func intLiteral(expr ast.Expr) int {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0
	}
	v, err := strconv.Atoi(lit.Value)
	if err != nil {
		return 0
	}
	return v
}

func selectorName(expr ast.Expr) string {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	return sel.Sel.Name
}

func extractCurveLiterals(expr ast.Expr) []string {
	comp, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	var out []string
	for _, elt := range comp.Elts {
		if name := selectorName(elt); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func hasPQCCurve(curves []string) bool {
	for _, c := range curves {
		lower := strings.ToLower(c)
		if strings.Contains(lower, "mlkem") || strings.Contains(lower, "kyber") {
			return true
		}
	}
	return false
}

func extractDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
