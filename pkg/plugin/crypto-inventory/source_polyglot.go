package cryptoinventory

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type polyglotPattern struct {
	re       *regexp.Regexp
	role     string
	algGroup int // regex group index for algorithm name, or 0 to use staticAlg
	bitsGrp  int // optional regex group index for key bits
	static   string
}

type langSpec struct {
	language    string
	extensions  map[string]bool
	importHints [][]byte
	lineComment string
	patterns    []polyglotPattern
}

var polyglotSpecs = []langSpec{
	{
		language:    "java",
		extensions:  map[string]bool{".java": true, ".kt": true, ".scala": true},
		importHints: [][]byte{[]byte("javax.crypto"), []byte("java.security"), []byte("javax.net.ssl"), []byte("bouncycastle")},
		lineComment: "//",
		patterns: []polyglotPattern{
			{re: regexp.MustCompile(`Cipher\.getInstance\s*\(\s*"([^"]+)"`), role: "cipher", algGroup: 1},
			{re: regexp.MustCompile(`KeyPairGenerator\.getInstance\s*\(\s*"([^"]+)"`), role: "signature", algGroup: 1},
			{re: regexp.MustCompile(`Signature\.getInstance\s*\(\s*"([^"]+)"`), role: "signature", algGroup: 1},
			{re: regexp.MustCompile(`KeyAgreement\.getInstance\s*\(\s*"([^"]+)"`), role: "kex", algGroup: 1},
			{re: regexp.MustCompile(`MessageDigest\.getInstance\s*\(\s*"([^"]+)"`), role: "hash", algGroup: 1},
			{re: regexp.MustCompile(`SSLContext\.getInstance\s*\(\s*"(TLSv1(?:\.0|\.1)?|SSLv3)"`), role: "protocol", algGroup: 1},
		},
	},
	{
		language:    "python",
		extensions:  map[string]bool{".py": true},
		importHints: [][]byte{[]byte("cryptography"), []byte("hashlib"), []byte("Crypto."), []byte("Cryptodome"), []byte("import rsa"), []byte("import jwt"), []byte("import ssl")},
		lineComment: "#",
		patterns: []polyglotPattern{
			{re: regexp.MustCompile(`rsa\.generate_private_key\s*\([^)]*key_size\s*=\s*(\d+)`), role: "signature", bitsGrp: 1, static: "RSA"},
			{re: regexp.MustCompile(`RSA\.generate\s*\(\s*(\d+)`), role: "signature", bitsGrp: 1, static: "RSA"},
			{re: regexp.MustCompile(`ec\.generate_private_key\s*\(\s*ec\.([A-Za-z0-9_]+)`), role: "signature", algGroup: 1},
			{re: regexp.MustCompile(`(?:x25519|X25519PrivateKey)\.generate\s*\(`), role: "kex", static: "X25519"},
			{re: regexp.MustCompile(`ed25519\.Ed25519PrivateKey\.generate\s*\(`), role: "signature", static: "Ed25519"},
			{re: regexp.MustCompile(`hashlib\.(md5|sha1|sha256|sha384|sha512)\s*\(`), role: "hash", algGroup: 1},
			{re: regexp.MustCompile(`Crypto\.Cipher\.(DES|DES3|ARC4|Blowfish)`), role: "cipher", algGroup: 1},
			{re: regexp.MustCompile(`jwt\.encode\s*\([^)]*algorithm\s*=\s*["'](RS256|RS384|RS512|ES256|ES384|ES512|EdDSA)["']`), role: "signature", algGroup: 1},
		},
	},
	{
		language:    "javascript",
		extensions:  map[string]bool{".js": true, ".ts": true, ".mjs": true, ".cjs": true, ".tsx": true, ".jsx": true},
		importHints: [][]byte{[]byte("crypto"), []byte("jsonwebtoken"), []byte("jose"), []byte("node-rsa"), []byte("crypto.subtle")},
		lineComment: "//",
		patterns: []polyglotPattern{
			{re: regexp.MustCompile(`createHash\s*\(\s*['"](md5|sha1|sha256|sha384|sha512)['"]`), role: "hash", algGroup: 1},
			{re: regexp.MustCompile(`generateKeyPair(?:Sync)?\s*\(\s*['"](rsa|ec|ed25519|x25519|dsa)['"]`), role: "signature", algGroup: 1},
			{re: regexp.MustCompile(`createCipheriv\s*\(\s*['"](des[^'"]*|rc4[^'"]*|aes-128-[^'"]*|aes-256-[^'"]*)['"]`), role: "cipher", algGroup: 1},
			{re: regexp.MustCompile(`subtle\.generateKey\s*\(\s*\{[^}]*name\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH)['"]`), role: "kex", algGroup: 1},
			{re: regexp.MustCompile(`algorithm\s*:\s*['"](RS256|RS384|RS512|ES256|ES384|ES512|PS256)['"]`), role: "signature", algGroup: 1},
		},
	},
	{
		language:    "c_cpp",
		extensions:  map[string]bool{".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true},
		importHints: [][]byte{[]byte("openssl/"), []byte("EVP_"), []byte("SSL_CTX_"), []byte("RSA_"), []byte("EC_KEY_")},
		lineComment: "//",
		patterns: []polyglotPattern{
			{re: regexp.MustCompile(`EVP_(md5|sha1|des_ecb|des_ede3|rc4)\s*\(`), role: "cipher", algGroup: 1},
			{re: regexp.MustCompile(`RSA_generate_key(?:_ex)?\s*\([^,]*,\s*(\d+)`), role: "signature", bitsGrp: 1, static: "RSA"},
			{re: regexp.MustCompile(`EVP_RSA_gen\s*\(\s*(\d+)`), role: "signature", bitsGrp: 1, static: "RSA"},
			{re: regexp.MustCompile(`EC_KEY_new_by_curve_name\s*\(\s*NID_([A-Za-z0-9_]+)`), role: "signature", algGroup: 1},
			{re: regexp.MustCompile(`SSL_CTX_set1_groups_list\s*\([^,]+,\s*"([^"]+)"`), role: "kex", algGroup: 1},
			{re: regexp.MustCompile(`SSL_CTX_set_min_proto_version\s*\([^,]+,\s*(TLS1_VERSION|TLS1_1_VERSION|SSL3_VERSION)`), role: "protocol", algGroup: 1},
		},
	},
	{
		language:    "csharp",
		extensions:  map[string]bool{".cs": true},
		importHints: [][]byte{[]byte("System.Security.Cryptography")},
		lineComment: "//",
		patterns: []polyglotPattern{
			{re: regexp.MustCompile(`\b(MD5|SHA1|TripleDES|DES|RC2)\.Create\s*\(`), role: "cipher", algGroup: 1},
			{re: regexp.MustCompile(`\bRSA\.Create\s*\(\s*(\d*)\s*\)`), role: "signature", bitsGrp: 1, static: "RSA"},
			{re: regexp.MustCompile(`\b(ECDsa|ECDiffieHellman)\.Create\s*\(`), role: "signature", algGroup: 1},
		},
	},
}

// inspectPolyglotSource runs import-gated, comment-stripped structural crypto
// API inspection across Java/Kotlin, Python, JS/TS, C/C++, and C#.
func inspectPolyglotSource(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	ext := strings.ToLower(filepath.Ext(relPath))
	var spec *langSpec
	for i := range polyglotSpecs {
		if polyglotSpecs[i].extensions[ext] {
			spec = &polyglotSpecs[i]
			break
		}
	}
	if spec == nil {
		return nil, nil
	}

	// Fast literal prefilter: require at least one crypto import/library hint.
	matchedHint := false
	for _, hint := range spec.importHints {
		if bytes.Contains(content, hint) {
			matchedHint = true
			break
		}
	}
	if !matchedHint {
		return nil, nil
	}

	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)

	lines := strings.Split(string(content), "\n")
	inBlockComment := false
	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if spec.lineComment == "//" {
			if inBlockComment {
				if end := strings.Index(trimmed, "*/"); end >= 0 {
					inBlockComment = false
					trimmed = strings.TrimSpace(trimmed[end+2:])
				} else {
					continue
				}
			}
			if strings.HasPrefix(trimmed, "/*") {
				if !strings.Contains(trimmed, "*/") {
					inBlockComment = true
				}
				continue
			}
		}
		if strings.HasPrefix(trimmed, spec.lineComment) {
			continue
		}
		// Strip trailing inline comment outside quotes when obvious.
		if ci := strings.Index(trimmed, " "+spec.lineComment); ci > 0 {
			trimmed = strings.TrimSpace(trimmed[:ci])
		}

		for _, pat := range spec.patterns {
			m := pat.re.FindStringSubmatch(trimmed)
			if m == nil {
				continue
			}
			alg := pat.static
			if pat.algGroup > 0 && pat.algGroup < len(m) {
				alg = m[pat.algGroup]
			}
			bits := 0
			if pat.bitsGrp > 0 && pat.bitsGrp < len(m) && m[pat.bitsGrp] != "" {
				bits, _ = strconv.Atoi(m[pat.bitsGrp])
			}
			role := pat.role
			if strings.EqualFold(alg, "x25519") || strings.EqualFold(alg, "ecdh") || strings.EqualFold(alg, "ECDiffieHellman") || strings.EqualFold(alg, "RSA-OAEP") {
				role = "kex"
			}
			label := alg
			if bits > 0 && !strings.Contains(label, strconv.Itoa(bits)) {
				label = alg + "-" + strconv.Itoa(bits)
			}

			a, f := makeSourceHit(relPath, lineNum, label, role, spec.language, trimmed, bits, TierSourceCode, policy)
			assets = append(assets, a)
			if f != nil {
				findings = append(findings, *f)
			}
		}
	}
	return assets, findings
}
