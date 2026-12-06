package cryptoinventory_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTier1ArtifactsCertsKeysAndNoRawSecretLeak(t *testing.T) {
	// 1. Self-signed ECDSA P-256 cert with 450-day lifetime
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(450 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	assets, findings := crypto.ScanBytes("certs/server.pem", certPEM, crypto.PolicyNISTIR8547)
	require.Len(t, assets, 1)
	assert.Equal(t, "ECDSA-256", assets[0].Name)
	assert.Equal(t, crypto.StatusQuantumVulnerableSig, assets[0].QuantumStatus)

	ruleIDs := map[string]bool{}
	for _, f := range findings {
		ruleIDs[f.RuleID] = true
	}
	assert.True(t, ruleIDs["PQC-SIG-002"], "expected classical ECDSA cert finding")
	assert.True(t, ruleIDs["PQC-AGILITY-001"], "expected long-lived cert agility finding")

	// 2. RSA-1024 private key PEM must flag undersized key and NEVER leak raw key bytes
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	kAssets, kFindings := crypto.ScanBytes("keys/legacy.key", keyPEM, crypto.PolicyNISTIR8547)
	require.Len(t, kAssets, 1)
	assert.Equal(t, "RSA-1024", kAssets[0].Name)
	assert.Equal(t, crypto.StatusClassicallyBroken, kAssets[0].QuantumStatus)
	require.NotEmpty(t, kFindings)
	assert.Equal(t, "PQC-BROKEN-002", kFindings[0].RuleID)

	rawJSON, _ := json.Marshal(kFindings)
	assert.NotContains(t, string(rawJSON), "BEGIN RSA PRIVATE KEY")
	assert.NotContains(t, string(rawJSON), string(keyPEM[:40]))

	// 3. Binary keystore (.p12)
	ksAssets, ksFindings := crypto.ScanBytes("secrets/app.p12", []byte("binary-keystore"), crypto.PolicyNISTIR8547)
	require.Len(t, ksAssets, 1)
	require.Len(t, ksFindings, 1)
	assert.Equal(t, "PQC-ART-002", ksFindings[0].RuleID)
}

func TestTier2DependenciesAndConfigs(t *testing.T) {
	// Legacy go.mod
	_, goModFindings := crypto.ScanBytes("go.mod", []byte("module example.com/app\n\ngo 1.22.5\n"), crypto.PolicyNISTIR8547)
	require.Len(t, goModFindings, 1)
	assert.Equal(t, "PQC-DEP-005", goModFindings[0].RuleID)

	// Modern go.mod with Go 1.26
	modAssets, modFindings := crypto.ScanBytes("go.mod", []byte("module example.com/app\n\ngo 1.26.1\n"), crypto.PolicyNISTIR8547)
	require.Len(t, modAssets, 1)
	assert.Equal(t, crypto.StatusPQCHybrid, modAssets[0].QuantumStatus)
	assert.Empty(t, modFindings)

	// Nginx pinning TLSv1.2 + classical X25519
	nginx := `
server {
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve X25519:prime256v1;
}
`
	_, nginxFindings := crypto.ScanBytes("deploy/nginx.conf", []byte(nginx), crypto.PolicyNISTIR8547)
	rules := map[string]bool{}
	for _, f := range nginxFindings {
		rules[f.RuleID] = true
	}
	assert.True(t, rules["PQC-CFG-003"], "expected TLSv1.2-only finding")
	assert.True(t, rules["PQC-CFG-001"], "expected hardcoded classical curve finding")

	// Terraform KMS RSA_2048 + legacy ALB SSL policy
	tf := `
resource "aws_kms_key" "legacy" {
  customer_master_key_spec = "RSA_2048"
}
resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
`
	_, tfFindings := crypto.ScanBytes("infra/main.tf", []byte(tf), crypto.PolicyNISTIR8547)
	tfRules := map[string]bool{}
	for _, f := range tfFindings {
		tfRules[f.RuleID] = true
	}
	assert.True(t, tfRules["PQC-HNDL-001"], "expected RSA KMS finding")
	assert.True(t, tfRules["PQC-CFG-004"], "expected legacy ALB ssl_policy finding")
}

func TestTier3GoASTAndPolyglotIgnoreComments(t *testing.T) {
	goCode := `package demo

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
)

// Comments mentioning MD5, RSA, DES, RC4 must never trigger findings.
func demo() {
	_ = md5.New()
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	_ = sha256.Sum256([]byte("hi"))
	_ = &tls.Config{
		MinVersion: tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
}
`
	_, nistFindings := crypto.ScanBytes("pkg/demo.go", []byte(goCode), crypto.PolicyNISTIR8547)
	rules := map[string]bool{}
	for _, f := range nistFindings {
		rules[f.RuleID] = true
	}
	assert.True(t, rules["PQC-BROKEN-001"], "expected MD5 finding")
	assert.True(t, rules["PQC-BROKEN-002"], "expected RSA-1024 finding")
	assert.True(t, rules["PQC-SRC-001"], "expected TLS 1.0 finding")
	assert.True(t, rules["PQC-SRC-003"], "expected classical CurvePreferences finding")
	assert.False(t, rules["PQC-SYM-002"], "SHA-256 should be allowed under NIST IR 8547")

	// Under CNSA 2.0, SHA-256 is flagged as symmetric_quantum_weak.
	_, cnsaFindings := crypto.ScanBytes("pkg/demo.go", []byte(goCode), crypto.PolicyCNSA20)
	cnsaRules := map[string]bool{}
	for _, f := range cnsaFindings {
		cnsaRules[f.RuleID] = true
	}
	assert.True(t, cnsaRules["PQC-SYM-002"], "SHA-256 must be flagged under CNSA 2.0")

	// Comment-only Go file produces zero findings
	_, commentOnly := crypto.ScanBytes("pkg/docs.go", []byte("package docs\n// RSA MD5 DES SHA1\nfunc f() {}\n"), crypto.PolicyNISTIR8547)
	assert.Empty(t, commentOnly)

	// Java JCA DES/ECB
	javaCode := `import javax.crypto.Cipher;
class App {
  // Cipher.getInstance("RC4") in comment must be ignored
  void run() throws Exception { Cipher.getInstance("DES/ECB/PKCS5Padding"); }
}`
	_, javaFindings := crypto.ScanBytes("src/App.java", []byte(javaCode), crypto.PolicyNISTIR8547)
	require.Len(t, javaFindings, 1)
	assert.Equal(t, "PQC-BROKEN-001", javaFindings[0].RuleID)

	// Python hashlib.md5 + rsa
	pyCode := "import hashlib\n# hashlib.sha1() ignored\nhashlib.md5(b'x')\n"
	_, pyFindings := crypto.ScanBytes("app.py", []byte(pyCode), crypto.PolicyNISTIR8547)
	require.Len(t, pyFindings, 1)
	assert.Equal(t, "PQC-BROKEN-001", pyFindings[0].RuleID)
}

func TestScanPathsWaiversCBOMAndSARIF(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "nginx.conf"),
		[]byte("ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module example.com/test\n\ngo 1.23.0\n"), 0644))

	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	waivers := []crypto.Waiver{
		{
			ID:            "W-ACTIVE",
			RuleID:        "PQC-DEP-005",
			Justification: "Scheduled Go 1.26 upgrade in Q1 2027",
			ExpiresAt:     "2027-03-31",
		},
		{
			ID:            "W-EXPIRED",
			RuleID:        "PQC-CFG-001",
			Justification: "Old expired waiver",
			ExpiresAt:     "2026-01-01",
		},
	}

	res, err := crypto.ScanPaths(context.Background(), []string{dir}, crypto.ScanOptions{
		PolicyProfile: crypto.PolicyNISTIR8547,
		Waivers:       waivers,
		Now:           func() time.Time { return now },
	})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Summary.WaivedFindings)
	assert.Equal(t, 1, res.Summary.ExpiredWaiverCount)
	assert.GreaterOrEqual(t, res.Summary.ActiveFindings, 2)

	// Verify CycloneDX 1.6 CBOM
	cbomBytes, err := crypto.MarshalCBOM(res, "1.6.0-test")
	require.NoError(t, err)
	var doc crypto.CBOMDocument
	require.NoError(t, json.Unmarshal(cbomBytes, &doc))
	assert.Equal(t, "CycloneDX", doc.BOMFormat)
	assert.Equal(t, "1.6", doc.SpecVersion)
	assert.Equal(t, len(res.Assets), len(doc.Components))

	// Verify SARIF 2.1.0 excludes waived finding
	var sarifBuf bytes.Buffer
	require.NoError(t, crypto.RenderSARIF(&sarifBuf, res, "1.6.0-test"))
	assert.Contains(t, sarifBuf.String(), `"version": "2.1.0"`)
	assert.False(t, strings.Contains(sarifBuf.String(), `"PQC-DEP-005"`), "waived finding should be omitted from active SARIF results")
}
