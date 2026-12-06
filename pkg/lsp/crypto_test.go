package lsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLSPScanDocumentEmitsPQCDiagnosticsWhenEnabled(t *testing.T) {
	srv := NewServer(ServerOptions{
		DisableWorkspaceScan: true,
		EnableCryptoAudit:    true,
		CryptoPolicy:         "nist-ir-8547",
	})

	goSrc := `package main
import "crypto/md5"
func h() { _ = md5.New() }
`
	diags := srv.scanDocument(context.Background(), "/tmp/example.go", goSrc)
	require.NotEmpty(t, diags)

	foundCrypto := false
	for _, d := range diags {
		if d.Code == "PQC-BROKEN-001" {
			foundCrypto = true
			assert.Equal(t, SeverityError, d.Severity)
			assert.Contains(t, d.Message, "MD5")
		}
	}
	assert.True(t, foundCrypto, "expected PQC-BROKEN-001 diagnostic from LSP")
}
