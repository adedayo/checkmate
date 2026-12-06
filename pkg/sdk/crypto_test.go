package sdk_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	crypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
	"github.com/adedayo/checkmate/pkg/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCryptoScannerSDKAndCBOM(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.go"), []byte(`package main
import "crypto/tls"
func cfg() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
}
`), 0644))

	scanner := sdk.NewCryptoScanner(sdk.CryptoOptions{
		PolicyProfile: "nist-ir-8547",
		ToolVersion:   "test",
	})
	res, err := scanner.ScanPath(context.Background(), dir)
	require.NoError(t, err)
	require.NotEmpty(t, res.Findings)
	assert.Equal(t, "PQC-SRC-003", res.Findings[0].RuleID)

	cbomJSON, err := scanner.MarshalCBOM(res)
	require.NoError(t, err)
	var doc crypto.CBOMDocument
	require.NoError(t, json.Unmarshal(cbomJSON, &doc))
	assert.Equal(t, "CycloneDX", doc.BOMFormat)
	assert.Equal(t, "1.6", doc.SpecVersion)
}
