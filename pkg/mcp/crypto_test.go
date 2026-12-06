package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMCPCryptoScanTool(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "nginx.conf"),
		[]byte("ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\n"), 0644))

	srv := NewServer(nil, "test")
	defer srv.Close()

	args, _ := json.Marshal(map[string]any{
		"paths":       []string{dir},
		"policy":      "nist-ir-8547",
		"includeCBOM": true,
	})
	res, rpcErr := srv.callTool(context.Background(), "checkmate_crypto_scan", args, nil)
	require.Nil(t, rpcErr)
	require.NotNil(t, res)
	assert.False(t, res.IsError)

	m, ok := res.StructuredContent.(map[string]any)
	require.True(t, ok)
	assert.NotNil(t, m["cbom"])
	assert.NotNil(t, m["findings"])
}
