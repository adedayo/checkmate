package sdk

import (
	"context"

	gitutils "github.com/adedayo/checkmate/pkg/core/git"
	crypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
)

// CryptoOptions configures CheckMate's embeddable codebase cryptographic
// inventory and PQC readiness scanner.
type CryptoOptions struct {
	PolicyProfile    string
	ExcludeTestFiles bool
	NoIgnore         bool
	WaiverFile       string
	Waivers          []crypto.Waiver
	GitAuth          *gitutils.GitAuth
	AuthResolver     gitutils.AuthResolver
	GitDepth         int
	InsecureSkipTLS  bool
	ToolVersion      string
}

// CryptoScanner is the public Go SDK entry point for codebase PQC readiness
// auditing and CycloneDX 1.6 CBOM generation.
type CryptoScanner struct {
	opts CryptoOptions
}

// NewCryptoScanner constructs a reusable CryptoScanner.
func NewCryptoScanner(opts CryptoOptions) *CryptoScanner {
	return &CryptoScanner{opts: opts}
}

// ScanPath scans one or more local filesystem paths or Git repository URLs and
// returns a canonically ordered cryptographic inventory and PQC findings report.
func (s *CryptoScanner) ScanPath(ctx context.Context, paths ...string) (*crypto.ScanResult, error) {
	policy, err := crypto.ParsePolicyProfile(s.opts.PolicyProfile)
	if err != nil {
		return nil, err
	}
	return crypto.ScanPaths(ctx, paths, crypto.ScanOptions{
		PolicyProfile:    policy,
		ExcludeTestFiles: s.opts.ExcludeTestFiles,
		NoIgnore:         s.opts.NoIgnore,
		WaiverFile:       s.opts.WaiverFile,
		Waivers:          s.opts.Waivers,
		GitAuth:          s.opts.GitAuth,
		AuthResolver:     s.opts.AuthResolver,
		CloneDepth:       s.opts.GitDepth,
		InsecureSkipTLS:  s.opts.InsecureSkipTLS,
	})
}

// ScanBytes inspects an in-memory file buffer for cryptographic assets and PQC
// findings without writing to disk.
func (s *CryptoScanner) ScanBytes(path string, content []byte) ([]crypto.CryptoAsset, []crypto.CryptoFinding, error) {
	policy, err := crypto.ParsePolicyProfile(s.opts.PolicyProfile)
	if err != nil {
		return nil, nil, err
	}
	assets, findings := crypto.ScanBytes(path, content, policy)
	return assets, findings, nil
}

// ExportCBOM converts a ScanResult into a CycloneDX 1.6 CBOM document.
func (s *CryptoScanner) ExportCBOM(res *crypto.ScanResult) crypto.CBOMDocument {
	return crypto.BuildCBOM(res, s.opts.ToolVersion)
}

// MarshalCBOM renders a ScanResult as indented CycloneDX 1.6 CBOM JSON.
func (s *CryptoScanner) MarshalCBOM(res *crypto.ScanResult) ([]byte, error) {
	return crypto.MarshalCBOM(res, s.opts.ToolVersion)
}
