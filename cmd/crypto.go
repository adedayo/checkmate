package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	gitutils "github.com/adedayo/checkmate/pkg/core/git"
	crypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
	"github.com/spf13/cobra"
)

var (
	cryptoFormat          string
	cryptoPolicy          string
	cryptoMinSeverity     string
	cryptoFailOnFindings  bool
	cryptoExcludeTests    bool
	cryptoNoIgnore        bool
	cryptoWaiverFile      string
	cryptoGitToken        string
	cryptoGitTokenEnv     string
	cryptoSSHKey          string
	cryptoGitDepth        int
	cryptoInsecureSkipTLS bool
)

var cryptoCmd = &cobra.Command{
	Use:   "crypto",
	Short: "Inventory codebase cryptography (CBOM) and audit Post-Quantum Cryptography (PQC) readiness",
	Long: `Discover cryptographic artifacts, library dependencies, TLS/IaC configurations,
and source code cryptographic primitives across local directories or Git
repositories. Emits CycloneDX 1.6 CBOM, SARIF 2.1.0, JSON, text, or AI-agent
reports evaluated against NIST IR 8547, CNSA 2.0, or NCSC UK policies.`,
}

var cryptoScanCmd = &cobra.Command{
	Use:   "scan [path|git-url...]",
	Short: "Scan codebases for non-PQC cryptography and generate a CycloneDX 1.6 CBOM",
	Example: `  # Scan current directory and emit CycloneDX 1.6 CBOM
  checkmate crypto scan --format cbom . > cbom.json

  # Audit against CNSA 2.0 and fail CI on high/critical findings
  checkmate crypto scan --policy cnsa-2.0 --min-severity high --fail-on-findings .

  # Export SARIF 2.1.0 for GitHub Code Scanning
  checkmate crypto scan --format sarif . > crypto.sarif`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		code := runCryptoScan(cmd.Context(), args, os.Stdout, os.Stderr)
		if code != 0 {
			os.Exit(code)
		}
	},
}

func runCryptoScan(ctx context.Context, targets []string, stdout, stderr io.Writer) int {
	policy, err := crypto.ParsePolicyProfile(cryptoPolicy)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	minSev, err := crypto.ParseSeverity(cryptoMinSeverity)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	var (
		gitAuth      *gitutils.GitAuth
		authResolver gitutils.AuthResolver
	)
	token := strings.TrimSpace(cryptoGitToken)
	if token == "" && strings.TrimSpace(cryptoGitTokenEnv) != "" {
		token = strings.TrimSpace(os.Getenv(strings.TrimSpace(cryptoGitTokenEnv)))
	}
	if token != "" {
		gitAuth = &gitutils.GitAuth{User: "git", Credential: token}
	}
	if strings.TrimSpace(cryptoSSHKey) != "" {
		authResolver = &gitutils.ChainedAuthResolver{
			ExplicitAuth: gitAuth,
			ExplicitSSH:  &gitutils.SSHAuthConfig{PrivateKeyPath: strings.TrimSpace(cryptoSSHKey)},
		}
	}

	res, err := crypto.ScanPaths(ctx, targets, crypto.ScanOptions{
		PolicyProfile:    policy,
		ExcludeTestFiles: cryptoExcludeTests,
		NoIgnore:         cryptoNoIgnore,
		WaiverFile:       cryptoWaiverFile,
		GitAuth:          gitAuth,
		AuthResolver:     authResolver,
		CloneDepth:       cryptoGitDepth,
		InsecureSkipTLS:  cryptoInsecureSkipTLS,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error scanning cryptography: %v\n", err)
		return 2
	}

	// Filter findings below --min-severity when requested.
	if crypto.SeverityRank(minSev) > crypto.SeverityRank(crypto.SeverityInfo) {
		filtered := make([]crypto.CryptoFinding, 0, len(res.Findings))
		for _, f := range res.Findings {
			if crypto.SeverityRank(f.Severity) >= crypto.SeverityRank(minSev) {
				filtered = append(filtered, f)
			}
		}
		res.Findings = filtered
		res.Canonicalize()
	}

	switch strings.ToLower(strings.TrimSpace(cryptoFormat)) {
	case "", "text":
		if err := crypto.RenderText(stdout, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error rendering text output: %v\n", err)
			return 2
		}
	case "cbom", "cyclonedx":
		data, err := crypto.MarshalCBOM(res, appVersion)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error encoding CBOM: %v\n", err)
			return 2
		}
		_, _ = fmt.Fprintf(stdout, "%s\n", data)
	case "sarif":
		if err := crypto.RenderSARIF(stdout, res, appVersion); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error encoding SARIF: %v\n", err)
			return 2
		}
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error encoding JSON: %v\n", err)
			return 2
		}
	case "agent":
		if err := crypto.RenderAgent(stdout, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error encoding agent output: %v\n", err)
			return 2
		}
	default:
		_, _ = fmt.Fprintf(stderr, "Error: unsupported format %q (expected text, json, cbom, sarif, or agent)\n", cryptoFormat)
		return 2
	}

	if cryptoFailOnFindings && res.Summary.ActiveFindings > 0 {
		return 1
	}
	return 0
}

func init() {
	cryptoScanCmd.Flags().StringVar(&cryptoFormat, "format", "text", "Output format: text, json, cbom, sarif, or agent")
	cryptoScanCmd.Flags().StringVar(&cryptoPolicy, "policy", string(crypto.PolicyNISTIR8547), "PQC policy profile: nist-ir-8547, cnsa-2.0, or ncsc-uk")
	cryptoScanCmd.Flags().StringVar(&cryptoMinSeverity, "min-severity", "info", "Minimum severity to report or block on: info, low, medium, high, critical")
	cryptoScanCmd.Flags().BoolVar(&cryptoFailOnFindings, "fail-on-findings", false, "Exit 1 when unwaived findings at or above --min-severity are detected")
	cryptoScanCmd.Flags().BoolVar(&cryptoExcludeTests, "exclude-tests", false, "Skip test files during scanning")
	cryptoScanCmd.Flags().BoolVar(&cryptoNoIgnore, "no-ignore", false, "Disable .gitignore filtering on directory scans")
	cryptoScanCmd.Flags().StringVar(&cryptoWaiverFile, "waivers", "", "Path to governed time-boxed PQC migration waiver YAML file")
	cryptoScanCmd.Flags().StringVar(&cryptoGitToken, "git-token", "", "Personal access token for cloning private HTTPS git repositories")
	cryptoScanCmd.Flags().StringVar(&cryptoGitTokenEnv, "git-token-env", "", "Environment variable name containing a git HTTPS access token")
	cryptoScanCmd.Flags().StringVar(&cryptoSSHKey, "ssh-key", "", "Path to SSH private key file for cloning SSH git repositories")
	cryptoScanCmd.Flags().IntVar(&cryptoGitDepth, "git-depth", 1, "Git clone depth (default 1)")
	cryptoScanCmd.Flags().BoolVar(&cryptoInsecureSkipTLS, "insecure-skip-tls", false, "Opt-in to skip TLS certificate verification when cloning git repositories")

	cryptoCmd.AddCommand(cryptoScanCmd)
	rootCmd.AddCommand(cryptoCmd)
}
