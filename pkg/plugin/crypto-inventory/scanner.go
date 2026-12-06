package cryptoinventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gitutils "github.com/adedayo/checkmate/pkg/core/git"
	"github.com/adedayo/checkmate/pkg/core/util"
)

const maxCryptoScanFileBytes = 2 * 1024 * 1024 // 2 MiB per file cap

// ScanOptions configures a CheckMate codebase crypto inventory scan.
type ScanOptions struct {
	PolicyProfile    PolicyProfile
	ExcludeTestFiles bool
	NoIgnore         bool
	Waivers          []Waiver
	WaiverFile       string
	Workers          int
	GitAuth          *gitutils.GitAuth
	AuthResolver     gitutils.AuthResolver
	CloneDepth       int
	InsecureSkipTLS  bool
	Now              func() time.Time
}

// ScanBytes inspects a single virtual file buffer across Tiers 1, 2, and 3
// without touching disk (used by LSP, stdin, and unit tests).
func ScanBytes(relPath string, content []byte, policy PolicyProfile) ([]CryptoAsset, []CryptoFinding) {
	if policy == "" {
		policy = PolicyNISTIR8547
	}
	relPath = filepath.ToSlash(relPath)

	var (
		assets   []CryptoAsset
		findings []CryptoFinding
	)

	// Tier 1: Cryptographic artifacts (certs, keys, keystores)
	a1, f1 := inspectArtifact(relPath, content, policy)
	assets = append(assets, a1...)
	findings = append(findings, f1...)

	// Tier 2: Dependency manifests, Dockerfiles, TLS & Cloud IaC configs
	a2, f2 := inspectDependencyManifest(relPath, content, policy)
	assets = append(assets, a2...)
	findings = append(findings, f2...)

	a3, f3 := inspectConfigFile(relPath, content, policy)
	assets = append(assets, a3...)
	findings = append(findings, f3...)

	// Tier 3: Prefiltered AST (Go) and polyglot source analyzers
	if strings.EqualFold(filepath.Ext(relPath), ".go") {
		a4, f4 := inspectGoSource(relPath, content, policy)
		assets = append(assets, a4...)
		findings = append(findings, f4...)
	} else {
		a4, f4 := inspectPolyglotSource(relPath, content, policy)
		assets = append(assets, a4...)
		findings = append(findings, f4...)
	}

	return assets, findings
}

// ScanPaths scans one or more local paths or Git repository URLs in parallel
// and returns a canonically sorted ScanResult.
func ScanPaths(ctx context.Context, paths []string, opts ScanOptions) (*ScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	policy := opts.PolicyProfile
	if policy == "" {
		policy = PolicyNISTIR8547
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	waivers := append([]Waiver(nil), opts.Waivers...)
	if opts.WaiverFile != "" {
		loaded, err := LoadWaiverFile(opts.WaiverFile)
		if err != nil {
			return nil, err
		}
		waivers = append(waivers, loaded...)
	}

	// Acquire any remote git URLs into temporary directories.
	var (
		scanRoots []scanRoot
		cleanups  []func()
	)
	defer func() {
		for _, fn := range cleanups {
			fn()
		}
	}()

	for _, raw := range paths {
		if isGitURL(raw) {
			tmpDir, err := os.MkdirTemp("", "checkmate-crypto-*")
			if err != nil {
				return nil, fmt.Errorf("create temp clone dir: %w", err)
			}
			cleanups = append(cleanups, func() { _ = os.RemoveAll(tmpDir) })

			depth := opts.CloneDepth
			if depth <= 0 {
				depth = 1
			}
			resolver := opts.AuthResolver
			if resolver == nil && opts.GitAuth != nil {
				resolver = &gitutils.ChainedAuthResolver{ExplicitAuth: opts.GitAuth}
			}
			cloneOpts := &gitutils.GitCloneOptions{
				BaseDir:         tmpDir,
				Depth:           depth,
				AuthResolver:    resolver,
				InsecureSkipTLS: opts.InsecureSkipTLS,
			}
			if opts.GitAuth != nil {
				cloneOpts.Auth = opts.GitAuth
			}
			detail, err := gitutils.Clone(ctx, raw, cloneOpts)
			if err != nil {
				return nil, fmt.Errorf("clone %s: %w", raw, err)
			}
			scanRoots = append(scanRoots, scanRoot{dir: detail.Location, label: raw})
		} else {
			abs, err := filepath.Abs(raw)
			if err != nil {
				return nil, fmt.Errorf("resolve path %s: %w", raw, err)
			}
			scanRoots = append(scanRoots, scanRoot{dir: abs, label: raw})
		}
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 2 {
			workers = 2
		}
	}

	type fileTask struct {
		absPath string
		relPath string
	}

	rootDirs := make([]string, len(scanRoots))
	for i, root := range scanRoots {
		if _, err := os.Stat(root.dir); err != nil {
			return nil, fmt.Errorf("stat %s: %w", root.label, err)
		}
		rootDirs[i] = root.dir
	}

	var (
		walkErrMu sync.Mutex
		walkErr   error
	)
	filesCh, _ := util.WalkFiles(ctx, rootDirs, util.WalkOptions{
		PruneDirs: func(_ string, name string) bool {
			return shouldSkipDir(name)
		},
		RespectGitIgnore: !opts.NoIgnore,
		OnRootError: func(_ string, err error) {
			walkErrMu.Lock()
			if walkErr == nil {
				walkErr = err
			}
			walkErrMu.Unlock()
		},
	})

	var tasks []fileTask
	for item := range filesCh {
		rootDir := rootDirs[item.RepositoryIndex]
		rel := item.File
		if info, err := os.Stat(rootDir); err == nil && info.IsDir() {
			if r, err := filepath.Rel(rootDir, item.File); err == nil {
				rel = r
			}
		} else {
			rel = filepath.Base(item.File)
		}
		rel = filepath.ToSlash(rel)
		if opts.ExcludeTestFiles && isTestPath(rel) {
			continue
		}
		if !isCandidateFile(rel) {
			continue
		}
		tasks = append(tasks, fileTask{absPath: item.File, relPath: rel})
	}
	if walkErr != nil {
		return nil, walkErr
	}

	var (
		mu           sync.Mutex
		allAssets    []CryptoAsset
		allFindings  []CryptoFinding
		filesScanned atomic.Int64
	)

	jobs := make(chan fileTask)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range jobs {
				if ctx.Err() != nil {
					continue
				}
				info, err := os.Stat(task.absPath)
				if err != nil || info.Size() > maxCryptoScanFileBytes {
					continue
				}
				data, err := os.ReadFile(task.absPath)
				if err != nil {
					continue
				}
				filesScanned.Add(1)
				a, f := ScanBytes(task.relPath, data, policy)
				if len(a) > 0 || len(f) > 0 {
					mu.Lock()
					allAssets = append(allAssets, a...)
					allFindings = append(allFindings, f...)
					mu.Unlock()
				}
			}
		}()
	}

	for _, t := range tasks {
		select {
		case jobs <- t:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return nil, ctx.Err()
		}
	}
	close(jobs)
	wg.Wait()

	now := nowFn()
	expiredWaivers := ApplyWaivers(allFindings, waivers, now)

	res := &ScanResult{
		Target:        strings.Join(paths, ","),
		PolicyProfile: policy,
		ScannedAt:     now,
		Assets:        allAssets,
		Findings:      allFindings,
		Summary: Summary{
			FilesScanned:       int(filesScanned.Load()),
			ExpiredWaiverCount: expiredWaivers,
		},
	}
	res.Canonicalize()
	return res, nil
}

type scanRoot struct {
	dir   string
	label string
}

func isGitURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "git@")
}

func shouldSkipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", "target", ".terraform":
		return true
	default:
		return false
	}
}

func isTestPath(rel string) bool {
	lower := strings.ToLower(rel)
	return strings.HasSuffix(lower, "_test.go") ||
		strings.Contains(lower, "/testdata/") ||
		strings.Contains(lower, "/test/") ||
		strings.Contains(lower, "/tests/") ||
		strings.Contains(lower, "__tests__") ||
		strings.HasSuffix(lower, ".spec.ts") ||
		strings.HasSuffix(lower, ".test.ts") ||
		strings.HasSuffix(lower, ".test.js")
}

func isCandidateFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "go.mod", "package.json", "requirements.txt", "pyproject.toml",
		"cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
		"dockerfile", "authorized_keys", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return true
	}
	if strings.HasPrefix(base, "dockerfile.") || strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "httpd") {
		return true
	}
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".jks", ".keystore", ".bks",
		".conf", ".tf", ".tfvars", ".yaml", ".yml",
		".go", ".java", ".kt", ".scala", ".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx",
		".c", ".h", ".cc", ".cpp", ".hpp", ".cs":
		return true
	default:
		return false
	}
}
