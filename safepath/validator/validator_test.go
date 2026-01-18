package validator

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/victoralfred/gowritter/safepath/config"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
)

func TestNew(t *testing.T) {
	// Create temp directory for testing
	baseDir, err := os.MkdirTemp("", "validator-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(baseDir)

	tests := []struct {
		name    string
		baseDir string
		cfg     *config.Config
		wantErr bool
	}{
		{
			name:    "valid with default config",
			baseDir: baseDir,
			cfg:     nil, // Should use default
			wantErr: false,
		},
		{
			name:    "valid with custom config",
			baseDir: baseDir,
			cfg:     config.StrictConfig(),
			wantErr: false,
		},
		{
			name:    "non-existent directory",
			baseDir: "/nonexistent/directory",
			cfg:     nil,
			wantErr: true,
		},
		{
			name:    "empty baseDir",
			baseDir: "",
			cfg:     nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := New(tt.baseDir, tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if v == nil {
					t.Error("New() returned nil validator")
					return
				}
				if v.baseDir == "" {
					t.Error("validator baseDir is empty")
					return
				}
				if v.config == nil {
					t.Error("validator config is nil")
					return
				}
			}
		})
	}
}

func TestValidatorValidatePath(t *testing.T) {
	// Setup test directory
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	v, err := New(baseDir, config.DefaultConfig())
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	tests := []struct {
		name        string
		path        string
		wantErr     bool
		expectedErr error
	}{
		// Valid paths
		{
			name:    "simple file",
			path:    "file.txt",
			wantErr: false,
		},
		{
			name:    "nested file",
			path:    "subdir/file.txt",
			wantErr: false,
		},
		{
			name:    "path with dots in name",
			path:    "file.v1.0.txt",
			wantErr: false,
		},

		// Invalid paths
		{
			name:        "empty path",
			path:        "",
			wantErr:     true,
			expectedErr: sperrors.ErrEmptyPath,
		},
		{
			name:        "path traversal",
			path:        "../../../etc/passwd",
			wantErr:     true,
			expectedErr: sperrors.ErrPathEscape,
		},
		{
			name:        "null byte",
			path:        "file\x00.txt",
			wantErr:     true,
			expectedErr: sperrors.ErrNullByte,
		},
		{
			name:        "URL encoded traversal",
			path:        "%2e%2e%2ffile",
			wantErr:     true,
			expectedErr: sperrors.ErrBypassAttempt,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			canonical, err := v.ValidatePath(tt.path)

			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePath() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.expectedErr != nil {
				if !errors.Is(err, tt.expectedErr) {
					t.Errorf("ValidatePath() error = %v, expected %v", err, tt.expectedErr)
				}
			}

			if !tt.wantErr && canonical == "" {
				t.Error("ValidatePath() returned empty canonical path")
			}
		})
	}
}

func TestValidatorWithStrictMode(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	// Create a symlink in the test directory
	linkPath := filepath.Join(baseDir, "testlink")
	targetPath := filepath.Join(baseDir, "file.txt")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	cfg := config.StrictConfig()
	v, err := New(baseDir, cfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	tests := []struct {
		name        string
		path        string
		wantErr     bool
		expectedErr error
	}{
		{
			name:    "regular file allowed",
			path:    "file.txt",
			wantErr: false,
		},
		{
			name:        "symlink rejected in strict mode",
			path:        "testlink",
			wantErr:     true,
			expectedErr: sperrors.ErrSymlinkEscape,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := v.ValidatePath(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePath() in strict mode error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && tt.expectedErr != nil && !errors.Is(err, tt.expectedErr) {
				t.Errorf("ValidatePath() error = %v, expected %v", err, tt.expectedErr)
			}
		})
	}
}

func TestValidatorWithExtensionFiltering(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	tests := []struct {
		name              string
		allowedExtensions []string
		deniedExtensions  []string
		testPath          string
		wantErr           bool
	}{
		{
			name:              "allowed extension",
			allowedExtensions: []string{".txt", ".pdf"},
			testPath:          "file.txt",
			wantErr:           false,
		},
		{
			name:              "denied extension",
			allowedExtensions: []string{".txt", ".pdf"},
			testPath:          "file.exe",
			wantErr:           true,
		},
		{
			name:             "blacklist blocks extension",
			deniedExtensions: []string{".exe", ".sh"},
			testPath:         "script.sh",
			wantErr:          true,
		},
		{
			name:             "blacklist allows other extensions",
			deniedExtensions: []string{".exe", ".sh"},
			testPath:         "file.txt",
			wantErr:          false,
		},
		{
			name:              "no extension with whitelist",
			allowedExtensions: []string{".txt"},
			testPath:          "file",
			wantErr:           true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.AllowedExtensions = tt.allowedExtensions
			cfg.DeniedExtensions = tt.deniedExtensions

			v, err := New(baseDir, cfg)
			if err != nil {
				t.Fatalf("Failed to create validator: %v", err)
			}

			_, err = v.ValidatePath(tt.testPath)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePath() with extension filtering error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidatorWithCaching(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	cfg := config.DefaultConfig()
	cfg.CacheCanonicalization = true
	cfg.CacheSize = 10

	v, err := New(baseDir, cfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	// First validation (cache miss)
	path := "file.txt"
	canonical1, err := v.ValidatePath(path)
	if err != nil {
		t.Fatalf("ValidatePath() failed: %v", err)
	}

	// Second validation (cache hit)
	canonical2, err := v.ValidatePath(path)
	if err != nil {
		t.Fatalf("ValidatePath() failed on second call: %v", err)
	}

	if canonical1 != canonical2 {
		t.Errorf("Cached result differs: %q != %q", canonical1, canonical2)
	}

	// Check cache stats
	stats := v.CacheStats()
	if stats == nil {
		t.Fatal("CacheStats() returned nil")
	}

	if stats.Hits != 1 {
		t.Errorf("Cache hits = %d, want 1", stats.Hits)
	}
}

func TestValidatorClearCache(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	cfg := config.DefaultConfig()
	cfg.CacheCanonicalization = true

	v, err := New(baseDir, cfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	// Add entry to cache
	_, _ = v.ValidatePath("file.txt")

	// Check cache has entries
	stats := v.CacheStats()
	if stats.Total == 0 {
		t.Error("Cache should have entries")
	}

	// Clear cache
	v.ClearCache()

	// Check cache is empty
	stats = v.CacheStats()
	if stats.Total != 0 {
		t.Errorf("Cache total after clear = %d, want 0", stats.Total)
	}
}

func TestValidatorBaseDir(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	v, err := New(baseDir, nil)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	got := v.BaseDir()
	if got == "" {
		t.Error("BaseDir() returned empty string")
	}

	// BaseDir should be absolute and clean
	if !filepath.IsAbs(got) {
		t.Error("BaseDir() is not absolute")
	}
}

func TestValidatorConfig(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	originalCfg := config.StrictConfig()
	v, err := New(baseDir, originalCfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	// Get config copy
	gotCfg := v.Config()
	if gotCfg == nil {
		t.Fatal("Config() returned nil")
	}

	// Modify the copy
	gotCfg.StrictMode = false

	// Original validator config should be unchanged
	if !v.config.StrictMode {
		t.Error("Modifying returned config affected validator's config")
	}
}

func TestValidatorIsWithinBase(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	v, err := New(baseDir, nil)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	tests := []struct {
		name string
		path string
		want bool
	}{
		{"relative within", "file.txt", true},
		{"nested within", "subdir/file.txt", true},
		{"escape attempt", "../../etc/passwd", false},
		{"absolute outside", "/etc/passwd", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const osWindows = "windows"
			// Skip Unix absolute path tests on Windows
			if runtime.GOOS == osWindows && tt.name == "absolute outside" {
				t.Skip("Unix absolute paths are not absolute on Windows")
			}

			got := v.IsWithinBase(tt.path)
			if got != tt.want {
				t.Errorf("IsWithinBase(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestValidatorMustValidatePath(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	v, err := New(baseDir, nil)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	// Test with valid path (should not panic)
	canonical := v.MustValidatePath("file.txt")
	if canonical == "" {
		t.Error("MustValidatePath() returned empty string")
	}

	// Test with invalid path (should panic)
	defer func() {
		if r := recover(); r == nil {
			t.Error("MustValidatePath() did not panic on invalid path")
		}
	}()
	v.MustValidatePath("../../../etc/passwd")
}

func TestValidatorRelativeToBase(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	v, err := New(baseDir, nil)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	// First validate a path
	canonical, err := v.ValidatePath("subdir/file.txt")
	if err != nil {
		t.Fatalf("ValidatePath() failed: %v", err)
	}

	// Get relative path
	rel, err := v.RelativeToBase(canonical)
	if err != nil {
		t.Fatalf("RelativeToBase() failed: %v", err)
	}

	expected := filepath.Join("subdir", "file.txt")
	if rel != expected {
		t.Errorf("RelativeToBase() = %q, want %q", rel, expected)
	}
}

func TestValidatorValidateAndJoin(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	v, err := New(baseDir, nil)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	tests := []struct {
		name    string
		elem    []string
		wantErr bool
	}{
		{
			name:    "simple join",
			elem:    []string{"subdir", "file.txt"},
			wantErr: false,
		},
		{
			name:    "join with escape attempt",
			elem:    []string{"subdir", "..", "..", "..", "etc", "passwd"},
			wantErr: true,
		},
		{
			name:    "join with no elements (baseDir itself)",
			elem:    []string{},
			wantErr: false,
		},
		{
			name:    "join with single dot",
			elem:    []string{"."},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := v.ValidateAndJoin(tt.elem...)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAndJoin() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidatorWithSymlinkResolution(t *testing.T) {
	baseDir, cleanup := setupValidatorTest(t)
	defer cleanup()

	// Create symlink
	targetPath := filepath.Join(baseDir, "target.txt")
	linkPath := filepath.Join(baseDir, "link.txt")
	if err := os.WriteFile(targetPath, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create target file: %v", err)
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.AllowSymlinks = true
	cfg.FollowSymlinks = true

	v, err := New(baseDir, cfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	// Validate with resolution
	resolved, err := v.ValidatePathWithSymlinkResolution("link.txt")
	if err != nil {
		t.Fatalf("ValidatePathWithSymlinkResolution() failed: %v", err)
	}

	if resolved == "" {
		t.Error("ValidatePathWithSymlinkResolution() returned empty path")
	}

	// Resolved path should be the target
	if resolved != targetPath {
		t.Errorf("Resolved path = %q, want %q", resolved, targetPath)
	}
}

// Helper function to setup test directory.
func setupValidatorTest(t *testing.T) (string, func()) {
	t.Helper()

	baseDir, err := os.MkdirTemp("", "validator-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}

	// Create test files and directories
	subdir := filepath.Join(baseDir, "subdir")
	if err := os.MkdirAll(subdir, 0750); err != nil {
		t.Fatalf("Failed to create subdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "file.txt"), []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subdir, "file.txt"), []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create file: %v", err)
	}

	cleanup := func() {
		os.RemoveAll(baseDir)
	}

	return baseDir, cleanup
}

// Benchmark tests.
func BenchmarkValidatorValidatePath(b *testing.B) {
	baseDir, err := os.MkdirTemp("", "bench-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(baseDir)

	v, err := New(baseDir, config.DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = v.ValidatePath("test/path/file.txt")
	}
}

func BenchmarkValidatorWithCache(b *testing.B) {
	baseDir, err := os.MkdirTemp("", "bench-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(baseDir)

	cfg := config.DefaultConfig()
	cfg.CacheCanonicalization = true
	cfg.CacheSize = 1000

	v, err := New(baseDir, cfg)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = v.ValidatePath("test/path/file.txt")
	}
}

func BenchmarkValidatorWithoutCache(b *testing.B) {
	baseDir, err := os.MkdirTemp("", "bench-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(baseDir)

	cfg := config.DefaultConfig()
	cfg.CacheCanonicalization = false

	v, err := New(baseDir, cfg)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = v.ValidatePath("test/path/file.txt")
	}
}
