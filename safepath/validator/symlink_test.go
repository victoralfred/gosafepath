package validator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	sperrors "github.com/victoralfred/gowritter/safepath/errors"
)

const testFileName = "file.txt"

// setupSymlinkTest creates a test directory structure with symlinks.
// Returns the base directory and cleanup function.
func setupSymlinkTest(t *testing.T) (string, func()) {
	t.Helper()

	// Create temp base directory
	baseDir, err := os.MkdirTemp("", "symlink-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}

	cleanup := func() {
		os.RemoveAll(baseDir)
	}

	// Create directory structure
	// baseDir/
	//   safe/
	//     file.txt
	//   outside/  (this simulates outside the jail)
	//     secret.txt

	safeDir := filepath.Join(baseDir, "safe")
	if err := os.MkdirAll(safeDir, 0750); err != nil {
		cleanup()
		t.Fatalf("Failed to create safe dir: %v", err)
	}

	outsideDir := filepath.Join(baseDir, "outside")
	if err := os.MkdirAll(outsideDir, 0750); err != nil {
		cleanup()
		t.Fatalf("Failed to create outside dir: %v", err)
	}

	// Create files
	safeFile := filepath.Join(safeDir, testFileName)
	if err := os.WriteFile(safeFile, []byte("safe content"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		cleanup()
		t.Fatalf("Failed to create safe file: %v", err)
	}

	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("secret content"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		cleanup()
		t.Fatalf("Failed to create secret file: %v", err)
	}

	return baseDir, cleanup
}

func TestValidateSymlink(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	// Use safe/ as the jail
	jailDir := filepath.Join(baseDir, "safe")

	tests := []struct {
		name        string
		setupLink   func() string // Returns symlink path
		wantErr     bool
		expectedErr error
	}{
		{
			name: "regular file (not a symlink)",
			setupLink: func() string {
				return testFileName
			},
			wantErr: false,
		},
		{
			name: "symlink to file within jail",
			setupLink: func() string {
				linkPath := filepath.Join(jailDir, "link-to-file")
				targetPath := filepath.Join(jailDir, testFileName)
				if err := os.Symlink(targetPath, linkPath); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "link-to-file"
			},
			wantErr: false,
		},
		{
			name: "relative symlink within jail",
			setupLink: func() string {
				linkPath := filepath.Join(jailDir, "relative-link")
				if err := os.Symlink(testFileName, linkPath); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "relative-link"
			},
			wantErr: false,
		},
		{
			name: "symlink escaping jail (absolute)",
			setupLink: func() string {
				linkPath := filepath.Join(jailDir, "escape-link")
				targetPath := filepath.Join(baseDir, "outside", "secret.txt")
				if err := os.Symlink(targetPath, linkPath); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "escape-link"
			},
			wantErr:     true,
			expectedErr: sperrors.ErrSymlinkEscape,
		},
		{
			name: "symlink escaping jail (relative)",
			setupLink: func() string {
				linkPath := filepath.Join(jailDir, "escape-relative")
				if err := os.Symlink("../outside/secret.txt", linkPath); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "escape-relative"
			},
			wantErr:     true,
			expectedErr: sperrors.ErrSymlinkEscape,
		},
		{
			name: "symlink to parent directory escape",
			setupLink: func() string {
				linkPath := filepath.Join(jailDir, "parent-escape")
				if err := os.Symlink("..", linkPath); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "parent-escape"
			},
			wantErr:     true,
			expectedErr: sperrors.ErrSymlinkEscape,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			symlinkPath := tt.setupLink()
			err := ValidateSymlink(jailDir, symlinkPath)

			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSymlink() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.expectedErr != nil {
				if !errors.Is(err, tt.expectedErr) {
					t.Errorf("ValidateSymlink() error = %v, expected %v", err, tt.expectedErr)
				}
			}
		})
	}
}

func TestResolveSymlinkChain(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	tests := []struct {
		name        string
		setupChain  func() string // Returns starting path
		maxDepth    int
		wantErr     bool
		expectedErr error
	}{
		{
			name: "regular file (no symlinks)",
			setupChain: func() string {
				return testFileName
			},
			maxDepth: 40,
			wantErr:  false,
		},
		{
			name: "simple symlink chain (1 hop)",
			setupChain: func() string {
				link1 := filepath.Join(jailDir, "chain1")
				target := filepath.Join(jailDir, testFileName)
				if err := os.Symlink(target, link1); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "chain1"
			},
			maxDepth: 40,
			wantErr:  false,
		},
		{
			name: "symlink chain (3 hops)",
			setupChain: func() string {
				// Create chain: chain3a -> chain3b -> chain3c -> file.txt
				target := filepath.Join(jailDir, testFileName)
				chain3c := filepath.Join(jailDir, "chain3c")
				chain3b := filepath.Join(jailDir, "chain3b")
				chain3a := filepath.Join(jailDir, "chain3a")

				if err := os.Symlink(target, chain3c); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				if err := os.Symlink(chain3c, chain3b); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				if err := os.Symlink(chain3b, chain3a); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}

				return "chain3a"
			},
			maxDepth: 40,
			wantErr:  false,
		},
		{
			name: "circular symlink (direct)",
			setupChain: func() string {
				circular := filepath.Join(jailDir, "circular")
				if err := os.Symlink(circular, circular); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "circular"
			},
			maxDepth:    40,
			wantErr:     true,
			expectedErr: sperrors.ErrCircularSymlink,
		},
		{
			name: "circular symlink (indirect)",
			setupChain: func() string {
				// Create: circA -> circB -> circA
				circA := filepath.Join(jailDir, "circA")
				circB := filepath.Join(jailDir, "circB")
				if err := os.Symlink(circB, circA); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				if err := os.Symlink(circA, circB); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "circA"
			},
			maxDepth:    40,
			wantErr:     true,
			expectedErr: sperrors.ErrCircularSymlink,
		},
		{
			name: "chain exceeding max depth",
			setupChain: func() string {
				// Create a chain longer than maxDepth
				prev := filepath.Join(jailDir, testFileName)
				for i := 0; i < 6; i++ {
					link := filepath.Join(jailDir, "deep-"+string(rune('a'+i)))
					if err := os.Symlink(prev, link); err != nil {
						t.Fatalf("Failed to create symlink: %v", err)
					}
					prev = link
				}
				return "deep-e" // 5 hops deep
			},
			maxDepth:    3,
			wantErr:     true,
			expectedErr: sperrors.ErrExceedsMaxDepth,
		},
		{
			name: "chain with escape in middle",
			setupChain: func() string {
				// Create: escapeChain -> escapeMiddle -> ../outside/secret.txt
				escapeMiddle := filepath.Join(jailDir, "escapeMiddle")
				escapeChain := filepath.Join(jailDir, "escapeChain")
				if err := os.Symlink("../outside/secret.txt", escapeMiddle); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				if err := os.Symlink(escapeMiddle, escapeChain); err != nil {
					t.Fatalf("Failed to create symlink: %v", err)
				}
				return "escapeChain"
			},
			maxDepth:    40,
			wantErr:     true,
			expectedErr: sperrors.ErrSymlinkEscape,
		},
		{
			name: "non-existent path",
			setupChain: func() string {
				return "does-not-exist.txt"
			},
			maxDepth: 40,
			wantErr:  false, // Non-existent is OK (for create operations)
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			startPath := tt.setupChain()
			resolved, err := ResolveSymlinkChain(jailDir, startPath, tt.maxDepth)

			if (err != nil) != tt.wantErr {
				t.Errorf("ResolveSymlinkChain() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.expectedErr != nil {
				if !errors.Is(err, tt.expectedErr) {
					t.Errorf("ResolveSymlinkChain() error = %v, expected %v", err, tt.expectedErr)
				}
			}

			if !tt.wantErr && resolved == "" {
				t.Errorf("ResolveSymlinkChain() returned empty path")
			}
		})
	}
}

func TestIsSymlink(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	// Create a symlink for testing
	linkPath := filepath.Join(jailDir, "test-link")
	targetPath := filepath.Join(jailDir, testFileName)
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	tests := []struct {
		name    string
		path    string
		want    bool
		wantErr bool
	}{
		{
			name:    "regular file",
			path:    filepath.Join(jailDir, testFileName),
			want:    false,
			wantErr: false,
		},
		{
			name:    "symlink",
			path:    linkPath,
			want:    true,
			wantErr: false,
		},
		{
			name:    "directory",
			path:    jailDir,
			want:    false,
			wantErr: false,
		},
		{
			name:    "non-existent path",
			path:    filepath.Join(jailDir, "does-not-exist"),
			want:    false,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := IsSymlink(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("IsSymlink() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("IsSymlink() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestResolveSymlinkSafe(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	// Create test symlinks
	safeLink := filepath.Join(jailDir, "safe-link")
	escapeLink := filepath.Join(jailDir, "escape-link")
	if err := os.Symlink("file.txt", safeLink); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}
	if err := os.Symlink("../outside/secret.txt", escapeLink); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	tests := []struct {
		name        string
		path        string
		wantErr     bool
		expectedErr error
	}{
		{
			name:    "regular file",
			path:    testFileName,
			wantErr: false,
		},
		{
			name:    "safe symlink",
			path:    "safe-link",
			wantErr: false,
		},
		{
			name:        "escape symlink",
			path:        "escape-link",
			wantErr:     true,
			expectedErr: sperrors.ErrSymlinkEscape,
		},
		{
			name:    "non-existent path",
			path:    "does-not-exist",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolved, err := ResolveSymlinkSafe(jailDir, tt.path)

			if (err != nil) != tt.wantErr {
				t.Errorf("ResolveSymlinkSafe() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.expectedErr != nil {
				if !errors.Is(err, tt.expectedErr) {
					t.Errorf("ResolveSymlinkSafe() error = %v, expected %v", err, tt.expectedErr)
				}
			}

			if !tt.wantErr && resolved == "" {
				t.Errorf("ResolveSymlinkSafe() returned empty path")
			}
		})
	}
}

func TestContainsSymlink(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	// Create symlink directory
	symlinkDir := filepath.Join(jailDir, "symlink-dir")
	targetDir := filepath.Join(jailDir, "target-dir")
	if err := os.MkdirAll(targetDir, 0750); err != nil {
		t.Fatalf("Failed to create target dir: %v", err)
	}
	if err := os.Symlink(targetDir, symlinkDir); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// Create file in symlink directory
	if err := os.WriteFile(filepath.Join(symlinkDir, "file-in-symlink.txt"), []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create file: %v", err)
	}

	tests := []struct {
		name    string
		path    string
		want    bool
		wantErr bool
	}{
		{
			name:    "regular file",
			path:    filepath.Join(jailDir, testFileName),
			want:    false,
			wantErr: false,
		},
		{
			name:    "path with symlink component",
			path:    filepath.Join(symlinkDir, "file-in-symlink.txt"),
			want:    true,
			wantErr: false,
		},
		{
			name:    "symlink itself",
			path:    symlinkDir,
			want:    true,
			wantErr: false,
		},
		{
			name:    "non-existent path",
			path:    filepath.Join(jailDir, "does-not-exist"),
			want:    false,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ContainsSymlink(jailDir, tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ContainsSymlink() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("ContainsSymlink() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateNoSymlinks(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	// Create symlink
	linkPath := filepath.Join(jailDir, "test-link")
	if err := os.Symlink("file.txt", linkPath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{
			name:    "regular file",
			path:    filepath.Join(jailDir, testFileName),
			wantErr: false,
		},
		{
			name:    "symlink",
			path:    linkPath,
			wantErr: true,
		},
		{
			name:    "non-existent",
			path:    filepath.Join(jailDir, "does-not-exist"),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateNoSymlinks(jailDir, tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateNoSymlinks() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetSymlinkChainDepth(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	// Create various depth chains
	// Depth 0: regular file
	regularFile := filepath.Join(jailDir, testFileName)

	// Depth 1: single symlink
	depth1 := filepath.Join(jailDir, "depth1")
	if err := os.Symlink(regularFile, depth1); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// Depth 3: chain of 3
	// Create chain: depth3a -> depth3b -> depth3c -> regularFile
	depth3c := filepath.Join(jailDir, "depth3c")
	depth3b := filepath.Join(jailDir, "depth3b")
	depth3a := filepath.Join(jailDir, "depth3a")
	if err := os.Symlink(regularFile, depth3c); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}
	if err := os.Symlink(depth3c, depth3b); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}
	if err := os.Symlink(depth3b, depth3a); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	tests := []struct {
		name     string
		path     string
		maxDepth int
		want     int
		wantErr  bool
	}{
		{
			name:     "regular file",
			path:     regularFile,
			maxDepth: 40,
			want:     0,
			wantErr:  false,
		},
		{
			name:     "depth 1",
			path:     depth1,
			maxDepth: 40,
			want:     1,
			wantErr:  false,
		},
		{
			name:     "depth 3",
			path:     depth3a,
			maxDepth: 40,
			want:     3,
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GetSymlinkChainDepth(tt.path, tt.maxDepth)
			if (err != nil) != tt.wantErr {
				t.Errorf("GetSymlinkChainDepth() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("GetSymlinkChainDepth() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestInspectSymlink(t *testing.T) {
	baseDir, cleanup := setupSymlinkTest(t)
	defer cleanup()

	jailDir := filepath.Join(baseDir, "safe")

	// Create test symlinks
	safeLink := filepath.Join(jailDir, "inspect-safe")
	escapeLink := filepath.Join(jailDir, "inspect-escape")
	if err := os.Symlink("file.txt", safeLink); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}
	if err := os.Symlink("../outside/secret.txt", escapeLink); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	tests := []struct {
		name           string
		path           string
		wantIsWithin   bool
		wantDepth      int
		wantErr        bool
		checkDepth     bool
		checkIsSymlink bool
	}{
		{
			name:           "regular file",
			path:           "file.txt",
			wantIsWithin:   true,
			wantDepth:      0,
			checkDepth:     true,
			checkIsSymlink: false,
		},
		{
			name:           "safe symlink",
			path:           "inspect-safe",
			wantIsWithin:   true,
			wantDepth:      1,
			checkDepth:     true,
			checkIsSymlink: true,
		},
		{
			name:           "escape symlink",
			path:           "inspect-escape",
			wantIsWithin:   false,
			checkIsSymlink: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := InspectSymlink(jailDir, tt.path, 40)
			if (err != nil) != tt.wantErr {
				t.Errorf("InspectSymlink() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if info == nil {
				t.Error("InspectSymlink() returned nil info")
				return
			}

			if info.IsWithinBase != tt.wantIsWithin {
				t.Errorf("InspectSymlink() IsWithinBase = %v, want %v", info.IsWithinBase, tt.wantIsWithin)
			}

			if tt.checkDepth && info.Depth != tt.wantDepth {
				t.Errorf("InspectSymlink() Depth = %v, want %v", info.Depth, tt.wantDepth)
			}

			// Test String() method
			str := info.String()
			if str == "" {
				t.Error("SymlinkInfo.String() returned empty string")
			}
		})
	}
}

// Benchmark tests.
func BenchmarkValidateSymlink(b *testing.B) {
	baseDir, err := os.MkdirTemp("", "bench-symlink-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(baseDir)

	// Create test file and symlink
	testFile := filepath.Join(baseDir, "test.txt")
	if err := os.WriteFile(testFile, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		b.Fatalf("Failed to create test file: %v", err)
	}

	linkPath := filepath.Join(baseDir, "link")
	if err := os.Symlink(testFile, linkPath); err != nil {
		b.Fatalf("Failed to create symlink: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ValidateSymlink(baseDir, "link")
	}
}

func BenchmarkResolveSymlinkChain(b *testing.B) {
	baseDir, err := os.MkdirTemp("", "bench-chain-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(baseDir)

	// Create chain of 5 symlinks
	target := filepath.Join(baseDir, "target.txt")
	if err := os.WriteFile(target, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		b.Fatalf("Failed to create target file: %v", err)
	}

	prev := target
	for i := 0; i < 5; i++ {
		link := filepath.Join(baseDir, "link-"+string(rune('a'+i)))
		if err := os.Symlink(prev, link); err != nil {
			b.Fatalf("Failed to create symlink: %v", err)
		}
		prev = link
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ResolveSymlinkChain(baseDir, "link-d", 40)
	}
}
