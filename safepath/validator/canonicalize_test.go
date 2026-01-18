package validator

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	sperrors "github.com/victoralfred/gowritter/safepath/errors"
)

func TestCanonicalize(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		baseDir string
		path    string
		wantErr error
		checkFn func(string) bool
	}{
		{
			name:    "valid relative path",
			baseDir: tmpDir,
			path:    "subdir/file.txt",
			wantErr: nil,
			checkFn: func(result string) bool {
				return filepath.IsAbs(result) && strings.HasPrefix(result, tmpDir)
			},
		},
		{
			name:    "path with dot",
			baseDir: tmpDir,
			path:    "./file.txt",
			wantErr: nil,
			checkFn: func(result string) bool {
				return filepath.IsAbs(result) && !strings.Contains(result, "/./")
			},
		},
		{
			name:    "path with dot dot in middle",
			baseDir: tmpDir,
			path:    "subdir/../file.txt",
			wantErr: nil,
			checkFn: func(result string) bool {
				return filepath.IsAbs(result) && !strings.Contains(result, "/../")
			},
		},
		{
			name:    "escape attempt with dot dot",
			baseDir: tmpDir,
			path:    "../../../etc/passwd",
			wantErr: sperrors.ErrPathEscape,
		},
		{
			name:    "escape attempt from subdirectory",
			baseDir: filepath.Join(tmpDir, "subdir"),
			path:    "../../outside.txt",
			wantErr: sperrors.ErrPathEscape,
		},
		{
			name:    "empty path",
			baseDir: tmpDir,
			path:    "",
			wantErr: sperrors.ErrEmptyPath,
		},
		{
			name:    "empty baseDir",
			baseDir: "",
			path:    "file.txt",
			wantErr: sperrors.ErrBaseDirNotExist,
		},
		{
			name:    "root path",
			baseDir: tmpDir,
			path:    "/",
			wantErr: sperrors.ErrPathEscape,
		},
		{
			name:    "absolute path within base",
			baseDir: tmpDir,
			path:    filepath.Join(tmpDir, "file.txt"),
			wantErr: nil,
			checkFn: func(result string) bool {
				return result == filepath.Join(tmpDir, "file.txt")
			},
		},
		{
			name:    "absolute path outside base",
			baseDir: tmpDir,
			path:    "/etc/passwd",
			wantErr: sperrors.ErrPathEscape,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const osWindows = "windows"
			// Skip Unix absolute path tests on Windows
			if runtime.GOOS == osWindows &&
			   (tt.name == "absolute path outside base" || tt.name == "root path") {
				t.Skip("Unix absolute paths are not absolute on Windows")
			}

			result, err := Canonicalize(tt.baseDir, tt.path)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("Canonicalize() expected error %v, got nil", tt.wantErr)
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("Canonicalize() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("Canonicalize() unexpected error = %v", err)
				return
			}

			if tt.checkFn != nil && !tt.checkFn(result) {
				t.Errorf("Canonicalize() result = %q failed check", result)
			}
		})
	}
}

func TestCleanPath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		want    string
		wantErr error
	}{
		{
			name: "already clean",
			path: "path/to/file",
			want: filepath.FromSlash("path/to/file"),
		},
		{
			name: "with dots",
			path: "path/./to/file",
			want: filepath.FromSlash("path/to/file"),
		},
		{
			name: "with dot dots",
			path: "path/to/../file",
			want: filepath.FromSlash("path/file"),
		},
		{
			name: "redundant separators",
			path: "path//to///file",
			want: filepath.FromSlash("path/to/file"),
		},
		{
			name:    "empty path",
			path:    "",
			wantErr: sperrors.ErrEmptyPath,
		},
		{
			name:    "null byte",
			path:    "file\x00.txt",
			wantErr: sperrors.ErrNullByte,
		},
		{
			name: "trailing slash",
			path: "path/to/dir/",
			want: filepath.FromSlash("path/to/dir"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CleanPath(tt.path)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("CleanPath() expected error, got nil")
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("CleanPath() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("CleanPath() unexpected error = %v", err)
				return
			}

			if got != tt.want {
				t.Errorf("CleanPath() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveAbsolute(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		baseDir string
		path    string
		wantErr error
		checkFn func(string) bool
	}{
		{
			name:    "relative path",
			baseDir: tmpDir,
			path:    "subdir/file.txt",
			checkFn: func(result string) bool {
				return filepath.IsAbs(result) && strings.HasPrefix(result, tmpDir)
			},
		},
		{
			name:    "absolute path within base",
			baseDir: tmpDir,
			path:    filepath.Join(tmpDir, "file.txt"),
			checkFn: func(result string) bool {
				return result == filepath.Join(tmpDir, "file.txt")
			},
		},
		{
			name:    "absolute path outside base",
			baseDir: tmpDir,
			path:    "/etc/passwd",
			wantErr: sperrors.ErrPathEscape,
		},
		{
			name:    "escape attempt",
			baseDir: tmpDir,
			path:    "../../../etc/passwd",
			wantErr: sperrors.ErrPathEscape,
		},
		{
			name:    "empty path",
			baseDir: tmpDir,
			path:    "",
			wantErr: sperrors.ErrEmptyPath,
		},
		{
			name:    "empty baseDir",
			baseDir: "",
			path:    "file.txt",
			wantErr: sperrors.ErrBaseDirNotExist,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const osWindows = "windows"
			// Skip Unix absolute path tests on Windows
			if runtime.GOOS == osWindows && tt.name == "absolute path outside base" {
				t.Skip("Unix absolute paths are not absolute on Windows")
			}

			result, err := ResolveAbsolute(tt.baseDir, tt.path)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("ResolveAbsolute() expected error, got nil")
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("ResolveAbsolute() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("ResolveAbsolute() unexpected error = %v", err)
				return
			}

			if tt.checkFn != nil && !tt.checkFn(result) {
				t.Errorf("ResolveAbsolute() result = %q failed check", result)
			}
		})
	}
}

func TestNormalizeSeparators(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "unix path",
			path: "path/to/file",
			want: filepath.FromSlash("path/to/file"),
		},
		{
			name: "already normalized",
			path: filepath.Join("path", "to", "file"),
			want: filepath.Join("path", "to", "file"),
		},
	}

	// Platform-specific tests
	if runtime.GOOS == "windows" {
		tests = append(tests, struct {
			name string
			path string
			want string
		}{
			name: "forward slashes on windows",
			path: "path/to/file",
			want: "path\\to\\file",
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeSeparators(tt.path); got != tt.want {
				t.Errorf("NormalizeSeparators() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidatePathComponents(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr error
	}{
		{
			name:    "valid path",
			path:    "path/to/file.txt",
			wantErr: nil,
		},
		{
			name:    "empty path",
			path:    "",
			wantErr: sperrors.ErrEmptyPath,
		},
		{
			name:    "null byte in component",
			path:    "path/to/file\x00.txt",
			wantErr: sperrors.ErrNullByte,
		},
		{
			name:    "dot dot component after cleaning should not appear",
			path:    filepath.Clean("path/../file"),
			wantErr: nil, // After cleaning, .. is resolved
		},
		{
			name:    "very long component",
			path:    "path/" + strings.Repeat("a", 300) + "/file.txt",
			wantErr: sperrors.ErrInvalidPath,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePathComponents(tt.path)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("ValidatePathComponents() expected error, got nil")
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("ValidatePathComponents() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("ValidatePathComponents() unexpected error = %v", err)
			}
		})
	}
}

func TestSafeJoin(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		baseDir string
		elem    []string
		wantErr error
		checkFn func(string) bool
	}{
		{
			name:    "valid join",
			baseDir: tmpDir,
			elem:    []string{"subdir", "file.txt"},
			checkFn: func(result string) bool {
				expected := filepath.Join(tmpDir, "subdir", "file.txt")
				return result == expected
			},
		},
		{
			name:    "join with dots",
			baseDir: tmpDir,
			elem:    []string{".", "subdir", "file.txt"},
			checkFn: func(result string) bool {
				expected := filepath.Join(tmpDir, "subdir", "file.txt")
				return result == expected
			},
		},
		{
			name:    "escape attempt in join",
			baseDir: tmpDir,
			elem:    []string{"subdir", "..", "..", "..", "etc", "passwd"},
			wantErr: sperrors.ErrPathEscape,
		},
		{
			name:    "empty baseDir",
			baseDir: "",
			elem:    []string{"file.txt"},
			wantErr: sperrors.ErrBaseDirNotExist,
		},
		{
			name:    "no elements",
			baseDir: tmpDir,
			elem:    []string{},
			checkFn: func(result string) bool {
				return result == tmpDir
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := SafeJoin(tt.baseDir, tt.elem...)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("SafeJoin() expected error, got nil")
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("SafeJoin() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("SafeJoin() unexpected error = %v", err)
				return
			}

			if tt.checkFn != nil && !tt.checkFn(result) {
				t.Errorf("SafeJoin() result = %q failed check", result)
			}
		})
	}
}

func TestIsPathNormalized(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "normalized path",
			path: filepath.FromSlash("path/to/file"),
			want: true,
		},
		{
			name: "path with dot",
			path: "path/./to/file",
			want: false,
		},
		{
			name: "path with dot dot",
			path: "path/../to/file",
			want: false,
		},
		{
			name: "redundant separators",
			path: "path//to/file",
			want: false,
		},
		{
			name: "empty path",
			path: "",
			want: false,
		},
		{
			name: "single file",
			path: "file.txt",
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsPathNormalized(tt.path); got != tt.want {
				t.Errorf("IsPathNormalized() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetCanonicalBase(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file (not a directory)
	tmpFile := filepath.Join(tmpDir, "notadir.txt")
	if err := os.WriteFile(tmpFile, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create test file: %v", err)
	}

	tests := []struct {
		name    string
		baseDir string
		wantErr error
		checkFn func(string) bool
	}{
		{
			name:    "valid directory",
			baseDir: tmpDir,
			checkFn: func(result string) bool {
				return filepath.IsAbs(result) && result == filepath.Clean(tmpDir)
			},
		},
		{
			name:    "relative directory",
			baseDir: ".",
			checkFn: filepath.IsAbs,
		},
		{
			name:    "non-existent directory",
			baseDir: filepath.Join(tmpDir, "nonexistent"),
			wantErr: sperrors.ErrBaseDirNotExist,
		},
		{
			name:    "file not directory",
			baseDir: tmpFile,
			wantErr: sperrors.ErrBaseDirNotDir,
		},
		{
			name:    "empty baseDir",
			baseDir: "",
			wantErr: sperrors.ErrBaseDirNotExist,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := GetCanonicalBase(tt.baseDir)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("GetCanonicalBase() expected error, got nil")
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("GetCanonicalBase() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("GetCanonicalBase() unexpected error = %v", err)
				return
			}

			if tt.checkFn != nil && !tt.checkFn(result) {
				t.Errorf("GetCanonicalBase() result = %q failed check", result)
			}
		})
	}
}

// Test security-critical scenarios.
func TestCanonicalizeSecurityScenarios(t *testing.T) {
	tmpDir := t.TempDir()

	securityTests := []struct {
		name    string
		path    string
		wantErr error
	}{
		// Path traversal attempts
		{"basic traversal", "../../../etc/passwd", sperrors.ErrPathEscape},
		{"traversal with dot", "./../../../etc/passwd", sperrors.ErrPathEscape},
		{"traversal from subdir", "sub/../../etc/passwd", sperrors.ErrPathEscape},
		{"multiple traversals", "../../../../../../../../etc/passwd", sperrors.ErrPathEscape},

		// Absolute path attacks
		{"absolute etc", "/etc/passwd", sperrors.ErrPathEscape},
		{"absolute root", "/", sperrors.ErrPathEscape},
		{"absolute tmp", "/tmp/evil", sperrors.ErrPathEscape},

		// Valid paths that should succeed
		{"valid relative", "file.txt", nil},
		{"valid nested", "sub/dir/file.txt", nil},
		{"valid with dots in name", "file.v1.0.txt", nil},
	}

	for _, tt := range securityTests {
		t.Run(tt.name, func(t *testing.T) {
			const osWindows = "windows"
			// Skip Unix absolute path tests on Windows (they're treated as relative paths)
			if runtime.GOOS == osWindows &&
			   (tt.name == "absolute etc" || tt.name == "absolute root" || tt.name == "absolute tmp") {
				t.Skip("Unix absolute paths are not absolute on Windows")
			}

			_, err := Canonicalize(tmpDir, tt.path)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("Expected error for potential attack: %s", tt.path)
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("Wrong error type: got %v, want %v", err, tt.wantErr)
				}
			} else if err != nil {
				t.Errorf("Valid path rejected: %s, error: %v", tt.path, err)
			}
		})
	}
}

func TestCanonicalize_WindowsSecurity(t *testing.T) {
	const osWindows = "windows"
	if runtime.GOOS != osWindows {
		t.Skip("Windows-specific security tests")
	}

	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		path    string
		wantErr error
	}{
		// Escape attempts
		{"escape to drive root", "..\\..\\..\\..\\..\\..\\..", sperrors.ErrPathEscape},
		{"absolute drive root", "C:\\", sperrors.ErrPathEscape},
		{"absolute system32", "C:\\Windows\\System32", sperrors.ErrPathEscape},

		// Cross-drive attacks
		{"different drive D", "D:\\file.txt", sperrors.ErrPathEscape},

		// UNC attacks
		{"UNC server", "\\\\server\\share\\file", sperrors.ErrPathEscape},

		// Valid paths
		{"valid relative", "file.txt", nil},
		{"valid subdir", "subdir\\file.txt", nil},
		{"valid nested", "sub\\dir\\file.txt", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Canonicalize(tmpDir, tt.path)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("Expected error for: %s", tt.path)
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("Wrong error: got %v, want %v", err, tt.wantErr)
				}
			} else if err != nil {
				t.Errorf("Valid path rejected: %s, error: %v", tt.path, err)
			}
		})
	}
}
