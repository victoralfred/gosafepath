package pathutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const osWindows = "windows"

func TestHasNullByte(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"no null byte", "normal/path.txt", false},
		{"null byte in middle", "file\x00.txt", true},
		{"null byte at start", "\x00file.txt", true},
		{"null byte at end", "file.txt\x00", true},
		{"empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasNullByte(tt.path); got != tt.want {
				t.Errorf("HasNullByte(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestIsAbsolute(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"relative path", "relative/path", false},
		{"current dir", ".", false},
		{"parent dir", "..", false},
	}

	// Platform-specific tests
	if runtime.GOOS == osWindows {
		tests = append(tests,
			struct {
				name string
				path string
				want bool
			}{"windows absolute", "C:\\path\\to\\file", true},
		)
	} else {
		tests = append(tests,
			struct {
				name string
				path string
				want bool
			}{"unix absolute", "/path/to/file", true},
		)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsAbsolute(tt.path); got != tt.want {
				t.Errorf("IsAbsolute(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestGetExtension(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{"simple extension", "file.txt", ".txt"},
		{"multiple dots", "file.tar.gz", ".gz"},
		{"no extension", "file", ""},
		{"hidden file", ".hidden", ".hidden"}, // filepath.Ext returns ".hidden" for dotfiles
		{"hidden with ext", ".hidden.txt", ".txt"},
		{"path with extension", "/path/to/file.pdf", ".pdf"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := GetExtension(tt.path); got != tt.want {
				t.Errorf("GetExtension(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestHasExtension(t *testing.T) {
	tests := []struct {
		name string
		path string
		ext  string
		want bool
	}{
		{"matching extension", "file.txt", ".txt", true},
		{"case insensitive match", "file.TXT", ".txt", true},
		{"no match", "file.txt", ".pdf", false},
		{"no extension", "file", ".txt", false},
		{"empty extension", "file.txt", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasExtension(tt.path, tt.ext); got != tt.want {
				t.Errorf("HasExtension(%q, %q) = %v, want %v", tt.path, tt.ext, got, tt.want)
			}
		})
	}
}

func TestHasAnyExtension(t *testing.T) {
	tests := []struct {
		name string
		path string
		exts []string
		want bool
	}{
		{"match first", "file.txt", []string{".txt", ".pdf"}, true},
		{"match second", "file.pdf", []string{".txt", ".pdf"}, true},
		{"case insensitive", "file.TXT", []string{".txt", ".pdf"}, true},
		{"no match", "file.jpg", []string{".txt", ".pdf"}, false},
		{"empty list", "file.txt", []string{}, false},
		{"nil list", "file.txt", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasAnyExtension(tt.path, tt.exts); got != tt.want {
				t.Errorf("HasAnyExtension(%q, %v) = %v, want %v", tt.path, tt.exts, got, tt.want)
			}
		})
	}
}

func TestClean(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{"already clean", "path/to/file", "path/to/file"},
		{"with dot", "path/./to/file", "path/to/file"},
		{"with dot dot", "path/../to/file", "to/file"},
		{"redundant separators", "path//to///file", "path/to/file"},
		{"trailing separator", "path/to/file/", "path/to/file"},
		{"empty path", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Clean(tt.path)
			// Normalize for comparison (handle platform differences)
			want := filepath.FromSlash(tt.want)
			if got != want {
				t.Errorf("Clean(%q) = %q, want %q", tt.path, got, want)
			}
		})
	}
}

func TestIsWithinBase(t *testing.T) {
	// Use temp directory for realistic absolute paths
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		baseDir string
		absPath string
		want    bool
	}{
		{
			name:    "path within base",
			baseDir: tmpDir,
			absPath: filepath.Join(tmpDir, "subdir", "file.txt"),
			want:    true,
		},
		{
			name:    "path is base",
			baseDir: tmpDir,
			absPath: tmpDir,
			want:    true,
		},
		{
			name:    "path escapes base",
			baseDir: filepath.Join(tmpDir, "subdir"),
			absPath: tmpDir,
			want:    false,
		},
		{
			name:    "relative base",
			baseDir: "relative",
			absPath: "/absolute/path",
			want:    false,
		},
		{
			name:    "relative path",
			baseDir: "/absolute",
			absPath: "relative",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsWithinBase(tt.baseDir, tt.absPath); got != tt.want {
				t.Errorf("IsWithinBase(%q, %q) = %v, want %v", tt.baseDir, tt.absPath, got, tt.want)
			}
		})
	}
}

func TestIsHidden(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"regular file", "file.txt", false},
		{"hidden file", ".hidden", true},
		{"hidden in path", "path/.hidden/file.txt", false}, // Only checks final component
		{"current dir", ".", false},
		{"parent dir", "..", false},
		{"starts with dot", ".gitignore", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsHidden(tt.path); got != tt.want {
				t.Errorf("IsHidden(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestContainsDotDot(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"no dot dot", "path/to/file", false},
		{"single dot dot", "path/../file", true},
		{"multiple dot dot", "../../file", true},
		{"dot dot at end", "path/..", true},
		{"just dot dot", "..", true},
		{"dot only", "path/./file", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ContainsDotDot(tt.path); got != tt.want {
				t.Errorf("ContainsDotDot(%q) = %v, want %v", tt.path, got, tt.want)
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
		{"forward slashes", "path/to/file", "path/to/file"},
	}

	// Backslash conversion only happens on Windows
	// On Unix, backslashes are valid filename characters
	if runtime.GOOS == osWindows {
		tests = append(tests,
			struct {
				name string
				path string
				want string
			}{"backslashes", "path\\to\\file", "path/to/file"},
			struct {
				name string
				path string
				want string
			}{"mixed separators", "path/to\\file", "path/to/file"},
		)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeSeparators(tt.path); got != tt.want {
				t.Errorf("NormalizeSeparators(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestIsDir(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file
	tmpFile := filepath.Join(tmpDir, "testfile.txt")
	if err := os.WriteFile(tmpFile, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create test file: %v", err)
	}

	tests := []struct {
		name    string
		path    string
		wantIs  bool
		wantErr bool
	}{
		{"directory", tmpDir, true, false},
		{"file", tmpFile, false, false},
		{"non-existent", filepath.Join(tmpDir, "nonexistent"), false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotIs, err := IsDir(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("IsDir(%q) error = %v, wantErr %v", tt.path, err, tt.wantErr)
				return
			}
			if gotIs != tt.wantIs {
				t.Errorf("IsDir(%q) = %v, want %v", tt.path, gotIs, tt.wantIs)
			}
		})
	}
}

func TestExists(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file
	tmpFile := filepath.Join(tmpDir, "exists.txt")
	if err := os.WriteFile(tmpFile, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create test file: %v", err)
	}

	tests := []struct {
		name string
		path string
		want bool
	}{
		{"exists file", tmpFile, true},
		{"exists dir", tmpDir, true},
		{"not exists", filepath.Join(tmpDir, "notexists.txt"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Exists(tt.path); got != tt.want {
				t.Errorf("Exists(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestSplitPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want []string
	}{
		{"simple path", "path/to/file", []string{"path", "to", "file"}},
		{"with dots", "path/./to/../file", []string{"path", "file"}},
		{"root path", "/", []string{}},
		{"single element", "file", []string{"file"}},
		{"trailing slash", "path/to/", []string{"path", "to"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SplitPath(tt.path)
			if len(got) != len(tt.want) {
				t.Errorf("SplitPath(%q) = %v, want %v", tt.path, got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("SplitPath(%q)[%d] = %q, want %q", tt.path, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestValidateBasedir(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file (not a directory)
	tmpFile := filepath.Join(tmpDir, "notadir.txt")
	if err := os.WriteFile(tmpFile, []byte("test"), 0600); err != nil { //nolint:gosec // G306: 0600 is secure permission for test files
		t.Fatalf("Failed to create test file: %v", err)
	}

	tests := []struct {
		name    string
		baseDir string
		wantErr bool
	}{
		{"valid directory", tmpDir, false},
		{"non-existent", filepath.Join(tmpDir, "nonexistent"), true},
		{"file not dir", tmpFile, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateBasedir(tt.baseDir)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateBasedir(%q) error = %v, wantErr %v", tt.baseDir, err, tt.wantErr)
			}
		})
	}
}

func TestToAbsolute(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		baseDir string
		path    string
		wantErr bool
		checkFn func(string) bool
	}{
		{
			name:    "relative path",
			baseDir: tmpDir,
			path:    "subdir/file.txt",
			wantErr: false,
			checkFn: func(result string) bool {
				return filepath.IsAbs(result) && filepath.Clean(result) == result
			},
		},
		{
			name:    "absolute path",
			baseDir: tmpDir,
			path:    tmpDir,
			wantErr: false,
			checkFn: func(result string) bool {
				return result == filepath.Clean(tmpDir)
			},
		},
		{
			name:    "dot path",
			baseDir: tmpDir,
			path:    ".",
			wantErr: false,
			checkFn: filepath.IsAbs,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ToAbsolute(tt.baseDir, tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ToAbsolute(%q, %q) error = %v, wantErr %v", tt.baseDir, tt.path, err, tt.wantErr)
				return
			}
			if err == nil && tt.checkFn != nil && !tt.checkFn(got) {
				t.Errorf("ToAbsolute(%q, %q) = %q, check failed", tt.baseDir, tt.path, got)
			}
		})
	}
}

func TestIsWithinBase_Windows(t *testing.T) {
	if runtime.GOOS != osWindows {
		t.Skip("Windows-specific tests")
	}

	tests := []struct {
		name    string
		baseDir string
		absPath string
		want    bool
	}{
		// Drive root cases
		{"path at drive root", "C:\\", "C:\\file.txt", true},
		{"base is drive root", "C:\\", "C:\\", true},
		{"subdir under drive root", "C:\\", "C:\\Users\\test\\file.txt", true},

		// Different drives
		{"different drives", "C:\\base", "D:\\file.txt", false},

		// Escape attempts
		{"escape to drive root", "C:\\base", "C:\\", false},
		{"escape from nested", "C:\\base\\sub", "C:\\base", false},

		// UNC paths
		{"UNC within base", "\\\\server\\share", "\\\\server\\share\\file.txt", true},
		{"UNC different share", "\\\\server\\share1", "\\\\server\\share2\\file.txt", false},

		// Mixed separators (normalized by filepath.Clean)
		{"mixed separators within", "C:\\base", "C:/base/file.txt", true},
		{"mixed separators escape", "C:\\base", "C:/other/file.txt", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsWithinBase(tt.baseDir, tt.absPath)
			if got != tt.want {
				t.Errorf("IsWithinBase(%q, %q) = %v, want %v",
					tt.baseDir, tt.absPath, got, tt.want)
			}
		})
	}
}
