package safepath

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/victoralfred/gowritter/safepath/audit"
)

// setupTest creates a temporary directory and SafePath instance for testing.
func setupTest(t *testing.T) (*SafePath, string, func()) {
	t.Helper()

	// Create temp directory
	tempDir, err := os.MkdirTemp("", "safepath-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}

	// Create SafePath instance
	sp, err := New(tempDir)
	if err != nil {
		os.RemoveAll(tempDir)
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	// Return cleanup function
	cleanup := func() {
		sp.Close()
		os.RemoveAll(tempDir)
	}

	return sp, tempDir, cleanup
}

// TestNew tests SafePath creation.
func TestNew(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "safepath-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	tests := []struct {
		name    string
		baseDir string
		wantErr bool
	}{
		{
			name:    "valid directory",
			baseDir: tempDir,
			wantErr: false,
		},
		{
			name:    "non-existent directory",
			baseDir: "/nonexistent/path/to/dir",
			wantErr: true,
		},
		{
			name:    "empty path",
			baseDir: "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sp, err := New(tt.baseDir)
			if tt.wantErr {
				if err == nil {
					t.Error("New() expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("New() unexpected error: %v", err)
				return
			}

			if sp == nil {
				t.Error("New() returned nil SafePath")
				return
			}

			// Verify base directory
			if sp.BaseDir() != tt.baseDir {
				t.Errorf("BaseDir() = %q, want %q", sp.BaseDir(), tt.baseDir)
			}

			sp.Close()
		})
	}
}

// TestNew_WithOptions tests SafePath creation with options.
func TestNew_WithOptions(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "safepath-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	sp, err := New(tempDir,
		WithSymlinks(false),
		WithStrictMode(true),
		WithMaxPathLength(1024),
		WithAllowedExtensions([]string{".txt", ".md"}...),
	)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sp.Close()

	cfg := sp.Config()
	if cfg.AllowSymlinks {
		t.Error("AllowSymlinks should be false")
	}
	if !cfg.StrictMode {
		t.Error("StrictMode should be true")
	}
	if cfg.MaxPathLength != 1024 {
		t.Errorf("MaxPathLength = %d, want 1024", cfg.MaxPathLength)
	}
}

// TestReadFile tests ReadFile operation.
func TestReadFile(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testContent := []byte("test content for reading")
	testFile := "test.txt"

	// Create test file
	err := os.WriteFile(filepath.Join(tempDir, testFile), testContent, 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Read file through SafePath
	data, err := sp.ReadFile(testFile)
	if err != nil {
		t.Fatalf("ReadFile() failed: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("ReadFile() = %q, want %q", string(data), string(testContent))
	}
}

// TestReadFile_PathTraversal tests that ReadFile rejects path traversal.
func TestReadFile_PathTraversal(t *testing.T) {
	sp, _, cleanup := setupTest(t)
	defer cleanup()

	tests := []string{
		"../../../etc/passwd",
		"../../sensitive.txt",
		"./../escape.txt",
	}

	for _, path := range tests {
		t.Run(path, func(t *testing.T) {
			_, err := sp.ReadFile(path)
			if err == nil {
				t.Error("ReadFile() should reject path traversal")
			}

			if !errors.Is(err, ErrPathEscape) {
				t.Errorf("Expected ErrPathEscape, got: %v", err)
			}
		})
	}
}

// TestWriteFile tests WriteFile operation.
func TestWriteFile(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testContent := []byte("written content")
	testFile := "write.txt"

	// Write file through SafePath
	err := sp.WriteFile(testFile, testContent, 0644)
	if err != nil {
		t.Fatalf("WriteFile() failed: %v", err)
	}

	// Verify file was written
	data, err := os.ReadFile(filepath.Join(tempDir, testFile))
	if err != nil {
		t.Fatalf("Failed to read written file: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("File contains %q, want %q", string(data), string(testContent))
	}
}

// TestOpen tests Open operation.
func TestOpen(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testContent := []byte("open test")
	testFile := "open.txt"

	// Create test file
	err := os.WriteFile(filepath.Join(tempDir, testFile), testContent, 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Open through SafePath
	file, err := sp.Open(testFile)
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	defer file.Close()

	// Read content
	data := make([]byte, len(testContent))
	_, err = file.Read(data)
	if err != nil {
		t.Fatalf("Failed to read from file: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("Read %q, want %q", string(data), string(testContent))
	}
}

// TestCreate tests Create operation.
func TestCreate(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "create.txt"
	testContent := []byte("created")

	// Create through SafePath
	file, err := sp.Create(testFile)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	_, err = file.Write(testContent)
	if err != nil {
		file.Close()
		t.Fatalf("Failed to write: %v", err)
	}
	file.Close()

	// Verify file exists
	data, err := os.ReadFile(filepath.Join(tempDir, testFile))
	if err != nil {
		t.Fatalf("File wasn't created: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("File contains %q, want %q", string(data), string(testContent))
	}
}

// TestStat tests Stat operation.
func TestStat(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "stat.txt"
	testContent := []byte("test")

	// Create test file
	err := os.WriteFile(filepath.Join(tempDir, testFile), testContent, 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Stat through SafePath
	info, err := sp.Stat(testFile)
	if err != nil {
		t.Fatalf("Stat() failed: %v", err)
	}

	if info.Name() != testFile {
		t.Errorf("Name() = %q, want %q", info.Name(), testFile)
	}

	if info.Size() != int64(len(testContent)) {
		t.Errorf("Size() = %d, want %d", info.Size(), len(testContent))
	}
}

// TestExists tests Exists operation.
func TestExists(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "exists.txt"

	// File doesn't exist yet
	exists, err := sp.Exists(testFile)
	if err != nil {
		t.Fatalf("Exists() failed: %v", err)
	}
	if exists {
		t.Error("Exists() returned true for non-existent file")
	}

	// Create file
	err = os.WriteFile(filepath.Join(tempDir, testFile), []byte("test"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// File exists now
	exists, err = sp.Exists(testFile)
	if err != nil {
		t.Fatalf("Exists() failed: %v", err)
	}
	if !exists {
		t.Error("Exists() returned false for existing file")
	}
}

// TestMkdir tests Mkdir operation.
func TestMkdir(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testDir := "newdir"

	// Create through SafePath
	err := sp.Mkdir(testDir, 0755)
	if err != nil {
		t.Fatalf("Mkdir() failed: %v", err)
	}

	// Verify directory exists
	info, err := os.Stat(filepath.Join(tempDir, testDir))
	if err != nil {
		t.Fatalf("Directory wasn't created: %v", err)
	}

	if !info.IsDir() {
		t.Error("Created path is not a directory")
	}
}

// TestRemove tests Remove operation.
func TestRemove(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "remove.txt"

	// Create test file
	filePath := filepath.Join(tempDir, testFile)
	err := os.WriteFile(filePath, []byte("test"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Remove through SafePath
	err = sp.Remove(testFile)
	if err != nil {
		t.Fatalf("Remove() failed: %v", err)
	}

	// Verify file doesn't exist
	_, err = os.Stat(filePath)
	if !os.IsNotExist(err) {
		t.Error("File still exists after Remove")
	}
}

// TestRename tests Rename operation.
func TestRename(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	oldName := "old.txt"
	newName := "new.txt"
	testContent := []byte("rename test")

	// Create file
	err := os.WriteFile(filepath.Join(tempDir, oldName), testContent, 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Rename through SafePath
	err = sp.Rename(oldName, newName)
	if err != nil {
		t.Fatalf("Rename() failed: %v", err)
	}

	// Verify old name doesn't exist
	_, err = os.Stat(filepath.Join(tempDir, oldName))
	if !os.IsNotExist(err) {
		t.Error("Old file still exists")
	}

	// Verify new name exists
	data, err := os.ReadFile(filepath.Join(tempDir, newName))
	if err != nil {
		t.Fatalf("New file doesn't exist: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("File contains %q, want %q", string(data), string(testContent))
	}
}

// TestRename_PathTraversal tests that Rename validates both paths.
func TestRename_PathTraversal(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	// Create a test file
	testFile := "test.txt"
	err := os.WriteFile(filepath.Join(tempDir, testFile), []byte("test"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Try to rename to outside base directory
	err = sp.Rename(testFile, "../../../etc/passwd")
	if err == nil {
		t.Error("Rename() should reject path traversal in newPath")
	}

	// Try to rename from outside base directory
	err = sp.Rename("../../../etc/passwd", "new.txt")
	if err == nil {
		t.Error("Rename() should reject path traversal in oldPath")
	}
}

// TestWalkDir tests WalkDir operation.
func TestWalkDir(t *testing.T) {
	sp, tempDir, cleanup := setupTest(t)
	defer cleanup()

	// Create nested structure
	err := os.MkdirAll(filepath.Join(tempDir, "a/b"), 0755)
	if err != nil {
		t.Fatalf("Failed to create dirs: %v", err)
	}

	// Create files
	files := []string{"root.txt", "a/a.txt", "a/b/b.txt"}
	for _, file := range files {
		err := os.WriteFile(filepath.Join(tempDir, file), []byte("test"), 0644)
		if err != nil {
			t.Fatalf("Failed to create file: %v", err)
		}
	}

	// Walk through SafePath
	count := 0
	err = sp.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		count++
		return nil
	})

	if err != nil {
		t.Fatalf("WalkDir() failed: %v", err)
	}

	// Should visit: . (root), a, a/b, root.txt, a/a.txt, a/b/b.txt = 6 entries
	if count != 6 {
		t.Errorf("WalkDir() visited %d entries, want 6", count)
	}
}

// TestValidatePath tests ValidatePath method.
func TestValidatePath(t *testing.T) {
	sp, _, cleanup := setupTest(t)
	defer cleanup()

	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{
			name:    "valid relative path",
			path:    "file.txt",
			wantErr: false,
		},
		{
			name:    "valid nested path",
			path:    "dir/subdir/file.txt",
			wantErr: false,
		},
		{
			name:    "path traversal",
			path:    "../../../etc/passwd",
			wantErr: true,
		},
		{
			name:    "current directory",
			path:    ".",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			canonical, err := sp.ValidatePath(tt.path)
			if tt.wantErr {
				if err == nil {
					t.Error("ValidatePath() expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("ValidatePath() unexpected error: %v", err)
				return
			}

			if canonical == "" {
				t.Error("ValidatePath() returned empty canonical path")
			}
		})
	}
}

// TestClose tests that Close can be called multiple times safely.
func TestClose(t *testing.T) {
	sp, _, cleanup := setupTest(t)
	defer cleanup()

	// First close
	err := sp.Close()
	if err != nil {
		t.Errorf("First Close() failed: %v", err)
	}

	// Second close should also succeed
	err = sp.Close()
	if err != nil {
		t.Errorf("Second Close() failed: %v", err)
	}
}

// TestWithAuditLogger tests using a custom audit logger.
func TestWithAuditLogger(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "safepath-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Create SafePath with custom auditor
	aud := audit.NewNoopAuditor()
	sp, err := New(tempDir, WithAuditLogger(aud))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sp.Close()

	// Verify operations work with custom auditor
	err = sp.WriteFile("test.txt", []byte("test"), 0644)
	if err != nil {
		t.Errorf("WriteFile() with custom auditor failed: %v", err)
	}
}

// TestCacheOperations tests cache-related methods.
func TestCacheOperations(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "safepath-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Create SafePath with caching enabled
	sp, err := New(tempDir, WithCacheSize(10))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sp.Close()

	// Validate a path to populate cache
	_, err = sp.ValidatePath("test.txt")
	if err != nil {
		t.Fatalf("ValidatePath() failed: %v", err)
	}

	// Get cache stats
	stats := sp.CacheStats()
	if stats == nil {
		t.Error("CacheStats() returned nil with caching enabled")
	}

	// Clear cache
	sp.ClearCache()

	// Stats should show cleared cache
	stats = sp.CacheStats()
	if stats != nil && stats.Size > 0 {
		t.Error("Cache not cleared after ClearCache()")
	}
}
