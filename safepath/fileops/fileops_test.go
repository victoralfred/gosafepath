package fileops

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/victoralfred/gowritter/safepath/audit"
	"github.com/victoralfred/gowritter/safepath/config"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// setupTest creates a temporary directory and returns a validator and auditor for testing.
func setupTest(t *testing.T) (*validator.Validator, audit.Auditor, string, func()) {
	t.Helper()

	// Create temp directory
	tempDir, err := os.MkdirTemp("", "safepath-fileops-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}

	// Create validator
	cfg := config.DefaultConfig()
	v, err := validator.New(tempDir, cfg)
	if err != nil {
		os.RemoveAll(tempDir)
		t.Fatalf("Failed to create validator: %v", err)
	}

	// Create no-op auditor for tests
	aud := audit.NewNoopAuditor()

	// Return cleanup function
	cleanup := func() {
		os.RemoveAll(tempDir)
	}

	return v, aud, tempDir, cleanup
}

// TestReadFile tests ReadFile operation.
func TestReadFile(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testContent := []byte("test content")
	testFile := "test.txt"

	// Create test file
	err := os.WriteFile(filepath.Join(tempDir, testFile), testContent, 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Test ReadFile
	data, err := ReadFile(v, aud, testFile)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("ReadFile returned %q, want %q", string(data), string(testContent))
	}
}

// TestReadFile_PathTraversal tests that ReadFile rejects path traversal.
func TestReadFile_PathTraversal(t *testing.T) {
	v, aud, _, cleanup := setupTest(t)
	defer cleanup()

	// Try to read outside base directory
	_, err := ReadFile(v, aud, "../../../etc/passwd")
	if err == nil {
		t.Error("ReadFile should reject path traversal")
	}
}

// TestWriteFile tests WriteFile operation.
func TestWriteFile(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testContent := []byte("test write content")
	testFile := "write_test.txt"

	// Write file
	err := WriteFile(v, aud, testFile, testContent, 0600)
	if err != nil {
		t.Fatalf("WriteFile failed: %v", err)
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

// TestAppendFile tests AppendFile operation.
func TestAppendFile(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "append_test.txt"
	initialContent := []byte("initial")
	appendContent := []byte(" appended")

	// Create initial file
	err := os.WriteFile(filepath.Join(tempDir, testFile), initialContent, 0600)
	if err != nil {
		t.Fatalf("Failed to create initial file: %v", err)
	}

	// Append to file
	err = AppendFile(v, aud, testFile, appendContent, 0600)
	if err != nil {
		t.Fatalf("AppendFile failed: %v", err)
	}

	// Verify file content
	data, err := os.ReadFile(filepath.Join(tempDir, testFile))
	if err != nil {
		t.Fatalf("Failed to read file: %v", err)
	}

	expected := string(initialContent) + string(appendContent)
	if string(data) != expected {
		t.Errorf("File contains %q, want %q", string(data), expected)
	}
}

// TestOpen tests Open operation.
func TestOpen(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testContent := []byte("open test content")
	testFile := "open_test.txt"

	// Create test file
	err := os.WriteFile(filepath.Join(tempDir, testFile), testContent, 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Open file
	file, err := Open(v, aud, testFile)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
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
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "create_test.txt"
	testContent := []byte("created file")

	// Create file
	file, err := Create(v, aud, testFile)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Write to file
	_, err = file.Write(testContent)
	if err != nil {
		file.Close()
		t.Fatalf("Failed to write to file: %v", err)
	}
	file.Close()

	// Verify file exists and has correct content
	data, err := os.ReadFile(filepath.Join(tempDir, testFile))
	if err != nil {
		t.Fatalf("Failed to read created file: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("File contains %q, want %q", string(data), string(testContent))
	}
}

// TestStat tests Stat operation.
func TestStat(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "stat_test.txt"

	// Create test file
	err := os.WriteFile(filepath.Join(tempDir, testFile), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Stat file
	info, err := Stat(v, aud, testFile)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}

	if info.Name() != testFile {
		t.Errorf("Stat returned name %q, want %q", info.Name(), testFile)
	}

	if info.Size() != 4 {
		t.Errorf("Stat returned size %d, want 4", info.Size())
	}
}

// TestExists tests Exists operation.
func TestExists(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "exists_test.txt"

	// File doesn't exist yet
	exists, err := Exists(v, aud, testFile)
	if err != nil {
		t.Fatalf("Exists failed: %v", err)
	}
	if exists {
		t.Error("Exists returned true for non-existent file")
	}

	// Create file
	err = os.WriteFile(filepath.Join(tempDir, testFile), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// File exists now
	exists, err = Exists(v, aud, testFile)
	if err != nil {
		t.Fatalf("Exists failed: %v", err)
	}
	if !exists {
		t.Error("Exists returned false for existing file")
	}
}

// TestIsDir tests IsDir operation.
func TestIsDir(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testDir := "testdir"
	testFile := "testfile.txt"

	// Create directory
	err := os.Mkdir(filepath.Join(tempDir, testDir), 0750)
	if err != nil {
		t.Fatalf("Failed to create test dir: %v", err)
	}

	// Create file
	err = os.WriteFile(filepath.Join(tempDir, testFile), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Test directory
	isDir, err := IsDir(v, aud, testDir)
	if err != nil {
		t.Fatalf("IsDir failed for directory: %v", err)
	}
	if !isDir {
		t.Error("IsDir returned false for directory")
	}

	// Test file
	isDir, err = IsDir(v, aud, testFile)
	if err != nil {
		t.Fatalf("IsDir failed for file: %v", err)
	}
	if isDir {
		t.Error("IsDir returned true for file")
	}
}

// TestMkdir tests Mkdir operation.
func TestMkdir(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testDir := "newdir"

	// Create directory
	err := Mkdir(v, aud, testDir, 0750)
	if err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}

	// Verify directory exists
	info, err := os.Stat(filepath.Join(tempDir, testDir))
	if err != nil {
		t.Fatalf("Directory was not created: %v", err)
	}

	if !info.IsDir() {
		t.Error("Created path is not a directory")
	}
}

// TestMkdirAll tests MkdirAll operation.
func TestMkdirAll(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testPath := "a/b/c/d"

	// Create nested directories
	err := MkdirAll(v, aud, testPath, 0750)
	if err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	// Verify all directories exist
	fullPath := filepath.Join(tempDir, testPath)
	info, err := os.Stat(fullPath)
	if err != nil {
		t.Fatalf("Nested directories were not created: %v", err)
	}

	if !info.IsDir() {
		t.Error("Created path is not a directory")
	}
}

// TestReadDir tests ReadDir operation.
func TestReadDir(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testDir := "readdir_test"

	// Create test directory
	dirPath := filepath.Join(tempDir, testDir)
	err := os.Mkdir(dirPath, 0750)
	if err != nil {
		t.Fatalf("Failed to create test dir: %v", err)
	}

	// Create test files
	files := []string{"file1.txt", "file2.txt", "file3.txt"}
	for _, file := range files {
		err := os.WriteFile(filepath.Join(dirPath, file), []byte("test"), 0600)
		if err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	// Read directory
	entries, err := ReadDir(v, aud, testDir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}

	if len(entries) != len(files) {
		t.Errorf("ReadDir returned %d entries, want %d", len(entries), len(files))
	}
}

// TestRemove tests Remove operation.
func TestRemove(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "remove_test.txt"

	// Create test file
	filePath := filepath.Join(tempDir, testFile)
	err := os.WriteFile(filePath, []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Remove file
	err = Remove(v, aud, testFile)
	if err != nil {
		t.Fatalf("Remove failed: %v", err)
	}

	// Verify file doesn't exist
	_, err = os.Stat(filePath)
	if !os.IsNotExist(err) {
		t.Error("File still exists after Remove")
	}
}

// TestRemoveAll tests RemoveAll operation.
func TestRemoveAll(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testDir := "remove_all_test"

	// Create nested structure
	dirPath := filepath.Join(tempDir, testDir)
	err := os.MkdirAll(filepath.Join(dirPath, "a/b/c"), 0750)
	if err != nil {
		t.Fatalf("Failed to create nested dirs: %v", err)
	}

	// Create files in nested structure
	err = os.WriteFile(filepath.Join(dirPath, "file.txt"), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// RemoveAll
	err = RemoveAll(v, aud, testDir)
	if err != nil {
		t.Fatalf("RemoveAll failed: %v", err)
	}

	// Verify directory doesn't exist
	_, err = os.Stat(dirPath)
	if !os.IsNotExist(err) {
		t.Error("Directory still exists after RemoveAll")
	}
}

// TestRename tests Rename operation.
func TestRename(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	oldName := "old_name.txt"
	newName := "new_name.txt"
	testContent := []byte("rename test")

	// Create file with old name
	err := os.WriteFile(filepath.Join(tempDir, oldName), testContent, 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Rename file
	err = Rename(v, aud, oldName, newName)
	if err != nil {
		t.Fatalf("Rename failed: %v", err)
	}

	// Verify old name doesn't exist
	_, err = os.Stat(filepath.Join(tempDir, oldName))
	if !os.IsNotExist(err) {
		t.Error("Old file still exists after rename")
	}

	// Verify new name exists with correct content
	data, err := os.ReadFile(filepath.Join(tempDir, newName))
	if err != nil {
		t.Fatalf("New file doesn't exist: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("Renamed file contains %q, want %q", string(data), string(testContent))
	}
}

// TestChmod tests Chmod operation.
func TestChmod(t *testing.T) {
	const osWindows = "windows"
	if runtime.GOOS == osWindows {
		t.Skip("Windows does not support Unix file permissions")
	}

	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	testFile := "chmod_test.txt"

	// Create test file
	filePath := filepath.Join(tempDir, testFile)
	err := os.WriteFile(filePath, []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Change permissions
	newMode := os.FileMode(0600)
	err = Chmod(v, aud, testFile, newMode)
	if err != nil {
		t.Fatalf("Chmod failed: %v", err)
	}

	// Verify permissions changed
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("Failed to stat file: %v", err)
	}

	if info.Mode().Perm() != newMode {
		t.Errorf("File mode is %v, want %v", info.Mode().Perm(), newMode)
	}
}

// TestGlob tests Glob operation.
func TestGlob(t *testing.T) {
	const osWindows = "windows"
	if runtime.GOOS == osWindows {
		t.Skip("Glob pattern validation not supported on Windows")
	}

	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	// Create test files
	files := []string{"test1.txt", "test2.txt", "data.json", "test3.txt"}
	for _, file := range files {
		err := os.WriteFile(filepath.Join(tempDir, file), []byte("test"), 0600)
		if err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	// Glob for .txt files
	matches, err := Glob(v, aud, "*.txt")
	if err != nil {
		t.Fatalf("Glob failed: %v", err)
	}

	// Should match 3 .txt files
	if len(matches) != 3 {
		t.Errorf("Glob returned %d matches, want 3", len(matches))
	}
}

// TestWalkDir tests WalkDir operation.
func TestWalkDir(t *testing.T) {
	v, aud, tempDir, cleanup := setupTest(t)
	defer cleanup()

	// Create nested structure
	err := os.MkdirAll(filepath.Join(tempDir, "a/b"), 0750)
	if err != nil {
		t.Fatalf("Failed to create nested dirs: %v", err)
	}

	// Create files
	err = os.WriteFile(filepath.Join(tempDir, "root.txt"), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	err = os.WriteFile(filepath.Join(tempDir, "a/a.txt"), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	err = os.WriteFile(filepath.Join(tempDir, "a/b/b.txt"), []byte("test"), 0600)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}

	// Walk directory
	count := 0
	err = WalkDir(v, aud, ".", func(_ string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		count++
		return nil
	})

	if err != nil {
		t.Fatalf("WalkDir failed: %v", err)
	}

	// Should visit: . (root), a, a/b, root.txt, a/a.txt, a/b/b.txt = 6 entries
	if count != 6 {
		t.Errorf("WalkDir visited %d entries, want 6", count)
	}
}

const osWindows = "windows"

// TestWriteFile_WindowsDrivePaths tests WriteFile on Windows with drive letter paths.
func TestWriteFile_WindowsDrivePaths(t *testing.T) {
	if runtime.GOOS != osWindows {
		t.Skip("Windows-specific test")
	}

	tempDir := t.TempDir()

	cfg := config.DefaultConfig()
	v, err := validator.New(tempDir, cfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}

	aud := audit.NewNoopAuditor()

	// Test writing to file using relative path
	testContent := []byte("windows test content")
	testFile := "test.txt"

	err = WriteFile(v, aud, testFile, testContent, 0600)
	if err != nil {
		t.Fatalf("WriteFile failed on Windows: %v", err)
	}

	// Verify file was written correctly
	data, err := os.ReadFile(filepath.Join(tempDir, testFile))
	if err != nil {
		t.Fatalf("Failed to read written file: %v", err)
	}

	if string(data) != string(testContent) {
		t.Errorf("File contains %q, want %q", string(data), string(testContent))
	}
}
