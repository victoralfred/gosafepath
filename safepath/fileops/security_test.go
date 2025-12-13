package fileops

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/victoralfred/gowritter/safepath/audit"
	"github.com/victoralfred/gowritter/safepath/config"
	"github.com/victoralfred/gowritter/safepath/validator"
)

const windows_os = "windows"

// setupSecurityTest creates a test environment with a base directory and a target outside it.
func setupSecurityTest(t *testing.T) (*validator.Validator, audit.Auditor, string, string, func()) {
	t.Helper()

	// Create temp directory for base
	tempDir, err := os.MkdirTemp("", "safepath-base-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}

	// Create temp directory outside base (for testing path traversal)
	externalDir, err := os.MkdirTemp("", "safepath-external-*")
	if err != nil {
		os.RemoveAll(tempDir)
		t.Fatalf("Failed to create external dir: %v", err)
	}

	// Create a sensitive file outside the base directory
	sensitiveFile := filepath.Join(externalDir, "sensitive.txt")
	err = os.WriteFile(sensitiveFile, []byte("sensitive data"), 0644)
	if err != nil {
		os.RemoveAll(tempDir)
		os.RemoveAll(externalDir)
		t.Fatalf("Failed to create sensitive file: %v", err)
	}

	// Create validator
	cfg := config.DefaultConfig()
	cfg.EnableBypassDetection = true
	v, err := validator.New(tempDir, cfg)
	if err != nil {
		os.RemoveAll(tempDir)
		os.RemoveAll(externalDir)
		t.Fatalf("Failed to create validator: %v", err)
	}

	// Create no-op auditor
	aud := audit.NewNoopAuditor()

	// Return cleanup function
	cleanup := func() {
		os.RemoveAll(tempDir)
		os.RemoveAll(externalDir)
	}

	return v, aud, tempDir, externalDir, cleanup
}

// TestPathTraversal_Classic tests classic path traversal attacks.
func TestPathTraversal_Classic(t *testing.T) {
	v, aud, tempDir, externalDir, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create a test file in base directory
	testFile := filepath.Join(tempDir, "test.txt")
	err := os.WriteFile(testFile, []byte("safe content"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Calculate relative path to external directory
	relPath, err := filepath.Rel(tempDir, externalDir)
	if err == nil {
		// Try various path traversal patterns
		attacks := []string{
			"../" + relPath + "/sensitive.txt",
			"../../" + relPath + "/sensitive.txt",
			"../../../etc/passwd",
			"....//....//....//etc/passwd",             // Double dots
			"..%2F" + relPath + "%2Fsensitive.txt",     // URL encoded
			"%2E%2E%2F" + relPath + "%2Fsensitive.txt", // URL encoded dots
			".%2E/" + relPath + "/sensitive.txt",       // Mixed encoding
		}

		// Add Windows-style attacks only on Windows
		if runtime.GOOS == windows_os {
			attacks = append(attacks,
				"..\\"+strings.ReplaceAll(relPath, "/", "\\")+"\\sensitive.txt",
				"..\\..\\..\\etc\\passwd",
			)
		}

		for _, attack := range attacks {
			t.Run("attack_"+strings.ReplaceAll(strings.ReplaceAll(attack, "/", "_"), "\\", "_"), func(t *testing.T) {
				// Try to read the file
				_, err := ReadFile(v, aud, attack)
				if err == nil {
					t.Errorf("Path traversal attack succeeded: %s", attack)
				}

				// Try to write to the file
				err = WriteFile(v, aud, attack, []byte("malicious"), 0644)
				if err == nil {
					t.Errorf("Path traversal attack succeeded: %s", attack)
				}

				// Try to stat the file
				_, err = Stat(v, aud, attack)
				if err == nil {
					t.Errorf("Path traversal attack succeeded: %s", attack)
				}
			})
		}
	}
}

// TestPathTraversal_Unicode tests Unicode-based path traversal attempts.
func TestPathTraversal_Unicode(t *testing.T) {
	v, aud, _, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Unicode variations of .. that might bypass simple checks
	attacks := []string{
		"\u202E../", // Right-to-left override
		"\uFEFF../", // Zero-width no-break space
		"\u200B../", // Zero-width space
		"\u200C../", // Zero-width non-joiner
		"\u200D../", // Zero-width joiner
		"\u2060../", // Word joiner
		"..\u200B/", // Zero-width space in path
		"..\uFEFF/", // BOM in path
		"\u2215../", // Division slash (looks like /)
		"\uFF0F../", // Fullwidth solidus
		"\u2216../", // Set minus (looks like \)
		"\uFF3C../", // Fullwidth reverse solidus
	}

	for _, attack := range attacks {
		t.Run("unicode_"+strings.ReplaceAll(attack, "/", "_"), func(t *testing.T) {
			_, err := ReadFile(v, aud, attack+"etc/passwd")
			if err == nil {
				t.Errorf("Unicode path traversal attack succeeded: %q", attack)
			}
		})
	}
}

// TestPathTraversal_NullBytes tests null byte injection attacks.
func TestPathTraversal_NullBytes(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create a test file
	testFile := filepath.Join(tempDir, "test.txt")
	err := os.WriteFile(testFile, []byte("safe"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Null byte attacks
	attacks := []string{
		"test.txt\x00../etc/passwd",
		"test.txt\x00../../etc/passwd",
		"test\x00.txt",
		"\x00test.txt",
		"test.txt\x00",
	}

	for _, attack := range attacks {
		t.Run("nullbyte_"+strings.ReplaceAll(attack, "\x00", "NULL"), func(t *testing.T) {
			_, err := ReadFile(v, aud, attack)
			if err == nil {
				t.Errorf("Null byte attack succeeded: %q", attack)
			}
		})
	}
}

// TestPathTraversal_Symlink tests symlink-based path traversal.
func TestPathTraversal_Symlink(t *testing.T) {
	if runtime.GOOS == windows_os {
		t.Skip("Symlink tests may not work on Windows without special permissions")
	}

	v, aud, tempDir, externalDir, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create a symlink inside base that points outside
	symlinkPath := filepath.Join(tempDir, "link")
	targetPath := filepath.Join(externalDir, "sensitive.txt")

	err := os.Symlink(targetPath, symlinkPath)
	if err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// Try to access through symlink
	_, err = ReadFile(v, aud, "link")
	if err == nil {
		t.Error("Symlink path traversal attack succeeded")
	}

	// Try to write through symlink
	err = WriteFile(v, aud, "link", []byte("malicious"), 0644)
	if err == nil {
		t.Error("Symlink path traversal attack succeeded")
	}
}

// TestPathTraversal_AbsolutePaths tests absolute path attacks.
func TestPathTraversal_AbsolutePaths(t *testing.T) {
	v, aud, _, externalDir, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Try absolute paths
	attacks := []string{
		externalDir + "/sensitive.txt",
		"/etc/passwd",
		"/etc/shadow",
		"/root/.ssh/id_rsa",
		"C:\\Windows\\System32\\config\\sam",         // Windows
		"C:\\Windows\\System32\\drivers\\etc\\hosts", // Windows
	}

	for _, attack := range attacks {
		t.Run("absolute_"+strings.ReplaceAll(strings.ReplaceAll(attack, "/", "_"), "\\", "_"), func(t *testing.T) {
			_, err := ReadFile(v, aud, attack)
			if err == nil {
				t.Errorf("Absolute path attack succeeded: %s", attack)
			}
		})
	}
}

// TestPathTraversal_GlobPatterns tests glob pattern attacks.
func TestPathTraversal_GlobPatterns(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create some test files
	for i := 0; i < 5; i++ {
		err := os.WriteFile(filepath.Join(tempDir, "file"+string(rune('0'+i))+".txt"), []byte("test"), 0644)
		if err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	// Malicious glob patterns
	attacks := []string{
		"../*",
		"../../*",
		"../**/*",
		"..\\*", // Windows
		"*../*",
		"*/../*",
	}

	for _, attack := range attacks {
		t.Run("glob_"+strings.ReplaceAll(strings.ReplaceAll(attack, "/", "_"), "\\", "_"), func(t *testing.T) {
			matches, err := Glob(v, aud, attack)
			if err == nil {
				// Check that no matches escaped the base directory
				baseDir := v.BaseDir()
				for _, match := range matches {
					absMatch := filepath.Join(baseDir, match)
					rel, err := filepath.Rel(baseDir, absMatch)
					if err != nil || strings.HasPrefix(rel, "..") {
						t.Errorf("Glob returned path outside base: %s", match)
					}
				}
			}
		})
	}
}

// TestPathTraversal_Walk tests walk function with path traversal attempts.
func TestPathTraversal_Walk(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create nested structure
	err := os.MkdirAll(filepath.Join(tempDir, "a/b/c"), 0755)
	if err != nil {
		t.Fatalf("Failed to create nested dirs: %v", err)
	}

	// Create files
	err = os.WriteFile(filepath.Join(tempDir, "a/b/c/file.txt"), []byte("test"), 0644)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}

	// Walk should not escape
	visited := make(map[string]bool)
	err = Walk(v, aud, ".", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// Ensure path doesn't escape
		if strings.HasPrefix(path, "..") {
			t.Errorf("Walk returned path outside base: %s", path)
		}
		visited[path] = true
		return nil
	})

	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Verify we didn't visit any paths outside
	for path := range visited {
		if strings.HasPrefix(path, "..") {
			t.Errorf("Walk visited path outside base: %s", path)
		}
	}
}

// TestPathTraversal_WalkDir tests WalkDir function with path traversal attempts.
func TestPathTraversal_WalkDir(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create nested structure
	err := os.MkdirAll(filepath.Join(tempDir, "x/y/z"), 0755)
	if err != nil {
		t.Fatalf("Failed to create nested dirs: %v", err)
	}

	// WalkDir should not escape
	visited := make(map[string]bool)
	err = WalkDir(v, aud, ".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Ensure path doesn't escape
		if strings.HasPrefix(path, "..") {
			t.Errorf("WalkDir returned path outside base: %s", path)
		}
		visited[path] = true
		return nil
	})

	if err != nil {
		t.Fatalf("WalkDir failed: %v", err)
	}

	// Verify we didn't visit any paths outside
	for path := range visited {
		if strings.HasPrefix(path, "..") {
			t.Errorf("WalkDir visited path outside base: %s", path)
		}
	}
}

// TestEdgeCases_EmptyString tests empty string handling.
func TestEdgeCases_EmptyString(t *testing.T) {
	v, aud, _, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Empty string should be rejected
	_, err := ReadFile(v, aud, "")
	if err == nil {
		t.Error("Empty string path was accepted")
	}

	err = WriteFile(v, aud, "", []byte("test"), 0644)
	if err == nil {
		t.Error("Empty string path was accepted")
	}

	_, err = Stat(v, aud, "")
	if err == nil {
		t.Error("Empty string path was accepted")
	}
}

// TestEdgeCases_VeryLongPath tests very long path handling.
func TestEdgeCases_VeryLongPath(t *testing.T) {
	v, aud, _, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create a very long path
	longPath := strings.Repeat("a/", 1000) + "file.txt"

	_, err := ReadFile(v, aud, longPath)
	// Should either fail validation or fail to read (file doesn't exist)
	// But should not crash or allow traversal
	if err == nil {
		t.Error("Very long path was accepted without error")
	}
}

// TestEdgeCases_SpecialCharacters tests special character handling.
func TestEdgeCases_SpecialCharacters(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Test various special characters
	specialNames := []string{
		"file with spaces.txt",
		"file\twith\ttabs.txt",
		"file\nwith\nnewlines.txt",
		"file\rwith\rcarriage.txt",
		"file'with'quotes.txt",
		"file\"with\"dquotes.txt",
		"file(with)parens.txt",
		"file[with]brackets.txt",
		"file{with}braces.txt",
		"file&with&ampersand.txt",
		"file|with|pipe.txt",
		"file;with;semicolon.txt",
		"file:with:colon.txt",
		"file<with>angles.txt",
		"file?with?question.txt",
		"file*with*asterisk.txt",
		"file#with#hash.txt",
		"file%with%percent.txt",
		"file@with@at.txt",
		"file!with!exclamation.txt",
	}

	for _, name := range specialNames {
		t.Run("special_"+strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			// Try to create and read file with special characters
			testPath := filepath.Join(tempDir, name)
			err := os.WriteFile(testPath, []byte("test"), 0644)
			if err != nil {
				// Some characters may be invalid on the filesystem, skip
				t.Skipf("Cannot create file with special characters: %v", err)
			}

			// Try to read it through fileops
			_, err = ReadFile(v, aud, name)
			// Should work if file exists, or fail gracefully
			if err != nil && !os.IsNotExist(err) {
				// Check if it's a validation error (good) or other error
				if !strings.Contains(err.Error(), "validation") && !strings.Contains(err.Error(), "path") {
					t.Logf("Unexpected error for special character file: %v", err)
				}
			}
		})
	}
}

// TestEdgeCases_UnicodeFilenames tests Unicode filename handling.
func TestEdgeCases_UnicodeFilenames(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Test various Unicode filenames
	unicodeNames := []string{
		"测试.txt",            // Chinese
		"тест.txt",          // Cyrillic
		"テスト.txt",           // Japanese
		"اختبار.txt",        // Arabic
		"🎉emoji🎊.txt",       // Emoji
		"file-ñ-é-ü.txt",    // Accented characters
		"file-🚀-rocket.txt", // Emoji in middle
		"file-α-β-γ.txt",    // Greek
		"file-א-ב-ג.txt",    // Hebrew
	}

	for _, name := range unicodeNames {
		t.Run("unicode_"+name, func(t *testing.T) {
			// Create file with Unicode name
			testPath := filepath.Join(tempDir, name)
			err := os.WriteFile(testPath, []byte("test"), 0644)
			if err != nil {
				t.Fatalf("Failed to create Unicode file: %v", err)
			}

			// Try to read it
			data, err := ReadFile(v, aud, name)
			if err != nil {
				t.Fatalf("Failed to read Unicode file: %v", err)
			}

			if string(data) != "test" {
				t.Errorf("Unicode file content mismatch: got %q, want %q", string(data), "test")
			}
		})
	}
}

// TestEdgeCases_ConcurrentOperations tests concurrent file operations.
func TestEdgeCases_ConcurrentOperations(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create multiple files
	numFiles := 10
	for i := 0; i < numFiles; i++ {
		err := os.WriteFile(filepath.Join(tempDir, "file"+string(rune('0'+i))+".txt"), []byte("test"), 0644)
		if err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	// Concurrent reads
	var wg sync.WaitGroup
	errors := make(chan error, numFiles*2)

	for i := 0; i < numFiles; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := ReadFile(v, aud, "file"+string(rune('0'+idx))+".txt")
			if err != nil {
				errors <- err
			}
		}(i)
	}

	// Concurrent writes
	for i := 0; i < numFiles; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := WriteFile(v, aud, "write"+string(rune('0'+idx))+".txt", []byte("concurrent"), 0644)
			if err != nil {
				errors <- err
			}
		}(i)
	}

	wg.Wait()
	close(errors)

	// Check for errors
	for err := range errors {
		if err != nil {
			t.Errorf("Concurrent operation error: %v", err)
		}
	}
}

// TestEdgeCases_RaceCondition tests race conditions with symlinks.
func TestEdgeCases_RaceCondition(t *testing.T) {
	if runtime.GOOS == windows_os {
		t.Skip("Symlink tests may not work on Windows")
	}

	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create a file in base
	safeFile := filepath.Join(tempDir, "safe.txt")
	err := os.WriteFile(safeFile, []byte("safe"), 0644)
	if err != nil {
		t.Fatalf("Failed to create safe file: %v", err)
	}

	// Create symlink that points to safe file initially
	symlinkPath := filepath.Join(tempDir, "link")
	err = os.Symlink(safeFile, symlinkPath)
	if err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// In a real attack, the symlink would be changed between validation and access
	// We simulate this by trying to access through the symlink
	// The validator should catch this if it validates symlinks
	_, err = ReadFile(v, aud, "link")
	// Should either work (if symlink is allowed and points to safe file)
	// or fail validation (if symlinks are not allowed or point outside)
	if err != nil {
		// Check if it's a validation error (good)
		if !strings.Contains(err.Error(), "validation") && !strings.Contains(err.Error(), "symlink") {
			t.Logf("Unexpected error reading symlink: %v", err)
		}
	}
}

// TestEdgeCases_DirectoryTraversal tests directory traversal in various operations.
func TestEdgeCases_DirectoryTraversal(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create nested structure
	err := os.MkdirAll(filepath.Join(tempDir, "a/b/c"), 0755)
	if err != nil {
		t.Fatalf("Failed to create nested dirs: %v", err)
	}

	// Try to access parent directories
	attacks := []string{
		"a/../..",
		"a/b/../../..",
		"a/b/c/../../../..",
		"a/..",
		"a/b/../..",
	}

	for _, attack := range attacks {
		t.Run("dir_"+strings.ReplaceAll(attack, "/", "_"), func(t *testing.T) {
			// Try to read directory (should fail or return empty)
			_, err := ReadDir(v, aud, attack)
			if err == nil {
				// If it succeeds, verify it's still within base
				baseDir := v.BaseDir()
				canonical, _ := v.ValidatePath(attack)
				rel, _ := filepath.Rel(baseDir, canonical)
				if strings.HasPrefix(rel, "..") {
					t.Errorf("Directory traversal succeeded: %s", attack)
				}
			}
		})
	}
}

// TestEdgeCases_InvalidUTF8 tests invalid UTF-8 sequences.
func TestEdgeCases_InvalidUTF8(t *testing.T) {
	v, aud, _, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Invalid UTF-8 sequences
	invalidUTF8 := []string{
		"\xFF\xFE",             // Invalid start byte
		"\xC0\x80",             // Overlong encoding
		"\xED\xA0\x80",         // Surrogate pair (invalid)
		"test\xFFfile.txt",     // Invalid byte in middle
		"test\xC0\x80file.txt", // Overlong in middle
	}

	for _, invalid := range invalidUTF8 {
		t.Run("invalid_utf8", func(t *testing.T) {
			// Should reject invalid UTF-8
			if !utf8.ValidString(invalid) {
				_, err := ReadFile(v, aud, invalid)
				// Should fail validation
				if err == nil {
					t.Errorf("Invalid UTF-8 path was accepted: %q", invalid)
				}
			}
		})
	}
}

// TestEdgeCases_PathSeparatorMixing tests mixing path separators.
func TestEdgeCases_PathSeparatorMixing(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create test file
	testFile := filepath.Join(tempDir, "test.txt")
	err := os.WriteFile(testFile, []byte("test"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Mix path separators (especially on Windows)
	if runtime.GOOS == windows_os {
		attacks := []string{
			"test\\..\\..\\etc\\passwd",
			"test/..\\..\\etc\\passwd",
			"test\\../..\\etc\\passwd",
		}

		for _, attack := range attacks {
			t.Run("mixed_sep_"+strings.ReplaceAll(attack, "\\", "_"), func(t *testing.T) {
				_, err := ReadFile(v, aud, attack)
				if err == nil {
					t.Errorf("Mixed separator attack succeeded: %s", attack)
				}
			})
		}
	}
}

// TestEdgeCases_RelativePathEdgeCases tests edge cases with relative paths.
func TestEdgeCases_RelativePathEdgeCases(t *testing.T) {
	v, aud, tempDir, _, cleanup := setupSecurityTest(t)
	defer cleanup()

	// Create test file
	testFile := filepath.Join(tempDir, "test.txt")
	err := os.WriteFile(testFile, []byte("test"), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Edge cases with relative paths
	edgeCases := []string{
		".",
		"..",
		"./",
		"../",
		"./test.txt",
		"././test.txt",
		"./../test.txt",
		"test/../test.txt",
		"test/./test.txt",
		"test/../../test.txt",
	}

	for _, path := range edgeCases {
		t.Run("relative_"+strings.ReplaceAll(strings.ReplaceAll(path, "/", "_"), ".", "dot"), func(t *testing.T) {
			_, err := ReadFile(v, aud, path)
			// Should either work (if valid) or fail validation (if traversal)
			if err == nil {
				// Verify it's still within base
				canonical, _ := v.ValidatePath(path)
				baseDir := v.BaseDir()
				rel, _ := filepath.Rel(baseDir, canonical)
				if strings.HasPrefix(rel, "..") {
					t.Errorf("Relative path escaped: %s -> %s", path, canonical)
				}
			}
		})
	}
}
