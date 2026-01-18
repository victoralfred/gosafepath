//go:build windows

package safepath

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDebugWindowsPath(t *testing.T) {
	// Create temp directory
	tempDir, err := os.MkdirTemp("", "safepath-debug-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	fmt.Printf("DEBUG: tempDir = %q\n", tempDir)
	fmt.Printf("DEBUG: IsAbs(tempDir) = %v\n", filepath.IsAbs(tempDir))
	fmt.Printf("DEBUG: Clean(tempDir) = %q\n", filepath.Clean(tempDir))
	fmt.Printf("DEBUG: VolumeName(tempDir) = %q\n", filepath.VolumeName(tempDir))

	// Try to create SafePath
	sp, err := New(tempDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}
	defer sp.Close()

	// Get the validator's base dir
	baseDir := sp.validator.BaseDir()
	fmt.Printf("DEBUG: validator.BaseDir() = %q\n", baseDir)
	fmt.Printf("DEBUG: IsAbs(baseDir) = %v\n", filepath.IsAbs(baseDir))
	fmt.Printf("DEBUG: VolumeName(baseDir) = %q\n", filepath.VolumeName(baseDir))

	// Try to validate a simple path
	testPath := "test.txt"
	fmt.Printf("DEBUG: testPath = %q\n", testPath)

	canonicalPath, err := sp.validator.ValidatePath(testPath)
	if err != nil {
		fmt.Printf("DEBUG: ValidatePath ERROR: %v\n", err)
		t.Fatalf("ValidatePath failed: %v", err)
	}

	fmt.Printf("DEBUG: canonicalPath = %q\n", canonicalPath)
	fmt.Printf("DEBUG: IsAbs(canonicalPath) = %v\n", filepath.IsAbs(canonicalPath))
	fmt.Printf("DEBUG: VolumeName(canonicalPath) = %q\n", filepath.VolumeName(canonicalPath))

	// Try to write the file
	testContent := []byte("debug test")
	err = sp.WriteFile(testPath, testContent, 0600)
	if err != nil {
		fmt.Printf("DEBUG: WriteFile ERROR: %v\n", err)
		t.Fatalf("WriteFile failed: %v", err)
	}

	t.Logf("DEBUG: Test passed!")
}
