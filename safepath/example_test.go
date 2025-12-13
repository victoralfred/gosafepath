package safepath_test

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/victoralfred/gowritter/safepath"
	"github.com/victoralfred/gowritter/safepath/audit"
)

// ExampleNew demonstrates creating a new SafePath instance with a base directory.
func ExampleNew() {
	// Create a temporary directory to use as our base directory (jail)
	baseDir, err := os.MkdirTemp("", "safepath-example-")
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(baseDir); err != nil {
			log.Printf("Failed to remove temp dir: %v", err)
		}
	}()

	// Create a SafePath instance
	_, err = safepath.New(baseDir)
	if err != nil {
		log.Fatalf("Failed to create SafePath: %v", err)
	}

	fmt.Println("SafePath created successfully")
	// Output: SafePath created successfully
}

// ExampleSafePath_WriteFile demonstrates secure file writing.
func ExampleSafePath_WriteFile() {
	baseDir, _ := os.MkdirTemp("", "safepath-write-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)

	// Write a file securely
	err := sp.WriteFile("document.txt", []byte("Hello, SafePath!"), 0600)
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Println("File written successfully")
	// Output: File written successfully
}

// ExampleSafePath_ReadFile demonstrates secure file reading.
func ExampleSafePath_ReadFile() {
	baseDir, _ := os.MkdirTemp("", "safepath-read-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)

	// Write a file first
	_ = sp.WriteFile("readme.txt", []byte("Hello, SafePath"), 0600)

	// Read the file securely
	data, err := sp.ReadFile("readme.txt")
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Printf("Read %d bytes\n", len(data))
	// Output: Read 15 bytes
}

// ExampleSafePath_ReadFile_pathTraversal demonstrates path traversal protection.
func ExampleSafePath_ReadFile_pathTraversal() {
	baseDir, _ := os.MkdirTemp("", "safepath-traversal-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)

	// Attempt path traversal (this will be blocked)
	_, err := sp.ReadFile("../../../etc/passwd")
	if err != nil {
		fmt.Println("Path traversal attempt blocked")
	}
	// Output: Path traversal attempt blocked
}

// ExampleSafePath_MkdirAll demonstrates secure directory creation.
func ExampleSafePath_MkdirAll() {
	baseDir, _ := os.MkdirTemp("", "safepath-mkdir-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)

	// Create nested directories securely
	err := sp.MkdirAll("documents/reports/2024", 0700)
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Println("Directories created successfully")
	// Output: Directories created successfully
}

// ExampleSafePath_Exists demonstrates checking file existence.
func ExampleSafePath_Exists() {
	baseDir, _ := os.MkdirTemp("", "safepath-exists-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)
	_ = sp.WriteFile("test.txt", []byte("test"), 0600)

	// Check if file exists
	exists, err := sp.Exists("test.txt")
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Printf("File exists: %v\n", exists)
	// Output: File exists: true
}

// ExampleNew_withOptions demonstrates creating SafePath with custom options.
func ExampleNew_withOptions() {
	baseDir, _ := os.MkdirTemp("", "safepath-options-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	// Create SafePath with custom configuration
	sp, err := safepath.New(baseDir,
		safepath.WithStrictMode(true),
		safepath.WithBypassDetection(true),
		safepath.WithAllowedExtensions(".txt", ".pdf", ".jpg"),
		safepath.WithMaxPathLength(512),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Try to write a file with an allowed extension
	err = sp.WriteFile("document.txt", []byte("Allowed"), 0600)
	if err != nil {
		fmt.Println("Error:", err)
	} else {
		fmt.Println("Allowed extension accepted")
	}

	// Try to write a file with a disallowed extension
	err = sp.WriteFile("script.sh", []byte("Not allowed"), 0600)
	if err != nil {
		fmt.Println("Disallowed extension rejected")
	}

	// Output:
	// Allowed extension accepted
	// Disallowed extension rejected
}

// ExampleNew_withAuditLogging demonstrates using audit logging.
func ExampleNew_withAuditLogging() {
	baseDir, _ := os.MkdirTemp("", "safepath-audit-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	// Create a file for audit logs
	auditLogPath := filepath.Join(baseDir, "audit.log")
	// #nosec G304 -- auditLogPath is constructed from safe MkdirTemp output
	auditFile, err := os.OpenFile(auditLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		_ = auditFile.Close()
	}()

	// Create audit logger
	auditor := audit.NewWriterAuditor(auditFile)

	// Create SafePath with audit logging
	sp, err := safepath.New(baseDir,
		safepath.WithAuditLogger(auditor),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Perform operations (all will be logged)
	_ = sp.WriteFile("test.txt", []byte("test"), 0600)
	_, _ = sp.ReadFile("test.txt")

	fmt.Println("Operations logged to audit file")
	// Output: Operations logged to audit file
}

// ExampleSafePath_Walk demonstrates walking a directory tree securely.
func ExampleSafePath_Walk() {
	baseDir, _ := os.MkdirTemp("", "safepath-walk-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)

	// Create some test files
	_ = sp.MkdirAll("dir1/subdir", 0700)
	_ = sp.WriteFile("dir1/file1.txt", []byte("test"), 0600)
	_ = sp.WriteFile("dir1/subdir/file2.txt", []byte("test"), 0600)

	// Walk the directory tree
	count := 0
	err := sp.Walk("dir1", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		count++
		return nil
	})

	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Printf("Walked %d paths\n", count)
	// Output: Walked 4 paths
}

// ExampleSafePath_Rename demonstrates secure file renaming.
func ExampleSafePath_Rename() {
	baseDir, _ := os.MkdirTemp("", "safepath-rename-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)
	_ = sp.WriteFile("old.txt", []byte("content"), 0600)

	// Rename file securely
	err := sp.Rename("old.txt", "new.txt")
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	// Verify new file exists
	exists, _ := sp.Exists("new.txt")
	fmt.Printf("File renamed: %v\n", exists)
	// Output: File renamed: true
}

// ExampleSafePath_Remove demonstrates secure file deletion.
func ExampleSafePath_Remove() {
	baseDir, _ := os.MkdirTemp("", "safepath-remove-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)
	_ = sp.WriteFile("delete-me.txt", []byte("content"), 0600)

	// Delete file securely
	err := sp.Remove("delete-me.txt")
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	// Verify file is gone
	exists, _ := sp.Exists("delete-me.txt")
	fmt.Printf("File deleted: %v\n", !exists)
	// Output: File deleted: true
}

// ExampleSafePath_Stat demonstrates getting file information securely.
func ExampleSafePath_Stat() {
	baseDir, _ := os.MkdirTemp("", "safepath-stat-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)
	content := []byte("Hello, SafePath")
	_ = sp.WriteFile("info.txt", content, 0600)

	// Get file information
	info, err := sp.Stat("info.txt")
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Printf("File size: %d bytes\n", info.Size())
	// Output: File size: 15 bytes
}

// ExampleSafePath_ReadDir demonstrates listing directory contents securely.
func ExampleSafePath_ReadDir() {
	baseDir, _ := os.MkdirTemp("", "safepath-readdir-")
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	sp, _ := safepath.New(baseDir)

	// Create some files
	_ = sp.WriteFile("file1.txt", []byte("test"), 0600)
	_ = sp.WriteFile("file2.txt", []byte("test"), 0600)
	_ = sp.MkdirAll("subdir", 0700)

	// List directory contents
	entries, err := sp.ReadDir(".")
	if err != nil {
		log.Printf("Error: %v\n", err)
		return
	}

	fmt.Printf("Found %d entries\n", len(entries))
	// Output: Found 3 entries
}
