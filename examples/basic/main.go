// Package main demonstrates basic SafePath usage for secure file operations.
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/victoralfred/gowritter/safepath"
)

func main() {
	// Create a temporary directory to use as our base directory (jail)
	baseDir, err := os.MkdirTemp("", "safepath-example-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(baseDir)

	fmt.Printf("Base directory (jail): %s\n\n", baseDir)

	// Create a SafePath instance
	sp, err := safepath.New(baseDir)
	if err != nil {
		log.Fatalf("Failed to create SafePath: %v", err)
	}

	// Example 1: Write a file
	fmt.Println("Example 1: Writing a file")
	err = sp.WriteFile("documents/readme.txt", []byte("Hello, SafePath!"), 0600)
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Println("  ✓ File written successfully")
	}

	// Example 2: Read the file
	fmt.Println("\nExample 2: Reading a file")
	data, err := sp.ReadFile("documents/readme.txt")
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Printf("  ✓ Read %d bytes: %s\n", len(data), string(data))
	}

	// Example 3: Create a directory
	fmt.Println("\nExample 3: Creating a directory")
	err = sp.MkdirAll("documents/reports/2024", 0700)
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Println("  ✓ Directory created successfully")
	}

	// Example 4: List directory contents
	fmt.Println("\nExample 4: Listing directory contents")
	entries, err := sp.ReadDir("documents")
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Printf("  ✓ Found %d entries:\n", len(entries))
		for _, entry := range entries {
			fmt.Printf("    - %s (dir: %v)\n", entry.Name(), entry.IsDir())
		}
	}

	// Example 5: Check if file exists
	fmt.Println("\nExample 5: Checking file existence")
	exists, err := sp.Exists("documents/readme.txt")
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Printf("  ✓ File exists: %v\n", exists)
	}

	// Example 6: Get file information
	fmt.Println("\nExample 6: Getting file information")
	info, err := sp.Stat("documents/readme.txt")
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Printf("  ✓ File size: %d bytes\n", info.Size())
		fmt.Printf("  ✓ Modified: %s\n", info.ModTime())
		fmt.Printf("  ✓ Permissions: %s\n", info.Mode())
	}

	// Example 7: Path traversal attempt (BLOCKED)
	fmt.Println("\nExample 7: Path traversal attempt (should be blocked)")
	_, err = sp.ReadFile("../../../etc/passwd")
	if err != nil {
		fmt.Printf("  ✓ Attack blocked: %v\n", err)
	} else {
		fmt.Println("  ✗ SECURITY WARNING: Attack was not blocked!")
	}

	// Example 8: URL-encoded traversal attempt (BLOCKED)
	fmt.Println("\nExample 8: URL-encoded traversal (should be blocked)")
	sp2, _ := safepath.New(baseDir, safepath.WithBypassDetection(true))
	_, err = sp2.ReadFile("%2e%2e%2f%2e%2e%2fetc%2fpasswd")
	if err != nil {
		fmt.Printf("  ✓ Bypass attack blocked: %v\n", err)
	} else {
		fmt.Println("  ✗ SECURITY WARNING: Bypass was not detected!")
	}

	// Example 9: Walk directory tree
	fmt.Println("\nExample 9: Walking directory tree")
	count := 0
	err = sp.Walk("documents", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		count++
		relPath, _ := filepath.Rel(baseDir, path)
		fmt.Printf("  - %s\n", relPath)
		return nil
	})
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Printf("  ✓ Walked %d paths\n", count)
	}

	// Example 10: Rename a file
	fmt.Println("\nExample 10: Renaming a file")
	err = sp.Rename("documents/readme.txt", "documents/README.md")
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Println("  ✓ File renamed successfully")
	}

	// Example 11: Delete a file
	fmt.Println("\nExample 11: Deleting a file")
	err = sp.Remove("documents/README.md")
	if err != nil {
		fmt.Printf("  Error: %v\n", err)
	} else {
		fmt.Println("  ✓ File deleted successfully")
	}

	fmt.Println("\n✅ All examples completed!")
}
