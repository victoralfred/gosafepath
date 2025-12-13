// Package safepath_test provides race condition tests for concurrent safety.
// Run with: go test -race
package safepath_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/victoralfred/gowritter/safepath"
)

// TestRace_ConcurrentValidation tests concurrent path validation.
func TestRace_ConcurrentValidation(t *testing.T) {
	baseDir := t.TempDir()

	// Create test file
	testFile := filepath.Join(baseDir, "test.txt")
	if err := os.WriteFile(testFile, []byte("test"), 0600); err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	sp, err := safepath.New(baseDir, safepath.WithCacheSize(100))
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 100
	const numIterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				// Concurrent reads of the same file
				_, _ = sp.ReadFile("test.txt")
			}
		}()
	}

	wg.Wait()
}

// TestRace_ConcurrentCacheAccess tests concurrent cache operations.
func TestRace_ConcurrentCacheAccess(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir,
		safepath.WithCacheSize(100),
	)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 50
	const numPaths = 200

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			// Each goroutine validates many paths
			for j := 0; j < numPaths; j++ {
				path := "file_" + string(rune('0'+(j%10))) + ".txt"
				_, _ = sp.ReadFile(path)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentFileOperations tests concurrent file operations.
func TestRace_ConcurrentFileOperations(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 20
	const numIterations = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 4) // 4 operation types

	// Concurrent reads
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			fileName := "read_test_" + string(rune('0'+(id%10))) + ".txt"
			for j := 0; j < numIterations; j++ {
				_, _ = sp.ReadFile(fileName)
			}
		}(i)
	}

	// Concurrent writes
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			fileName := "write_test_" + string(rune('0'+(id%10))) + ".txt"
			for j := 0; j < numIterations; j++ {
				_ = sp.WriteFile(fileName, []byte("test"), 0600)
			}
		}(i)
	}

	// Concurrent stats
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			fileName := "stat_test_" + string(rune('0'+(id%10))) + ".txt"
			for j := 0; j < numIterations; j++ {
				_, _ = sp.Stat(fileName)
			}
		}(i)
	}

	// Concurrent removes
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			fileName := "remove_test_" + string(rune('0'+(id%10))) + ".txt"
			for j := 0; j < numIterations; j++ {
				// Create then remove
				_ = sp.WriteFile(fileName, []byte("test"), 0600)
				_ = sp.Remove(fileName)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentMixedOperations tests different operations on same file.
func TestRace_ConcurrentMixedOperations(t *testing.T) {
	baseDir := t.TempDir()

	// Create initial file
	testFile := "concurrent.txt"
	if err := os.WriteFile(filepath.Join(baseDir, testFile), []byte("initial"), 0600); err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 5)

	// Readers
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.ReadFile(testFile)
			}
		}()
	}

	// Writers
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			content := []byte("writer_" + string(rune('0'+id)))
			for j := 0; j < numIterations; j++ {
				_ = sp.WriteFile(testFile, content, 0600)
			}
		}(i)
	}

	// Statters
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.Stat(testFile)
			}
		}()
	}

	// Exists checkers
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.Exists(testFile)
			}
		}()
	}

	// IsFile checkers
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.IsFile(testFile)
			}
		}()
	}

	wg.Wait()
}

// TestRace_ConcurrentDirectoryOperations tests concurrent directory operations.
func TestRace_ConcurrentDirectoryOperations(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 20
	const numIterations = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 2)

	// Concurrent directory creation
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			dirName := "dir_" + string(rune('0'+(id%10)))
			for j := 0; j < numIterations; j++ {
				_ = sp.Mkdir(dirName, 0700)
			}
		}(i)
	}

	// Concurrent directory listing
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.ReadDir(".")
			}
		}()
	}

	wg.Wait()
}

// TestRace_ConcurrentRename tests concurrent rename operations.
func TestRace_ConcurrentRename(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			oldName := "rename_old_" + string(rune('0'+id)) + ".txt"
			newName := "rename_new_" + string(rune('0'+id)) + ".txt"

			for j := 0; j < numIterations; j++ {
				// Create source file
				_ = sp.WriteFile(oldName, []byte("test"), 0600)

				// Rename
				_ = sp.Rename(oldName, newName)

				// Rename back
				_ = sp.Rename(newName, oldName)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentCacheClear tests concurrent cache clearing.
func TestRace_ConcurrentCacheClear(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir, safepath.WithCacheSize(100))
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 20
	const numIterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 2)

	// Goroutines validating paths (populating cache)
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				path := "cache_test_" + string(rune('0'+(j%10))) + ".txt"
				_, _ = sp.ReadFile(path)
			}
		}()
	}

	// Goroutines clearing cache
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				sp.ClearCache()
			}
		}()
	}

	wg.Wait()
}

// TestRace_ConcurrentCacheStats tests concurrent cache statistics access.
func TestRace_ConcurrentCacheStats(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir, safepath.WithCacheSize(100))
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 20
	const numIterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 2)

	// Goroutines performing operations
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.ReadFile("test.txt")
			}
		}()
	}

	// Goroutines reading cache stats
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_ = sp.CacheStats()
			}
		}()
	}

	wg.Wait()
}

// TestRace_TOCTOU_FileModification tests Time-of-check/Time-of-use scenarios.
func TestRace_TOCTOU_FileModification(t *testing.T) {
	baseDir := t.TempDir()

	// Create initial file
	testFile := "toctou.txt"
	if err := os.WriteFile(filepath.Join(baseDir, testFile), []byte("initial"), 0600); err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 2)

	// Goroutines checking then reading
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				// Check if exists
				exists, _ := sp.Exists(testFile)
				if exists {
					// Try to read (file might be modified/deleted between check and use)
					_, _ = sp.ReadFile(testFile)
				}
			}
		}()
	}

	// Goroutines modifying the file
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				content := []byte("modified_" + string(rune('0'+id)))
				_ = sp.WriteFile(testFile, content, 0600)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentGlob tests concurrent Glob operations.
func TestRace_ConcurrentGlob(t *testing.T) {
	baseDir := t.TempDir()

	// Create test files
	for i := 0; i < 10; i++ {
		fileName := "glob_test_" + string(rune('0'+i)) + ".txt"
		if err := os.WriteFile(filepath.Join(baseDir, fileName), []byte("test"), 0600); err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 20
	const numIterations = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				_, _ = sp.Glob("*.txt")
			}
		}()
	}

	wg.Wait()
}

// TestRace_ConcurrentWalk tests concurrent Walk operations.
func TestRace_ConcurrentWalk(t *testing.T) {
	baseDir := t.TempDir()

	// Create directory structure
	dirs := []string{"a", "b", "c"}
	for _, dir := range dirs {
		if err := os.Mkdir(filepath.Join(baseDir, dir), 0700); err != nil {
			t.Fatalf("Failed to create directory: %v", err)
		}
		// Create files in each directory
		for i := 0; i < 5; i++ {
			fileName := filepath.Join(baseDir, dir, "file_"+string(rune('0'+i))+".txt")
			if err := os.WriteFile(fileName, []byte("test"), 0600); err != nil {
				t.Fatalf("Failed to create file: %v", err)
			}
		}
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 20

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				count := 0
				_ = sp.Walk(".", func(path string, info os.FileInfo, err error) error {
					count++
					return nil
				})
			}
		}()
	}

	wg.Wait()
}

// TestRace_ConcurrentTruncate tests concurrent Truncate operations.
func TestRace_ConcurrentTruncate(t *testing.T) {
	baseDir := t.TempDir()

	// Create test files
	for i := 0; i < 5; i++ {
		fileName := "truncate_test_" + string(rune('0'+i)) + ".txt"
		content := []byte("This is a test file with some content that will be truncated")
		if err := os.WriteFile(filepath.Join(baseDir, fileName), content, 0600); err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			fileName := "truncate_test_" + string(rune('0'+(id%5))) + ".txt"
			for j := 0; j < numIterations; j++ {
				// Truncate to different sizes
				size := int64(j % 100)
				_ = sp.Truncate(fileName, size)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentValidationWithTraversal tests concurrent validation with attacks.
func TestRace_ConcurrentValidationWithTraversal(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir,
		safepath.WithBypassDetection(true),
		safepath.WithCacheSize(100),
	)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 50
	const numIterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// Mix of safe and malicious paths
	paths := []string{
		"safe.txt",
		"../../../etc/passwd",
		"%2e%2e%2f",
		"\x00malicious",
		"normal/path/file.txt",
		"test\x00.txt",
		"..\\..\\windows\\system32",
	}

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numIterations; j++ {
				path := paths[j%len(paths)]
				_, _ = sp.ReadFile(path)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentRemoveAll tests concurrent RemoveAll operations.
func TestRace_ConcurrentRemoveAll(t *testing.T) {
	baseDir := t.TempDir()

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 20

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			dirName := "removeall_test_" + string(rune('0'+id))

			for j := 0; j < numIterations; j++ {
				// Create directory structure
				_ = sp.MkdirAll(dirName+"/sub1/sub2", 0700)

				// Create files
				_ = sp.WriteFile(dirName+"/file1.txt", []byte("test"), 0600)
				_ = sp.WriteFile(dirName+"/sub1/file2.txt", []byte("test"), 0600)
				_ = sp.WriteFile(dirName+"/sub1/sub2/file3.txt", []byte("test"), 0600)

				// Remove all
				_ = sp.RemoveAll(dirName)
			}
		}(i)
	}

	wg.Wait()
}

// TestRace_ConcurrentChmod tests concurrent Chmod operations.
func TestRace_ConcurrentChmod(t *testing.T) {
	baseDir := t.TempDir()

	// Create test files
	for i := 0; i < 5; i++ {
		fileName := "chmod_test_" + string(rune('0'+i)) + ".txt"
		if err := os.WriteFile(filepath.Join(baseDir, fileName), []byte("test"), 0600); err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		t.Fatalf("Failed to create SafePath: %v", err)
	}

	const numGoroutines = 10
	const numIterations = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	modes := []os.FileMode{0600, 0400, 0644, 0444}

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			fileName := "chmod_test_" + string(rune('0'+(id%5))) + ".txt"
			for j := 0; j < numIterations; j++ {
				mode := modes[j%len(modes)]
				_ = sp.Chmod(fileName, mode)
			}
		}(i)
	}

	wg.Wait()
}
