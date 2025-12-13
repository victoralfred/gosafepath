// Package main demonstrates advanced SafePath features including custom audit logging,
// configuration management, symlink handling, and multi-tenant isolation.
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/victoralfred/gowritter/safepath"
	"github.com/victoralfred/gowritter/safepath/audit"
	"github.com/victoralfred/gowritter/safepath/config"
)

// CustomAuditor implements a custom audit logger
type CustomAuditor struct {
	mu     sync.Mutex
	events []string
}

func NewCustomAuditor() *CustomAuditor {
	return &CustomAuditor{
		events: make([]string, 0),
	}
}

func (a *CustomAuditor) LogAccess(event *audit.AccessEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()

	msg := fmt.Sprintf("[ACCESS] %s: %s -> %s (success: %v)",
		event.Timestamp.Format("15:04:05"),
		event.Operation,
		event.Path,
		event.Success,
	)
	a.events = append(a.events, msg)
	log.Println(msg)
}

func (a *CustomAuditor) LogViolation(event *audit.ViolationEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()

	msg := fmt.Sprintf("[VIOLATION] %s: %s - %s (path: %s)",
		event.Timestamp.Format("15:04:05"),
		event.AttemptedOp,
		event.Reason,
		event.Path,
	)
	a.events = append(a.events, msg)
	log.Println(msg)
}

func (a *CustomAuditor) LogError(event *audit.ErrorEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()

	msg := fmt.Sprintf("[ERROR] %s: %s - %v",
		event.Timestamp.Format("15:04:05"),
		event.Operation,
		event.Err,
	)
	a.events = append(a.events, msg)
	log.Println(msg)
}

func (a *CustomAuditor) GetEvents() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.events...)
}

func main() {
	fmt.Println("=== SafePath Advanced Examples ===\n")

	// Example 1: Custom Configuration
	example1_CustomConfiguration()

	// Example 2: Custom Audit Logging
	example2_CustomAuditLogging()

	// Example 3: Multi-Tenant Isolation
	example3_MultiTenantIsolation()

	// Example 4: Symlink Handling
	example4_SymlinkHandling()

	// Example 5: Performance Optimization with Caching
	example5_PerformanceOptimization()

	// Example 6: Extension Management
	example6_ExtensionManagement()

	// Example 7: Concurrent Operations
	example7_ConcurrentOperations()

	fmt.Println("\n✅ All advanced examples completed!")
}

func example1_CustomConfiguration() {
	fmt.Println("Example 1: Custom Configuration")
	fmt.Println("--------------------------------")

	baseDir, _ := os.MkdirTemp("", "safepath-config-")
	defer os.RemoveAll(baseDir)

	// Create custom config
	cfg := config.DefaultConfig()
	cfg.StrictMode = true
	cfg.EnableBypassDetection = true
	cfg.MaxPathLength = 512
	cfg.AllowAbsolutePaths = false
	cfg.AllowedExtensions = []string{".txt", ".log"}

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		log.Fatalf("Invalid config: %v", err)
	}

	// Create SafePath with custom config
	sp, err := safepath.New(baseDir,
		safepath.WithStrictMode(true),
		safepath.WithBypassDetection(true),
		safepath.WithMaxPathLength(512),
		safepath.WithAllowedExtensions(".txt", ".log"),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Test with allowed extension
	err = sp.WriteFile("document.txt", []byte("Allowed"), 0600)
	if err != nil {
		fmt.Printf("  ✗ Error: %v\n", err)
	} else {
		fmt.Println("  ✓ .txt file created successfully")
	}

	// Test with disallowed extension
	err = sp.WriteFile("script.sh", []byte("Not allowed"), 0600)
	if err != nil {
		fmt.Printf("  ✓ Blocked disallowed extension: %v\n", err)
	}

	fmt.Println()
}

func example2_CustomAuditLogging() {
	fmt.Println("Example 2: Custom Audit Logging")
	fmt.Println("--------------------------------")

	baseDir, _ := os.MkdirTemp("", "safepath-audit-")
	defer os.RemoveAll(baseDir)

	// Create custom auditor
	auditor := NewCustomAuditor()

	// Create SafePath with custom auditor
	sp, _ := safepath.New(baseDir,
		safepath.WithAuditLogger(auditor),
	)

	// Perform some operations
	sp.WriteFile("file1.txt", []byte("test"), 0600)
	sp.ReadFile("file1.txt")
	sp.ReadFile("nonexistent.txt")     // Will fail
	sp.ReadFile("../../../etc/passwd") // Will be blocked

	// Print audit log
	fmt.Println("  Audit Log:")
	for _, event := range auditor.GetEvents() {
		fmt.Printf("    %s\n", event)
	}

	fmt.Println()
}

func example3_MultiTenantIsolation() {
	fmt.Println("Example 3: Multi-Tenant Isolation")
	fmt.Println("----------------------------------")

	baseDir, _ := os.MkdirTemp("", "safepath-multitenant-")
	defer os.RemoveAll(baseDir)

	// Create tenant directories
	tenants := []string{"tenant1", "tenant2", "tenant3"}
	tenantPaths := make(map[string]*safepath.SafePath)

	for _, tenant := range tenants {
		tenantDir := filepath.Join(baseDir, tenant)
		os.MkdirAll(tenantDir, 0700)

		sp, _ := safepath.New(tenantDir,
			safepath.WithStrictMode(true),
		)
		tenantPaths[tenant] = sp

		// Create tenant-specific file
		sp.WriteFile("data.txt", []byte(fmt.Sprintf("Data for %s", tenant)), 0600)
		fmt.Printf("  ✓ Created isolated space for %s\n", tenant)
	}

	// Try to access another tenant's data (should fail)
	fmt.Println("\n  Testing isolation:")
	sp1 := tenantPaths["tenant1"]
	_, err := sp1.ReadFile("../tenant2/data.txt")
	if err != nil {
		fmt.Printf("  ✓ Cross-tenant access blocked: %v\n", err)
	} else {
		fmt.Println("  ✗ SECURITY WARNING: Cross-tenant access allowed!")
	}

	fmt.Println()
}

func example4_SymlinkHandling() {
	fmt.Println("Example 4: Symlink Handling")
	fmt.Println("----------------------------")

	if os.Getenv("GOOS") == "windows" {
		fmt.Println("  Skipped on Windows")
		fmt.Println()
		return
	}

	baseDir, _ := os.MkdirTemp("", "safepath-symlink-")
	defer os.RemoveAll(baseDir)

	// Create a file and symlink within jail
	targetFile := filepath.Join(baseDir, "target.txt")
	os.WriteFile(targetFile, []byte("Target content"), 0600)

	symlink := filepath.Join(baseDir, "link.txt")
	os.Symlink(targetFile, symlink)

	// Test 1: Symlinks not allowed (default)
	sp1, _ := safepath.New(baseDir)
	_, err := sp1.ReadFile("link.txt")
	if err != nil {
		fmt.Printf("  ✓ Symlink blocked (default): %v\n", err)
	}

	// Test 2: Symlinks allowed
	sp2, _ := safepath.New(baseDir,
		safepath.WithSymlinks(true),
		safepath.WithFollowSymlinks(true),
	)
	data, err := sp2.ReadFile("link.txt")
	if err != nil {
		fmt.Printf("  ✗ Error: %v\n", err)
	} else {
		fmt.Printf("  ✓ Symlink allowed: read %d bytes\n", len(data))
	}

	// Test 3: Symlink escape attempt
	escapeTarget := filepath.Join(filepath.Dir(baseDir), "outside.txt")
	os.WriteFile(escapeTarget, []byte("Outside jail"), 0600)
	defer os.Remove(escapeTarget)

	escapeLink := filepath.Join(baseDir, "escape.txt")
	os.Symlink(escapeTarget, escapeLink)

	_, err = sp2.ReadFile("escape.txt")
	if err != nil {
		fmt.Printf("  ✓ Symlink escape blocked: %v\n", err)
	} else {
		fmt.Println("  ✗ SECURITY WARNING: Symlink escape allowed!")
	}

	fmt.Println()
}

func example5_PerformanceOptimization() {
	fmt.Println("Example 5: Performance Optimization with Caching")
	fmt.Println("-------------------------------------------------")

	baseDir, _ := os.MkdirTemp("", "safepath-perf-")
	defer os.RemoveAll(baseDir)

	// Create SafePath with caching enabled
	sp, _ := safepath.New(baseDir,
		safepath.WithCacheSize(1000),
	)

	// Create test file
	sp.WriteFile("test.txt", []byte("Test data"), 0600)

	// Benchmark: First access (cache miss)
	start := time.Now()
	for i := 0; i < 1000; i++ {
		sp.ReadFile("test.txt")
	}
	duration := time.Since(start)

	fmt.Printf("  ✓ 1000 operations completed in %v\n", duration)
	fmt.Printf("  ✓ Average: %v per operation\n", duration/1000)

	// Get cache stats
	stats := sp.CacheStats()
	if stats != nil {
		fmt.Printf("  ✓ Cache size: %d\n", stats.Size)
		fmt.Printf("  ✓ Cache hits: %d\n", stats.Hits)
		fmt.Printf("  ✓ Cache misses: %d\n", stats.Misses)
		if stats.Hits+stats.Misses > 0 {
			hitRate := float64(stats.Hits) / float64(stats.Hits+stats.Misses) * 100
			fmt.Printf("  ✓ Hit rate: %.2f%%\n", hitRate)
		}
	}

	// Clear cache
	sp.ClearCache()
	fmt.Println("  ✓ Cache cleared")

	fmt.Println()
}

func example6_ExtensionManagement() {
	fmt.Println("Example 6: Extension Management")
	fmt.Println("--------------------------------")

	baseDir, _ := os.MkdirTemp("", "safepath-ext-")
	defer os.RemoveAll(baseDir)

	// Whitelist approach
	sp1, _ := safepath.New(baseDir,
		safepath.WithAllowedExtensions(".jpg", ".png", ".gif"),
	)

	err := sp1.WriteFile("image.jpg", []byte("image data"), 0600)
	if err != nil {
		fmt.Printf("  ✗ Error: %v\n", err)
	} else {
		fmt.Println("  ✓ Allowed extension (.jpg) accepted")
	}

	err = sp1.WriteFile("document.pdf", []byte("pdf data"), 0600)
	if err != nil {
		fmt.Printf("  ✓ Disallowed extension (.pdf) rejected: %v\n", err)
	}

	// Blacklist approach
	sp2, _ := safepath.New(baseDir,
		safepath.WithDeniedExtensions(".exe", ".dll", ".sh"),
	)

	err = sp2.WriteFile("script.sh", []byte("#!/bin/sh"), 0600)
	if err != nil {
		fmt.Printf("  ✓ Dangerous extension (.sh) rejected: %v\n", err)
	}

	err = sp2.WriteFile("data.json", []byte("{}"), 0600)
	if err != nil {
		fmt.Printf("  ✗ Error: %v\n", err)
	} else {
		fmt.Println("  ✓ Safe extension (.json) accepted")
	}

	fmt.Println()
}

func example7_ConcurrentOperations() {
	fmt.Println("Example 7: Concurrent Operations")
	fmt.Println("---------------------------------")

	baseDir, _ := os.MkdirTemp("", "safepath-concurrent-")
	defer os.RemoveAll(baseDir)

	sp, _ := safepath.New(baseDir,
		safepath.WithCacheSize(100),
	)

	// Create initial files
	for i := 0; i < 10; i++ {
		filename := fmt.Sprintf("file%d.txt", i)
		sp.WriteFile(filename, []byte(fmt.Sprintf("Content %d", i)), 0600)
	}

	// Concurrent reads
	var wg sync.WaitGroup
	numGoroutines := 50
	numOperations := 100

	fmt.Printf("  Running %d concurrent goroutines...\n", numGoroutines)

	start := time.Now()
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				filename := fmt.Sprintf("file%d.txt", j%10)
				sp.ReadFile(filename)
			}
		}(i)
	}

	wg.Wait()
	duration := time.Since(start)

	totalOps := numGoroutines * numOperations
	fmt.Printf("  ✓ %d operations completed in %v\n", totalOps, duration)
	fmt.Printf("  ✓ Throughput: %.0f ops/sec\n", float64(totalOps)/duration.Seconds())

	fmt.Println()
}
