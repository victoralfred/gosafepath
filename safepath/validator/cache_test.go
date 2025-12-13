package validator

import (
	"testing"
)

func TestNewPathCache(t *testing.T) {
	tests := []struct {
		name     string
		maxSize  int
		wantSize int
	}{
		{"positive size", 100, 100},
		{"zero size (should use default)", 0, 1000},
		{"negative size (should use default)", -10, 1000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := newPathCache(tt.maxSize)
			if cache == nil {
				t.Fatal("newPathCache returned nil")
			}
			if cache.maxSize != tt.wantSize {
				t.Errorf("maxSize = %d, want %d", cache.maxSize, tt.wantSize)
			}
			if cache.size() != 0 {
				t.Errorf("new cache size = %d, want 0", cache.size())
			}
		})
	}
}

func TestPathCacheGetSet(t *testing.T) {
	cache := newPathCache(10)

	// Test miss on empty cache
	if _, ok := cache.get("test"); ok {
		t.Error("get on empty cache should return false")
	}

	// Test set and get
	cache.set("path1", "/canonical/path1")
	canonical, ok := cache.get("path1")
	if !ok {
		t.Error("get should return true for existing entry")
	}
	if canonical != "/canonical/path1" {
		t.Errorf("get returned %q, want %q", canonical, "/canonical/path1")
	}

	// Test overwrite
	cache.set("path1", "/canonical/path1-updated")
	canonical, ok = cache.get("path1")
	if !ok {
		t.Error("get should return true for updated entry")
	}
	if canonical != "/canonical/path1-updated" {
		t.Errorf("get returned %q, want %q", canonical, "/canonical/path1-updated")
	}

	// Test multiple entries
	cache.set("path2", "/canonical/path2")
	cache.set("path3", "/canonical/path3")

	if cache.size() != 3 {
		t.Errorf("cache size = %d, want 3", cache.size())
	}
}

func TestPathCacheEviction(t *testing.T) {
	cache := newPathCache(3) // Small cache for testing eviction

	// Fill cache to capacity
	cache.set("path1", "/canonical/path1")
	cache.set("path2", "/canonical/path2")
	cache.set("path3", "/canonical/path3")

	if cache.size() != 3 {
		t.Errorf("cache size = %d, want 3", cache.size())
	}

	// Add one more - should evict path1 (oldest)
	cache.set("path4", "/canonical/path4")

	if cache.size() != 3 {
		t.Errorf("cache size = %d, want 3 (after eviction)", cache.size())
	}

	// path1 should be evicted
	if _, ok := cache.get("path1"); ok {
		t.Error("path1 should have been evicted")
	}

	// path2, path3, path4 should still exist
	for _, path := range []string{"path2", "path3", "path4"} {
		if _, ok := cache.get(path); !ok {
			t.Errorf("%s should still be in cache", path)
		}
	}
}

func TestPathCacheLRU(t *testing.T) {
	cache := newPathCache(3)

	// Add three entries
	cache.set("path1", "/canonical/path1")
	cache.set("path2", "/canonical/path2")
	cache.set("path3", "/canonical/path3")

	// Access path1 (moves it to front)
	cache.get("path1")

	// Add path4 - should evict path2 (now oldest after path1 was accessed)
	cache.set("path4", "/canonical/path4")

	// path2 should be evicted
	if _, ok := cache.get("path2"); ok {
		t.Error("path2 should have been evicted (was LRU)")
	}

	// path1 should still exist (was accessed recently)
	if _, ok := cache.get("path1"); !ok {
		t.Error("path1 should still be in cache (was accessed recently)")
	}
}

func TestPathCacheClear(t *testing.T) {
	cache := newPathCache(10)

	// Add some entries
	cache.set("path1", "/canonical/path1")
	cache.set("path2", "/canonical/path2")
	cache.get("path1") // Create some hits

	if cache.size() != 2 {
		t.Errorf("cache size = %d, want 2", cache.size())
	}

	// Clear the cache
	cache.clear()

	if cache.size() != 0 {
		t.Errorf("cache size after clear = %d, want 0", cache.size())
	}

	// Stats should be reset immediately after clear
	stats := cache.stats()
	if stats.Hits != 0 || stats.Misses != 0 {
		t.Errorf("stats after clear: hits=%d misses=%d, want 0 0", stats.Hits, stats.Misses)
	}

	// Entries should be gone (this will increment misses, but that's expected)
	if _, ok := cache.get("path1"); ok {
		t.Error("path1 should be gone after clear")
	}
	if _, ok := cache.get("path2"); ok {
		t.Error("path2 should be gone after clear")
	}
}

func TestPathCacheStats(t *testing.T) {
	cache := newPathCache(10)

	// Initially all zeros
	stats := cache.stats()
	if stats.Hits != 0 || stats.Misses != 0 {
		t.Errorf("initial stats: hits=%d misses=%d, want 0 0", stats.Hits, stats.Misses)
	}
	if stats.HitRate != 0.0 {
		t.Errorf("initial hit rate = %f, want 0.0", stats.HitRate)
	}

	// Add entry and test hits
	cache.set("path1", "/canonical/path1")
	cache.get("path1") // Hit
	cache.get("path1") // Hit
	cache.get("path2") // Miss

	stats = cache.stats()
	if stats.Hits != 2 {
		t.Errorf("hits = %d, want 2", stats.Hits)
	}
	if stats.Misses != 1 {
		t.Errorf("misses = %d, want 1", stats.Misses)
	}
	if stats.Total != 3 {
		t.Errorf("total = %d, want 3", stats.Total)
	}

	expectedHitRate := 2.0 / 3.0
	if stats.HitRate < expectedHitRate-0.01 || stats.HitRate > expectedHitRate+0.01 {
		t.Errorf("hit rate = %f, want ~%f", stats.HitRate, expectedHitRate)
	}

	// Test stats after more operations
	cache.get("path1") // Hit
	cache.get("path3") // Miss

	stats = cache.stats()
	if stats.Hits != 3 {
		t.Errorf("hits = %d, want 3", stats.Hits)
	}
	if stats.Misses != 2 {
		t.Errorf("misses = %d, want 2", stats.Misses)
	}

	expectedHitRate = 3.0 / 5.0
	if stats.HitRate < expectedHitRate-0.01 || stats.HitRate > expectedHitRate+0.01 {
		t.Errorf("hit rate = %f, want ~%f", stats.HitRate, expectedHitRate)
	}
}

func TestCacheStatsString(t *testing.T) {
	stats := &CacheStats{
		Size:    5,
		MaxSize: 10,
		Hits:    100,
		Misses:  25,
		HitRate: 0.8,
		Total:   125,
	}

	str := stats.String()
	if str == "" {
		t.Error("String() returned empty string")
	}

	// Should contain key information
	expected := []string{"5", "10", "100", "25"}
	for _, exp := range expected {
		if !contains(str, exp) {
			t.Errorf("String() = %q, should contain %q", str, exp)
		}
	}
}

// Helper function.
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) &&
		(s[:len(substr)] == substr || s[len(s)-len(substr):] == substr ||
			containsMiddle(s, substr)))
}

func containsMiddle(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// Benchmark tests.
func BenchmarkCacheGet(b *testing.B) {
	cache := newPathCache(1000)

	// Pre-populate cache
	for i := 0; i < 100; i++ {
		path := "path" + string(rune(i))
		cache.set(path, "/canonical/"+path)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.get("path50")
	}
}

func BenchmarkCacheSet(b *testing.B) {
	cache := newPathCache(1000)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		path := "path" + string(rune(i%1000))
		cache.set(path, "/canonical/"+path)
	}
}

func BenchmarkCacheSetWithEviction(b *testing.B) {
	cache := newPathCache(100) // Small cache to force evictions

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		path := "path" + string(rune(i))
		cache.set(path, "/canonical/"+path)
	}
}
