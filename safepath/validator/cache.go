package validator

import (
	"container/list"
	"fmt"
)

// pathCache implements an LRU (Least Recently Used) cache for path canonicalization.
// This significantly improves performance for frequently accessed paths.
//
// The cache is NOT thread-safe. The Validator uses a mutex to protect access.
type pathCache struct {
	// maxSize is the maximum number of entries
	maxSize int

	// entries maps path -> canonical path
	entries map[string]*list.Element

	// lru tracks access order (most recent at front)
	lru *list.List

	// stats tracks cache performance
	hits   uint64
	misses uint64
}

// cacheEntry represents a single cache entry.
type cacheEntry struct {
	path      string // Original path
	canonical string // Cached canonical path
}

// newPathCache creates a new LRU cache with the specified size.
func newPathCache(maxSize int) *pathCache {
	if maxSize <= 0 {
		maxSize = 1000 // Default size
	}

	return &pathCache{
		maxSize: maxSize,
		entries: make(map[string]*list.Element, maxSize),
		lru:     list.New(),
		hits:    0,
		misses:  0,
	}
}

// get retrieves a canonical path from the cache.
// Returns the canonical path and true if found, empty string and false otherwise.
func (c *pathCache) get(path string) (string, bool) {
	elem, exists := c.entries[path]
	if !exists {
		c.misses++
		return "", false
	}

	// Move to front (most recently used)
	c.lru.MoveToFront(elem)
	c.hits++

	entry := elem.Value.(*cacheEntry)
	return entry.canonical, true
}

// set stores a path->canonical mapping in the cache.
// If the cache is full, the least recently used entry is evicted.
func (c *pathCache) set(path, canonical string) {
	// Check if already exists
	if elem, exists := c.entries[path]; exists {
		// Update existing entry and move to front
		c.lru.MoveToFront(elem)
		entry := elem.Value.(*cacheEntry)
		entry.canonical = canonical
		return
	}

	// Add new entry
	entry := &cacheEntry{
		path:      path,
		canonical: canonical,
	}
	elem := c.lru.PushFront(entry)
	c.entries[path] = elem

	// Evict oldest if over capacity
	if c.lru.Len() > c.maxSize {
		c.evictOldest()
	}
}

// evictOldest removes the least recently used entry.
func (c *pathCache) evictOldest() {
	elem := c.lru.Back()
	if elem == nil {
		return
	}

	c.lru.Remove(elem)
	entry := elem.Value.(*cacheEntry)
	delete(c.entries, entry.path)
}

// clear removes all entries from the cache.
func (c *pathCache) clear() {
	c.entries = make(map[string]*list.Element, c.maxSize)
	c.lru = list.New()
	c.hits = 0
	c.misses = 0
}

// size returns the current number of entries in the cache.
func (c *pathCache) size() int {
	return c.lru.Len()
}

// stats returns current cache statistics.
func (c *pathCache) stats() *CacheStats {
	total := c.hits + c.misses
	var hitRate float64
	if total > 0 {
		hitRate = float64(c.hits) / float64(total)
	}

	return &CacheStats{
		Size:     c.size(),
		MaxSize:  c.maxSize,
		Hits:     c.hits,
		Misses:   c.misses,
		HitRate:  hitRate,
		Total:    total,
	}
}

// CacheStats contains cache performance statistics.
type CacheStats struct {
	// Size is the current number of entries
	Size int

	// MaxSize is the maximum capacity
	MaxSize int

	// Hits is the number of cache hits
	Hits uint64

	// Misses is the number of cache misses
	Misses uint64

	// HitRate is the cache hit rate (0.0 to 1.0)
	HitRate float64

	// Total is the total number of lookups
	Total uint64
}

// String returns a human-readable representation of cache stats.
func (s *CacheStats) String() string {
	return fmt.Sprintf("Cache: %d/%d entries, %d hits, %d misses, %.2f%% hit rate",
		s.Size, s.MaxSize, s.Hits, s.Misses, s.HitRate*100)
}
