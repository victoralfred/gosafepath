package config

import (
	"reflect"
	"testing"
)

const (
	testChangedExt = ".changed"
	testFileName   = "file.txt"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.AllowSymlinks {
		t.Error("DefaultConfig should not allow symlinks")
	}
	if cfg.FollowSymlinks {
		t.Error("DefaultConfig should not follow symlinks")
	}
	if !cfg.EnableBypassDetection {
		t.Error("DefaultConfig should enable bypass detection")
	}
	if !cfg.EnableAuditLogging {
		t.Error("DefaultConfig should enable audit logging")
	}
	if cfg.StrictMode {
		t.Error("DefaultConfig should not be in strict mode")
	}
	if !cfg.CacheCanonicalization {
		t.Error("DefaultConfig should enable caching")
	}
	if cfg.CacheSize != 1000 {
		t.Errorf("DefaultConfig cache size = %d, want 1000", cfg.CacheSize)
	}
	if cfg.AllowAbsolutePaths {
		t.Error("DefaultConfig should not allow absolute paths")
	}
	if cfg.MaxPathLength != 4096 {
		t.Errorf("DefaultConfig max path length = %d, want 4096", cfg.MaxPathLength)
	}
}

func TestPermissiveConfig(t *testing.T) {
	cfg := PermissiveConfig()

	if !cfg.AllowSymlinks {
		t.Error("PermissiveConfig should allow symlinks")
	}
	if !cfg.FollowSymlinks {
		t.Error("PermissiveConfig should follow symlinks")
	}
	if !cfg.AllowAbsolutePaths {
		t.Error("PermissiveConfig should allow absolute paths")
	}
	if !cfg.EnableBypassDetection {
		t.Error("PermissiveConfig should still enable bypass detection")
	}
	if !cfg.EnableAuditLogging {
		t.Error("PermissiveConfig should still enable audit logging")
	}
}

func TestStrictConfig(t *testing.T) {
	cfg := StrictConfig()

	if cfg.AllowSymlinks {
		t.Error("StrictConfig should not allow symlinks")
	}
	if cfg.FollowSymlinks {
		t.Error("StrictConfig should not follow symlinks")
	}
	if !cfg.EnableBypassDetection {
		t.Error("StrictConfig should enable bypass detection")
	}
	if !cfg.EnableAuditLogging {
		t.Error("StrictConfig should enable audit logging")
	}
	if !cfg.StrictMode {
		t.Error("StrictConfig should be in strict mode")
	}
	if cfg.CacheCanonicalization {
		t.Error("StrictConfig should disable caching for security")
	}
	if cfg.MaxPathLength != 2048 {
		t.Errorf("StrictConfig max path length = %d, want 2048", cfg.MaxPathLength)
	}
}

func TestPerformanceConfig(t *testing.T) {
	cfg := PerformanceConfig()

	if cfg.EnableBypassDetection {
		t.Error("PerformanceConfig should disable bypass detection")
	}
	if cfg.EnableAuditLogging {
		t.Error("PerformanceConfig should disable audit logging")
	}
	if !cfg.CacheCanonicalization {
		t.Error("PerformanceConfig should enable caching")
	}
	if cfg.CacheSize != 10000 {
		t.Errorf("PerformanceConfig cache size = %d, want 10000", cfg.CacheSize)
	}
	if cfg.MaxPathLength != 0 {
		t.Error("PerformanceConfig should have no path length limit")
	}
}

func TestConfigClone(t *testing.T) {
	original := DefaultConfig()
	original.AllowedExtensions = []string{".txt", ".pdf"}
	original.DeniedExtensions = []string{".exe", ".sh"}

	clone := original.Clone()

	// Verify it's a different instance
	if original == clone {
		t.Error("Clone should return a different instance")
	}

	// Verify values are copied
	if clone.AllowSymlinks != original.AllowSymlinks {
		t.Error("Clone should copy AllowSymlinks")
	}
	if clone.CacheSize != original.CacheSize {
		t.Error("Clone should copy CacheSize")
	}

	// Verify slices are deep copied
	if &original.AllowedExtensions[0] == &clone.AllowedExtensions[0] {
		t.Error("Clone should deep copy AllowedExtensions")
	}
	if !reflect.DeepEqual(original.AllowedExtensions, clone.AllowedExtensions) {
		t.Error("Clone should have same AllowedExtensions values")
	}

	// Modify clone and verify original is unchanged
	clone.AllowedExtensions[0] = testChangedExt
	if original.AllowedExtensions[0] == testChangedExt {
		t.Error("Modifying clone should not affect original")
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name   string
		config *Config
		check  func(*Config) error
	}{
		{
			name: "follow symlinks without allowing them",
			config: &Config{
				AllowSymlinks:  false,
				FollowSymlinks: true,
			},
			check: func(c *Config) error {
				if err := c.Validate(); err != nil {
					return err
				}
				if c.FollowSymlinks {
					t.Error("Validate should disable FollowSymlinks when AllowSymlinks is false")
				}
				return nil
			},
		},
		{
			name: "negative symlink depth",
			config: &Config{
				MaxSymlinkDepth: -5,
			},
			check: func(c *Config) error {
				if err := c.Validate(); err != nil {
					return err
				}
				if c.MaxSymlinkDepth != 0 {
					t.Errorf("Validate should set negative depth to 0, got %d", c.MaxSymlinkDepth)
				}
				return nil
			},
		},
		{
			name: "negative cache size",
			config: &Config{
				CacheSize: -100,
			},
			check: func(c *Config) error {
				if err := c.Validate(); err != nil {
					return err
				}
				if c.CacheSize != 0 {
					t.Errorf("Validate should set negative cache size to 0, got %d", c.CacheSize)
				}
				return nil
			},
		},
		{
			name: "caching disabled but size set",
			config: &Config{
				CacheCanonicalization: false,
				CacheSize:             1000,
			},
			check: func(c *Config) error {
				if err := c.Validate(); err != nil {
					return err
				}
				if c.CacheSize != 0 {
					t.Error("Validate should set cache size to 0 when caching is disabled")
				}
				return nil
			},
		},
		{
			name: "strict mode enables security",
			config: &Config{
				StrictMode:            true,
				AllowSymlinks:         true,
				FollowSymlinks:        true,
				EnableBypassDetection: false,
				EnableAuditLogging:    false,
			},
			check: func(c *Config) error {
				if err := c.Validate(); err != nil {
					return err
				}
				if c.AllowSymlinks {
					t.Error("Validate should disable symlinks in strict mode")
				}
				if c.FollowSymlinks {
					t.Error("Validate should disable following symlinks in strict mode")
				}
				if !c.EnableBypassDetection {
					t.Error("Validate should enable bypass detection in strict mode")
				}
				if !c.EnableAuditLogging {
					t.Error("Validate should enable audit logging in strict mode")
				}
				return nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.check(tt.config); err != nil {
				t.Errorf("Test failed: %v", err)
			}
		})
	}
}

func TestWithSymlinks(t *testing.T) {
	cfg := DefaultConfig()
	ApplyOptions(cfg, WithSymlinks(true))

	if !cfg.AllowSymlinks {
		t.Error("WithSymlinks(true) should enable symlinks")
	}

	ApplyOptions(cfg, WithSymlinks(false))
	if cfg.AllowSymlinks {
		t.Error("WithSymlinks(false) should disable symlinks")
	}
	if cfg.FollowSymlinks {
		t.Error("WithSymlinks(false) should also disable FollowSymlinks")
	}
}

func TestWithFollowSymlinks(t *testing.T) {
	cfg := DefaultConfig()
	ApplyOptions(cfg, WithFollowSymlinks(true))

	if !cfg.FollowSymlinks {
		t.Error("WithFollowSymlinks(true) should enable following symlinks")
	}
	if !cfg.AllowSymlinks {
		t.Error("WithFollowSymlinks(true) should also enable AllowSymlinks")
	}
}

func TestWithStrictMode(t *testing.T) {
	cfg := PermissiveConfig()
	ApplyOptions(cfg, WithStrictMode(true))

	if !cfg.StrictMode {
		t.Error("WithStrictMode(true) should enable strict mode")
	}
	if cfg.AllowSymlinks {
		t.Error("WithStrictMode(true) should disable symlinks")
	}
	if !cfg.EnableBypassDetection {
		t.Error("WithStrictMode(true) should enable bypass detection")
	}
	if !cfg.EnableAuditLogging {
		t.Error("WithStrictMode(true) should enable audit logging")
	}
}

func TestWithCaching(t *testing.T) {
	cfg := DefaultConfig()
	ApplyOptions(cfg, WithCaching(false))

	if cfg.CacheCanonicalization {
		t.Error("WithCaching(false) should disable caching")
	}
	if cfg.CacheSize != 0 {
		t.Error("WithCaching(false) should set cache size to 0")
	}
}

func TestWithCacheSize(t *testing.T) {
	cfg := DefaultConfig()
	ApplyOptions(cfg, WithCacheSize(5000))

	if cfg.CacheSize != 5000 {
		t.Errorf("WithCacheSize(5000) should set cache size to 5000, got %d", cfg.CacheSize)
	}
	if !cfg.CacheCanonicalization {
		t.Error("WithCacheSize(>0) should enable caching")
	}

	ApplyOptions(cfg, WithCacheSize(-10))
	if cfg.CacheSize != 0 {
		t.Errorf("WithCacheSize(-10) should set cache size to 0, got %d", cfg.CacheSize)
	}
}

func TestWithAllowedExtensions(t *testing.T) {
	cfg := DefaultConfig()
	exts := []string{".txt", ".pdf", ".jpg"}
	ApplyOptions(cfg, WithAllowedExtensions(exts))

	if !reflect.DeepEqual(cfg.AllowedExtensions, exts) {
		t.Errorf("WithAllowedExtensions should set extensions, got %v want %v", cfg.AllowedExtensions, exts)
	}

	// Verify it's a copy
	exts[0] = testChangedExt
	if cfg.AllowedExtensions[0] == testChangedExt {
		t.Error("WithAllowedExtensions should copy the slice")
	}

	// Test nil
	ApplyOptions(cfg, WithAllowedExtensions(nil))
	if cfg.AllowedExtensions != nil {
		t.Error("WithAllowedExtensions(nil) should set to nil")
	}
}

func TestWithDeniedExtensions(t *testing.T) {
	cfg := DefaultConfig()
	exts := []string{".exe", ".sh"}
	ApplyOptions(cfg, WithDeniedExtensions(exts))

	if !reflect.DeepEqual(cfg.DeniedExtensions, exts) {
		t.Errorf("WithDeniedExtensions should set extensions, got %v want %v", cfg.DeniedExtensions, exts)
	}

	// Verify it's a copy
	exts[0] = testChangedExt
	if cfg.DeniedExtensions[0] == testChangedExt {
		t.Error("WithDeniedExtensions should copy the slice")
	}
}

func TestWithMaxPathLength(t *testing.T) {
	cfg := DefaultConfig()
	ApplyOptions(cfg, WithMaxPathLength(8192))

	if cfg.MaxPathLength != 8192 {
		t.Errorf("WithMaxPathLength(8192) should set max length to 8192, got %d", cfg.MaxPathLength)
	}

	ApplyOptions(cfg, WithMaxPathLength(-100))
	if cfg.MaxPathLength != 0 {
		t.Errorf("WithMaxPathLength(-100) should set max length to 0, got %d", cfg.MaxPathLength)
	}
}

func TestConfigPresets(t *testing.T) {
	cfg := PermissiveConfig()
	ApplyOptions(cfg, WithDefaultConfig())

	if !reflect.DeepEqual(cfg, DefaultConfig()) {
		t.Error("WithDefaultConfig should reset to default config")
	}

	ApplyOptions(cfg, WithStrictConfig())
	if !reflect.DeepEqual(cfg, StrictConfig()) {
		t.Error("WithStrictConfig should set to strict config")
	}

	ApplyOptions(cfg, WithPermissiveConfig())
	if !reflect.DeepEqual(cfg, PermissiveConfig()) {
		t.Error("WithPermissiveConfig should set to permissive config")
	}

	ApplyOptions(cfg, WithPerformanceConfig())
	if !reflect.DeepEqual(cfg, PerformanceConfig()) {
		t.Error("WithPerformanceConfig should set to performance config")
	}
}

func TestMultipleOptions(t *testing.T) {
	cfg := DefaultConfig()
	ApplyOptions(cfg,
		WithSymlinks(true),
		WithFollowSymlinks(true),
		WithMaxSymlinkDepth(20),
		WithCacheSize(2000),
		WithAbsolutePaths(true),
		WithAllowedExtensions([]string{".txt"}),
	)

	if !cfg.AllowSymlinks {
		t.Error("AllowSymlinks should be true")
	}
	if !cfg.FollowSymlinks {
		t.Error("FollowSymlinks should be true")
	}
	if cfg.MaxSymlinkDepth != 20 {
		t.Errorf("MaxSymlinkDepth = %d, want 20", cfg.MaxSymlinkDepth)
	}
	if cfg.CacheSize != 2000 {
		t.Errorf("CacheSize = %d, want 2000", cfg.CacheSize)
	}
	if !cfg.AllowAbsolutePaths {
		t.Error("AllowAbsolutePaths should be true")
	}
	if len(cfg.AllowedExtensions) != 1 || cfg.AllowedExtensions[0] != ".txt" {
		t.Errorf("AllowedExtensions = %v, want [.txt]", cfg.AllowedExtensions)
	}
}
