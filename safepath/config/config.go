// Package config provides configuration structures and options for the safepath library.
// It uses the functional options pattern for flexible, backward-compatible configuration.
package config

import (
	"github.com/victoralfred/gowritter/safepath/audit"
)

// Config holds all configuration options for SafePath instances.
// Use functional options (With* functions) to configure a SafePath instance.
type Config struct {
	// Symlink handling options
	//
	// AllowSymlinks determines whether symbolic links are allowed at all.
	// If false, any path containing a symlink component will be rejected.
	// Default: false (most secure)
	AllowSymlinks bool

	// FollowSymlinks determines whether to follow symbolic links when validating paths.
	// Only applies if AllowSymlinks is true.
	// When true, symlink targets are resolved and validated to be within the jail.
	// When false, symlinks are allowed but not followed (the symlink itself must be in jail).
	// Default: false
	FollowSymlinks bool

	// MaxSymlinkDepth is the maximum number of symlinks to follow in a chain.
	// This prevents infinite loops from circular symlinks.
	// Only applies if FollowSymlinks is true.
	// Default: 40 (matches common OS limits)
	MaxSymlinkDepth int

	// Security options
	//
	// EnableBypassDetection enables detection of common path traversal bypass techniques.
	// This includes:
	// - Double URL encoding (%252e%252e)
	// - Unicode normalization tricks
	// - Null byte injection
	// - Other evasion techniques
	// Default: true (recommended)
	EnableBypassDetection bool

	// EnableAuditLogging enables security audit logging.
	// When true, all file access attempts and security violations are logged.
	// Default: true (recommended for production)
	EnableAuditLogging bool

	// StrictMode enables stricter validation rules.
	// In strict mode:
	// - Any suspicious pattern causes immediate rejection
	// - Symlinks are completely disallowed (overrides AllowSymlinks)
	// - Additional validation checks are performed
	// Default: false
	StrictMode bool

	// Performance options
	//
	// CacheCanonicalization enables caching of canonicalized paths.
	// This can significantly improve performance for frequently accessed paths.
	// Cache is automatically invalidated when configuration changes.
	// Default: true
	CacheCanonicalization bool

	// CacheSize is the maximum number of entries in the canonicalization cache.
	// Larger caches use more memory but may improve hit rates.
	// Only applies if CacheCanonicalization is true.
	// Default: 1000
	CacheSize int

	// Validation options
	//
	// AllowAbsolutePaths determines whether absolute paths are allowed.
	// When true, absolute paths are accepted if they resolve within the jail.
	// When false, only relative paths are accepted.
	// Default: false (more secure)
	AllowAbsolutePaths bool

	// AllowedExtensions is a whitelist of allowed file extensions.
	// If non-empty, only files with these extensions are allowed.
	// Extensions should include the dot (e.g., ".txt", ".pdf").
	// Empty list means all extensions are allowed.
	// Default: nil (all extensions allowed)
	AllowedExtensions []string

	// DeniedExtensions is a blacklist of denied file extensions.
	// Files with these extensions will be rejected.
	// Extensions should include the dot (e.g., ".exe", ".sh").
	// Takes precedence over AllowedExtensions.
	// Default: nil (no extensions denied)
	DeniedExtensions []string

	// MaxPathLength is the maximum allowed path length in bytes.
	// This prevents potential buffer overflow attacks and limits resource usage.
	// Set to 0 for no limit.
	// Default: 4096 (typical OS limit)
	MaxPathLength int

	// Audit configuration
	//
	// Auditor is the audit logger implementation to use.
	// If nil and EnableAuditLogging is true, a default logger is used.
	// Default: nil (uses default logger)
	Auditor audit.Auditor
}

// DefaultConfig returns a Config with secure default values.
// This is the recommended starting point for most applications.
func DefaultConfig() *Config {
	return &Config{
		// Symlink handling - secure defaults
		AllowSymlinks:   false,
		FollowSymlinks:  false,
		MaxSymlinkDepth: 40,

		// Security - enabled by default
		EnableBypassDetection: true,
		EnableAuditLogging:    true,
		StrictMode:            false,

		// Performance - reasonable defaults
		CacheCanonicalization: true,
		CacheSize:             1000,

		// Validation - secure defaults
		AllowAbsolutePaths: false,
		AllowedExtensions:  nil,
		DeniedExtensions:   nil,
		MaxPathLength:      4096,

		// Audit - uses default logger
		Auditor: nil,
	}
}

// PermissiveConfig returns a Config with more permissive settings.
// Use this when you need more flexibility and have other security controls in place.
// Warning: Less secure than DefaultConfig.
func PermissiveConfig() *Config {
	return &Config{
		// Allow symlinks and follow them
		AllowSymlinks:   true,
		FollowSymlinks:  true,
		MaxSymlinkDepth: 40,

		// Still enable security checks
		EnableBypassDetection: true,
		EnableAuditLogging:    true,
		StrictMode:            false,

		// Performance
		CacheCanonicalization: true,
		CacheSize:             1000,

		// Allow more path types
		AllowAbsolutePaths: true,
		AllowedExtensions:  nil,
		DeniedExtensions:   nil,
		MaxPathLength:      4096,

		// Audit
		Auditor: nil,
	}
}

// StrictConfig returns a Config with maximum security settings.
// Use this for high-security environments where safety is paramount.
func StrictConfig() *Config {
	return &Config{
		// No symlinks allowed
		AllowSymlinks:   false,
		FollowSymlinks:  false,
		MaxSymlinkDepth: 0,

		// Maximum security
		EnableBypassDetection: true,
		EnableAuditLogging:    true,
		StrictMode:            true,

		// Disable caching for maximum security (slight performance cost)
		CacheCanonicalization: false,
		CacheSize:             0,

		// Strict validation
		AllowAbsolutePaths: false,
		AllowedExtensions:  nil,
		DeniedExtensions:   nil,
		MaxPathLength:      2048, // Shorter limit

		// Audit
		Auditor: nil,
	}
}

// PerformanceConfig returns a Config optimized for performance.
// Use this when performance is critical and you have other security layers.
// Warning: Some security features are disabled for performance.
func PerformanceConfig() *Config {
	return &Config{
		// Allow symlinks but don't follow (faster)
		AllowSymlinks:   true,
		FollowSymlinks:  false,
		MaxSymlinkDepth: 0,

		// Minimal security checks
		EnableBypassDetection: false, // Disabled for performance
		EnableAuditLogging:    false, // Disabled for performance
		StrictMode:            false,

		// Maximum caching
		CacheCanonicalization: true,
		CacheSize:             10000, // Larger cache

		// Permissive validation
		AllowAbsolutePaths: true,
		AllowedExtensions:  nil,
		DeniedExtensions:   nil,
		MaxPathLength:      0, // No limit

		// No auditing
		Auditor: nil,
	}
}

// Clone creates a deep copy of the Config.
// This is useful for creating variations of a configuration.
func (c *Config) Clone() *Config {
	clone := *c

	// Deep copy slices
	if c.AllowedExtensions != nil {
		clone.AllowedExtensions = make([]string, len(c.AllowedExtensions))
		copy(clone.AllowedExtensions, c.AllowedExtensions)
	}

	if c.DeniedExtensions != nil {
		clone.DeniedExtensions = make([]string, len(c.DeniedExtensions))
		copy(clone.DeniedExtensions, c.DeniedExtensions)
	}

	return &clone
}

// Validate normalizes the configuration to ensure all values are valid.
// It corrects invalid values in place (e.g., negative values are set to 0,
// conflicting options are resolved). This method always succeeds and returns nil.
// For a non-modifying validation check, use ValidateStrict().
func (c *Config) Validate() error {
	// Normalize symlink settings
	if c.FollowSymlinks && !c.AllowSymlinks {
		// Can't follow symlinks if they're not allowed
		c.FollowSymlinks = false
	}

	if c.MaxSymlinkDepth < 0 {
		c.MaxSymlinkDepth = 0
	}

	// Normalize cache settings
	if c.CacheSize < 0 {
		c.CacheSize = 0
	}

	if !c.CacheCanonicalization {
		c.CacheSize = 0 // No point in having cache size if caching is disabled
	}

	// Normalize path length
	if c.MaxPathLength < 0 {
		c.MaxPathLength = 0
	}

	// In strict mode, override some settings for maximum security
	if c.StrictMode {
		c.AllowSymlinks = false
		c.FollowSymlinks = false
		c.EnableBypassDetection = true
		c.EnableAuditLogging = true
	}

	return nil
}
