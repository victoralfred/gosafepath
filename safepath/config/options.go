package config

import "github.com/victoralfred/gowritter/safepath/audit"

// Option is a functional option for configuring a Config instance.
// Use these functions to customize configuration when creating a SafePath instance.
type Option func(*Config)

// WithSymlinks configures whether symbolic links are allowed.
// When false (default), paths containing symlinks are rejected.
func WithSymlinks(allow bool) Option {
	return func(c *Config) {
		c.AllowSymlinks = allow
		if !allow {
			c.FollowSymlinks = false
		}
	}
}

// WithFollowSymlinks configures whether to follow symbolic links.
// Only applies if symlinks are allowed (see WithSymlinks).
// When true, symlink targets are validated to be within the jail.
func WithFollowSymlinks(follow bool) Option {
	return func(c *Config) {
		c.FollowSymlinks = follow
		if follow {
			c.AllowSymlinks = true // Must allow symlinks to follow them
		}
	}
}

// WithMaxSymlinkDepth sets the maximum symlink chain depth.
// Use this to prevent infinite loops from circular symlinks.
// Default is 40 (matches common OS limits).
func WithMaxSymlinkDepth(depth int) Option {
	return func(c *Config) {
		if depth < 0 {
			depth = 0
		}
		c.MaxSymlinkDepth = depth
	}
}

// WithBypassDetection configures whether to detect path traversal bypass attempts.
// When enabled (default), checks for double encoding, Unicode tricks, null bytes, etc.
func WithBypassDetection(enable bool) Option {
	return func(c *Config) {
		c.EnableBypassDetection = enable
	}
}

// WithAuditLogging configures whether to enable audit logging.
// When enabled (default), all file access attempts and violations are logged.
func WithAuditLogging(enable bool) Option {
	return func(c *Config) {
		c.EnableAuditLogging = enable
	}
}

// WithAuditor sets a custom audit logger implementation.
// If nil, a default logger is used when audit logging is enabled.
func WithAuditor(auditor audit.Auditor) Option {
	return func(c *Config) {
		c.Auditor = auditor
		if auditor != nil {
			c.EnableAuditLogging = true
		}
	}
}

// WithStrictMode enables strict security mode.
// In strict mode:
// - Symlinks are completely disallowed
// - All security checks are enforced
// - Suspicious patterns cause immediate rejection.
func WithStrictMode(strict bool) Option {
	return func(c *Config) {
		c.StrictMode = strict
		if strict {
			c.AllowSymlinks = false
			c.FollowSymlinks = false
			c.EnableBypassDetection = true
			c.EnableAuditLogging = true
		}
	}
}

// WithCaching configures whether to cache canonicalized paths.
// Caching improves performance for frequently accessed paths.
// Default is enabled with 1000 entries.
func WithCaching(enable bool) Option {
	return func(c *Config) {
		c.CacheCanonicalization = enable
		if !enable {
			c.CacheSize = 0
		}
	}
}

// WithCacheSize sets the maximum cache size.
// Only applies if caching is enabled.
// Larger caches use more memory but may improve hit rates.
func WithCacheSize(size int) Option {
	return func(c *Config) {
		if size < 0 {
			size = 0
		}
		c.CacheSize = size
		if size > 0 {
			c.CacheCanonicalization = true
		}
	}
}

// WithAbsolutePaths configures whether absolute paths are allowed.
// When true, absolute paths are accepted if they resolve within the jail.
// When false (default), only relative paths are accepted.
func WithAbsolutePaths(allow bool) Option {
	return func(c *Config) {
		c.AllowAbsolutePaths = allow
	}
}

// WithAllowedExtensions sets a whitelist of allowed file extensions.
// Only files with these extensions will be accepted.
// Extensions should include the dot (e.g., ".txt", ".pdf").
// Pass nil or empty slice to allow all extensions.
func WithAllowedExtensions(extensions []string) Option {
	return func(c *Config) {
		if extensions == nil {
			c.AllowedExtensions = nil
			return
		}
		c.AllowedExtensions = make([]string, len(extensions))
		copy(c.AllowedExtensions, extensions)
	}
}

// WithDeniedExtensions sets a blacklist of denied file extensions.
// Files with these extensions will be rejected.
// Extensions should include the dot (e.g., ".exe", ".sh").
// Takes precedence over allowed extensions.
func WithDeniedExtensions(extensions []string) Option {
	return func(c *Config) {
		if extensions == nil {
			c.DeniedExtensions = nil
			return
		}
		c.DeniedExtensions = make([]string, len(extensions))
		copy(c.DeniedExtensions, extensions)
	}
}

// WithMaxPathLength sets the maximum allowed path length in bytes.
// Set to 0 for no limit.
// Default is 4096 bytes.
func WithMaxPathLength(length int) Option {
	return func(c *Config) {
		if length < 0 {
			length = 0
		}
		c.MaxPathLength = length
	}
}

// WithDefaultConfig resets the configuration to default values.
// This can be used as the first option to start from a known state.
func WithDefaultConfig() Option {
	return func(c *Config) {
		*c = *DefaultConfig()
	}
}

// WithPermissiveConfig sets the configuration to permissive values.
// This allows more operations but is less secure.
func WithPermissiveConfig() Option {
	return func(c *Config) {
		*c = *PermissiveConfig()
	}
}

// WithStrictConfig sets the configuration to strict security values.
// This provides maximum security but may be restrictive.
func WithStrictConfig() Option {
	return func(c *Config) {
		*c = *StrictConfig()
	}
}

// WithPerformanceConfig sets the configuration for maximum performance.
// Some security features are disabled for performance.
func WithPerformanceConfig() Option {
	return func(c *Config) {
		*c = *PerformanceConfig()
	}
}

// ApplyOptions applies a list of options to a config.
// This is used internally by SafePath.New().
func ApplyOptions(c *Config, opts ...Option) {
	for _, opt := range opts {
		opt(c)
	}
}
