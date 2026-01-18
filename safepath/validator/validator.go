// Package validator provides comprehensive path validation and security checks.
// This is the core security module that prevents path traversal attacks (CWE-22).
package validator

import (
	"path/filepath"
	"strings"
	"sync"

	"github.com/victoralfred/gowritter/safepath/config"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
)

// Validator is the main validation orchestrator that coordinates all security checks.
// It holds the base directory (jail) and configuration, and provides methods to
// validate paths against various security threats.
//
// A Validator instance is safe for concurrent use by multiple goroutines.
type Validator struct {
	// baseDir is the canonical absolute path of the jail directory
	baseDir string

	// config holds all validation and security options
	config *config.Config

	// cache holds canonicalized paths for performance
	cache *pathCache

	// mu protects the cache
	mu sync.RWMutex
}

// New creates a new Validator for the given base directory and configuration.
// The base directory must exist and be a directory.
//
// Parameters:
//   - baseDir: The jail directory (will be canonicalized)
//   - cfg: Configuration options (if nil, uses DefaultConfig)
//
// Returns a Validator instance or an error if:
//   - baseDir is empty
//   - baseDir doesn't exist
//   - baseDir is not a directory
//   - baseDir cannot be canonicalized
func New(baseDir string, cfg *config.Config) (*Validator, error) {
	// Use default config if not provided
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	// Validate and normalize the configuration
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// Canonicalize the base directory
	canonicalBase, err := GetCanonicalBase(baseDir)
	if err != nil {
		return nil, err
	}

	// Create validator
	v := &Validator{
		baseDir: canonicalBase,
		config:  cfg.Clone(), // Use a copy to prevent external modifications
	}

	// Initialize cache if enabled
	if cfg.CacheCanonicalization && cfg.CacheSize > 0 {
		v.cache = newPathCache(cfg.CacheSize)
	}

	return v, nil
}

// ValidatePath performs comprehensive validation of a path.
// This is the main entry point that orchestrates all security checks.
//
// The validation pipeline:
//  1. Pre-validation (null bytes, length limits, etc.)
//  2. Bypass detection (URL encoding, Unicode, etc.) [if enabled]
//  3. Path canonicalization
//  4. Jail boundary validation
//  5. Symlink validation [if symlinks are involved]
//  6. Post-validation checks
//
// Returns the canonical absolute path if valid, or an error if any check fails.
//
// The returned path is guaranteed to:
//   - Be absolute and canonical
//   - Exist within the base directory jail
//   - Not contain path traversal attempts
//   - Not escape via symlinks (if checked)
//   - Pass all configured security checks
func (v *Validator) ValidatePath(path string) (string, error) {
	// Step 1: Pre-validation checks
	if err := v.preValidate(path); err != nil {
		return "", err
	}

	// Step 2: Check cache (if enabled)
	if v.cache != nil {
		if cached, ok := v.getCached(path); ok {
			return cached, nil
		}
	}

	// Step 3: Bypass detection (if enabled)
	if v.config.EnableBypassDetection {
		if err := DetectBypassAttempts(path); err != nil {
			return "", err
		}
	}

	// Step 4: Canonicalize the path
	canonical, err := Canonicalize(v.baseDir, path)
	if err != nil {
		return "", err
	}

	// Step 5: Validate path components
	if err := ValidatePathComponents(canonical); err != nil {
		return "", err
	}

	// Step 6: Symlink validation (if applicable)
	if err := v.validateSymlinks(canonical); err != nil {
		return "", err
	}

	// Step 7: Extension validation (if configured)
	if err := v.validateExtension(canonical); err != nil {
		return "", err
	}

	// Step 8: Cache the result (if enabled)
	if v.cache != nil {
		v.setCached(path, canonical)
	}

	return canonical, nil
}

// ValidatePathWithSymlinkResolution validates a path and resolves all symlinks.
// This is similar to ValidatePath but also resolves the complete symlink chain
// and returns the final resolved path.
//
// Use this when you need to ensure the final target of symlinks is also validated.
func (v *Validator) ValidatePathWithSymlinkResolution(path string) (string, error) {
	// First validate the path normally
	canonical, err := v.ValidatePath(path)
	if err != nil {
		return "", err
	}

	// If symlinks are not allowed, return as-is
	if !v.config.AllowSymlinks {
		return canonical, nil
	}

	// If not following symlinks, return as-is
	if !v.config.FollowSymlinks {
		return canonical, nil
	}

	// Resolve the complete symlink chain
	resolved, err := ResolveSymlinkChain(v.baseDir, canonical, v.config.MaxSymlinkDepth)
	if err != nil {
		return "", err
	}

	return resolved, nil
}

// ValidateAndJoin safely joins path elements and validates the result.
// This is a convenience method that combines SafeJoin with validation.
func (v *Validator) ValidateAndJoin(elem ...string) (string, error) {
	// Join the elements safely
	joined, err := SafeJoin(v.baseDir, elem...)
	if err != nil {
		return "", err
	}

	// Convert absolute path back to relative path for validation
	// Use filepath.Rel to handle edge cases properly:
	// - When joined == baseDir, returns "."
	// - Handles trailing separators correctly
	// - Works across platforms
	rel, err := filepath.Rel(v.baseDir, joined)
	if err != nil {
		// This should never happen since SafeJoin ensures joined is within baseDir
		// But handle it gracefully by falling back to the absolute path
		return v.ValidatePath(joined)
	}

	// If the relative path is ".", it means joined equals baseDir
	// In this case, we should validate "." as the path
	if rel == "." {
		return v.ValidatePath(".")
	}

	// Validate the relative path
	return v.ValidatePath(rel)
}

// BaseDir returns the canonical base directory of this validator.
func (v *Validator) BaseDir() string {
	return v.baseDir
}

// Config returns a copy of the validator's configuration.
// Modifying the returned config does not affect the validator.
func (v *Validator) Config() *config.Config {
	return v.config.Clone()
}

// ClearCache clears the path validation cache (if caching is enabled).
// This is useful after configuration changes or for testing.
func (v *Validator) ClearCache() {
	if v.cache != nil {
		v.mu.Lock()
		v.cache.clear()
		v.mu.Unlock()
	}
}

// CacheStats returns cache statistics (if caching is enabled).
// Returns nil if caching is disabled.
func (v *Validator) CacheStats() *CacheStats {
	if v.cache == nil {
		return nil
	}

	v.mu.RLock()
	defer v.mu.RUnlock()

	return v.cache.stats()
}

// preValidate performs initial validation checks before the main pipeline.
func (v *Validator) preValidate(path string) error {
	// Check for empty path
	if path == "" {
		return sperrors.NewPathError("ValidatePath", path, sperrors.ErrEmptyPath)
	}

	// Check path length limit
	if v.config.MaxPathLength > 0 && len(path) > v.config.MaxPathLength {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"path too long",
			"exceeds maximum length",
			sperrors.ErrPathTooLong,
		)
	}

	// Check absolute paths (if not allowed)
	if !v.config.AllowAbsolutePaths && filepath.IsAbs(path) {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"absolute path not allowed",
			"configuration requires relative paths",
			sperrors.ErrAbsoluteNotAllowed,
		)
	}

	return nil
}

// validateSymlinks validates symlinks based on configuration.
func (v *Validator) validateSymlinks(path string) error {
	// In strict mode, no symlinks are allowed
	if v.config.StrictMode {
		return ValidateNoSymlinks(v.baseDir, path)
	}

	// If symlinks are not allowed at all
	if !v.config.AllowSymlinks {
		hasSymlink, err := ContainsSymlink(v.baseDir, path)
		if err != nil {
			return err
		}
		if hasSymlink {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"symlink detected",
				"configuration disallows symlinks",
				sperrors.ErrSymlinkEscape,
			)
		}
		return nil
	}

	// Symlinks are allowed - validate them
	isSymlink, err := IsSymlink(path)
	if err != nil {
		return err
	}

	if !isSymlink {
		// Not a symlink, nothing to validate
		return nil
	}

	// Validate the symlink doesn't escape
	if err := ValidateSymlink(v.baseDir, path); err != nil {
		return err
	}

	// If following symlinks, validate the chain
	if v.config.FollowSymlinks {
		_, err := ResolveSymlinkChain(v.baseDir, path, v.config.MaxSymlinkDepth)
		return err
	}

	return nil
}

// validateExtension validates file extension against allowed/denied lists.
func (v *Validator) validateExtension(path string) error {
	// Get the file extension
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		// No extension
		if len(v.config.AllowedExtensions) > 0 {
			// If there's a whitelist, files without extension are denied
			return sperrors.NewValidationErrorWithDetails(
				path,
				"file has no extension",
				"allowed extensions are configured",
				sperrors.ErrInvalidExtension,
			)
		}
		return nil
	}

	// Check denied extensions (blacklist takes precedence)
	if len(v.config.DeniedExtensions) > 0 {
		for _, denied := range v.config.DeniedExtensions {
			if strings.EqualFold(ext, denied) {
				return sperrors.NewValidationErrorWithDetails(
					path,
					"extension denied",
					"extension "+ext+" is in deny list",
					sperrors.ErrInvalidExtension,
				)
			}
		}
	}

	// Check allowed extensions (whitelist)
	if len(v.config.AllowedExtensions) > 0 {
		allowed := false
		for _, allowedExt := range v.config.AllowedExtensions {
			if strings.EqualFold(ext, allowedExt) {
				allowed = true
				break
			}
		}
		if !allowed {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"extension not allowed",
				"extension "+ext+" is not in allow list",
				sperrors.ErrInvalidExtension,
			)
		}
	}

	return nil
}

// getCached retrieves a cached canonical path (thread-safe).
// Uses write lock because LRU cache modifies state on reads (MoveToFront, hit counters).
func (v *Validator) getCached(path string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.cache.get(path)
}

// setCached stores a canonical path in cache (thread-safe).
func (v *Validator) setCached(path, canonical string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.cache.set(path, canonical)
}

// IsWithinBase checks if a path is within the validator's base directory.
// This is a convenience method that doesn't perform full validation.
func (v *Validator) IsWithinBase(path string) bool {
	canonical, err := Canonicalize(v.baseDir, path)
	if err != nil {
		return false
	}

	return strings.HasPrefix(canonical, v.baseDir+string(filepath.Separator)) ||
		canonical == v.baseDir
}

// MustValidatePath is like ValidatePath but panics on error.
// Use this only when you're absolutely certain the path is safe.
func (v *Validator) MustValidatePath(path string) string {
	canonical, err := v.ValidatePath(path)
	if err != nil {
		panic("validator: path validation failed: " + err.Error())
	}
	return canonical
}

// RelativeToBase returns the relative path from the base directory.
// The input path must already be validated.
func (v *Validator) RelativeToBase(canonicalPath string) (string, error) {
	rel, err := filepath.Rel(v.baseDir, canonicalPath)
	if err != nil {
		return "", sperrors.NewPathError("RelativeToBase", canonicalPath, err)
	}

	// Ensure the relative path doesn't escape
	if strings.HasPrefix(rel, "..") {
		return "", sperrors.NewPathErrorWithResolved(
			"RelativeToBase",
			canonicalPath,
			rel,
			sperrors.ErrPathEscape,
		)
	}

	return rel, nil
}
