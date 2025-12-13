// Package safepath provides a secure file system API that prevents path traversal attacks (CWE-22).
//
// This library implements a jail/chroot security model where all file operations are restricted
// to a base directory. It validates all paths, detects bypass attempts, audits access, and wraps
// all standard library file operations with comprehensive security checks.
//
// # Quick Start
//
// Create a SafePath instance with a base directory:
//
//	sp, err := safepath.New("/var/app/uploads")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer sp.Close()
//
//	// Read a file safely
//	data, err := sp.ReadFile("user/document.txt")
//	if err != nil {
//	    log.Printf("Error: %v", err)
//	}
//
// # Configuration
//
// Customize security settings using functional options:
//
//	sp, err := safepath.New("/var/app/uploads",
//	    safepath.WithSymlinks(false),              // Disallow symlinks
//	    safepath.WithStrictMode(true),             // Enable strict validation
//	    safepath.WithAuditLogger(myAuditor),       // Custom audit logger
//	    safepath.WithAllowedExtensions(".txt", ".pdf"), // Whitelist extensions
//	)
//
// # Security Features
//
//   - Path traversal prevention (../, encoded paths, Unicode tricks)
//   - Jail boundary enforcement (all paths must be within base directory)
//   - Symlink validation and resolution
//   - Bypass attempt detection (double encoding, null bytes, etc.)
//   - Comprehensive audit logging
//   - Extension filtering (whitelist/blacklist)
//   - Path length limits
//   - Concurrent access safety
//
// # Operations
//
// SafePath wraps all common file operations:
//
//	// Reading
//	sp.Open(path)
//	sp.ReadFile(path)
//	sp.ReadDir(path)
//
//	// Writing
//	sp.Create(path)
//	sp.WriteFile(path, data, perm)
//	sp.AppendFile(path, data, perm)
//
//	// File info
//	sp.Stat(path)
//	sp.Exists(path)
//	sp.IsDir(path)
//
//	// Directories
//	sp.Mkdir(path, perm)
//	sp.MkdirAll(path, perm)
//	sp.Walk(path, walkFn)
//
//	// Modifications
//	sp.Remove(path)
//	sp.RemoveAll(path)
//	sp.Rename(oldPath, newPath)
//	sp.Chmod(path, mode)
//
// # Error Handling
//
// All operations return detailed errors that can be inspected:
//
//	_, err := sp.ReadFile("../../../etc/passwd")
//	if errors.Is(err, safepath.ErrPathEscape) {
//	    // Path traversal attempt detected
//	}
//
// # Thread Safety
//
// SafePath instances are safe for concurrent use by multiple goroutines.
package safepath

import (
	"os"
	"path/filepath"

	"github.com/victoralfred/gowritter/safepath/audit"
	"github.com/victoralfred/gowritter/safepath/config"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/fileops"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// SafePath provides a secure file system API with path traversal prevention.
// All file operations are restricted to the base directory.
//
// SafePath instances are safe for concurrent use.
type SafePath struct {
	validator *validator.Validator
	auditor   audit.Auditor
}

// New creates a new SafePath instance for the given base directory.
// The base directory must exist and be accessible.
//
// Options can be provided to customize security and behavior:
//
//	sp, err := safepath.New("/var/app/uploads",
//	    safepath.WithSymlinks(false),
//	    safepath.WithStrictMode(true),
//	)
//
// The returned SafePath must be closed when done to release resources:
//
//	defer sp.Close()
func New(baseDir string, opts ...config.Option) (*SafePath, error) {
	// Create configuration
	cfg := config.DefaultConfig()
	for _, opt := range opts {
		opt(cfg)
	}

	// Create validator
	v, err := validator.New(baseDir, cfg)
	if err != nil {
		return nil, err
	}

	// Create auditor (use NoopAuditor if not configured)
	aud := cfg.Auditor
	if aud == nil {
		aud = audit.NewNoopAuditor()
	}

	return &SafePath{
		validator: v,
		auditor:   aud,
	}, nil
}

// Close closes the SafePath and releases resources (closes the auditor).
// It's safe to call Close multiple times.
func (sp *SafePath) Close() error {
	if sp.auditor != nil {
		return sp.auditor.Close()
	}
	return nil
}

// BaseDir returns the canonical base directory path.
func (sp *SafePath) BaseDir() string {
	return sp.validator.BaseDir()
}

// Config returns a copy of the configuration.
// Modifying the returned config does not affect the SafePath instance.
func (sp *SafePath) Config() *config.Config {
	return sp.validator.Config()
}

// ClearCache clears the path validation cache (if enabled).
func (sp *SafePath) ClearCache() {
	sp.validator.ClearCache()
}

// CacheStats returns cache statistics (if caching is enabled).
// Returns nil if caching is disabled.
func (sp *SafePath) CacheStats() *validator.CacheStats {
	return sp.validator.CacheStats()
}

// ValidatePath validates a path without performing any file operation.
// Returns the canonical absolute path if valid.
//
// This is useful for checking if a path is valid before using it.
func (sp *SafePath) ValidatePath(path string) (string, error) {
	return sp.validator.ValidatePath(path)
}

// ============================================================================
// Read Operations
// ============================================================================

// Open opens a file for reading.
// The file is opened with read-only permissions.
//
// The caller is responsible for closing the returned file.
func (sp *SafePath) Open(path string) (*os.File, error) {
	return fileops.Open(sp.validator, sp.auditor, path)
}

// OpenFile is the general open call that allows specifying flags and permissions.
// Common flags include os.O_RDONLY, os.O_WRONLY, os.O_RDWR, os.O_CREATE, os.O_APPEND, os.O_TRUNC.
//
// The caller is responsible for closing the returned file.
func (sp *SafePath) OpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	return fileops.OpenFile(sp.validator, sp.auditor, path, flag, perm)
}

// ReadFile reads the entire file and returns its contents.
// For large files, consider using Open and reading in chunks.
func (sp *SafePath) ReadFile(path string) ([]byte, error) {
	return fileops.ReadFile(sp.validator, sp.auditor, path)
}

// ReadDir reads the directory and returns a list of directory entries sorted by filename.
func (sp *SafePath) ReadDir(path string) ([]os.DirEntry, error) {
	return fileops.ReadDir(sp.validator, sp.auditor, path)
}

// ============================================================================
// Write Operations
// ============================================================================

// Create creates or truncates a file for writing.
// The file is created with permissions 0666 (before umask).
//
// The caller is responsible for closing the returned file.
func (sp *SafePath) Create(path string) (*os.File, error) {
	return fileops.Create(sp.validator, sp.auditor, path)
}

// WriteFile writes data to a file, creating it if necessary.
// If the file exists, it is truncated before writing.
func (sp *SafePath) WriteFile(path string, data []byte, perm os.FileMode) error {
	return fileops.WriteFile(sp.validator, sp.auditor, path, data, perm)
}

// AppendFile appends data to a file, creating it if necessary.
// Unlike WriteFile, this preserves existing content.
func (sp *SafePath) AppendFile(path string, data []byte, perm os.FileMode) error {
	return fileops.AppendFile(sp.validator, sp.auditor, path, data, perm)
}

// ============================================================================
// Stat Operations
// ============================================================================

// Stat returns file information for the specified path.
// If the path is a symbolic link, it returns information about the link target.
func (sp *SafePath) Stat(path string) (os.FileInfo, error) {
	return fileops.Stat(sp.validator, sp.auditor, path)
}

// Lstat returns file information for the specified path.
// If the path is a symbolic link, it returns information about the link itself.
func (sp *SafePath) Lstat(path string) (os.FileInfo, error) {
	return fileops.Lstat(sp.validator, sp.auditor, path)
}

// Exists checks if a file or directory exists at the specified path.
// Returns true if the path exists, false if it doesn't exist.
// Returns an error for other failures (like permission denied).
func (sp *SafePath) Exists(path string) (bool, error) {
	return fileops.Exists(sp.validator, sp.auditor, path)
}

// IsDir checks if the path exists and is a directory.
// Returns false if the path doesn't exist or is not a directory.
func (sp *SafePath) IsDir(path string) (bool, error) {
	return fileops.IsDir(sp.validator, sp.auditor, path)
}

// IsFile checks if the path exists and is a regular file.
// Returns false if the path doesn't exist or is not a regular file.
func (sp *SafePath) IsFile(path string) (bool, error) {
	return fileops.IsFile(sp.validator, sp.auditor, path)
}

// ============================================================================
// Directory Operations
// ============================================================================

// Mkdir creates a new directory with the specified permissions.
// Returns an error if the directory already exists.
func (sp *SafePath) Mkdir(path string, perm os.FileMode) error {
	return fileops.Mkdir(sp.validator, sp.auditor, path, perm)
}

// MkdirAll creates a directory and all necessary parent directories.
// Does nothing if the directory already exists.
func (sp *SafePath) MkdirAll(path string, perm os.FileMode) error {
	return fileops.MkdirAll(sp.validator, sp.auditor, path, perm)
}

// Glob returns the names of all files matching pattern.
// The syntax is the same as filepath.Match.
func (sp *SafePath) Glob(pattern string) ([]string, error) {
	return fileops.Glob(sp.validator, sp.auditor, pattern)
}

// Walk walks the file tree rooted at root, calling walkFn for each file or directory.
// Paths passed to walkFn are relative to the base directory.
func (sp *SafePath) Walk(root string, walkFn filepath.WalkFunc) error {
	return fileops.Walk(sp.validator, sp.auditor, root, walkFn)
}

// WalkDir walks the file tree rooted at root, calling walkDirFn for each file or directory.
// This is more efficient than Walk as it doesn't stat each file.
// Paths passed to walkDirFn are relative to the base directory.
func (sp *SafePath) WalkDir(root string, walkDirFn func(path string, d os.DirEntry, err error) error) error {
	return fileops.WalkDir(sp.validator, sp.auditor, root, walkDirFn)
}

// ============================================================================
// Modify Operations
// ============================================================================

// Remove removes the named file or empty directory.
// Returns an error if the path is a directory that is not empty.
func (sp *SafePath) Remove(path string) error {
	return fileops.Remove(sp.validator, sp.auditor, path)
}

// RemoveAll removes path and any children it contains.
// It removes everything it can but returns the first error it encounters.
// If the path does not exist, RemoveAll returns nil.
func (sp *SafePath) RemoveAll(path string) error {
	return fileops.RemoveAll(sp.validator, sp.auditor, path)
}

// Rename renames (moves) oldPath to newPath.
// Both paths are validated to ensure they're within the base directory.
// If newPath already exists and is not a directory, Rename replaces it.
func (sp *SafePath) Rename(oldPath, newPath string) error {
	return fileops.Rename(sp.validator, sp.auditor, oldPath, newPath)
}

// Chmod changes the mode of the named file to mode.
func (sp *SafePath) Chmod(path string, mode os.FileMode) error {
	return fileops.Chmod(sp.validator, sp.auditor, path, mode)
}

// Chown changes the numeric uid and gid of the named file.
// On Windows, this function always returns an error.
func (sp *SafePath) Chown(path string, uid, gid int) error {
	return fileops.Chown(sp.validator, sp.auditor, path, uid, gid)
}

// Truncate changes the size of the named file.
func (sp *SafePath) Truncate(path string, size int64) error {
	return fileops.Truncate(sp.validator, sp.auditor, path, size)
}

// ============================================================================
// Re-export common configuration options
// ============================================================================

// WithSymlinks configures whether symlinks are allowed.
func WithSymlinks(allow bool) config.Option {
	return config.WithSymlinks(allow)
}

// WithFollowSymlinks configures whether to follow symlinks during validation.
func WithFollowSymlinks(follow bool) config.Option {
	return config.WithFollowSymlinks(follow)
}

// WithStrictMode enables strict validation mode.
func WithStrictMode(strict bool) config.Option {
	return config.WithStrictMode(strict)
}

// WithAuditLogger sets a custom audit logger.
func WithAuditLogger(auditor audit.Auditor) config.Option {
	return config.WithAuditor(auditor)
}

// WithMaxPathLength sets the maximum allowed path length.
func WithMaxPathLength(length int) config.Option {
	return config.WithMaxPathLength(length)
}

// WithAllowedExtensions sets the whitelist of allowed file extensions.
func WithAllowedExtensions(exts ...string) config.Option {
	return config.WithAllowedExtensions(exts)
}

// WithDeniedExtensions sets the blacklist of denied file extensions.
func WithDeniedExtensions(exts ...string) config.Option {
	return config.WithDeniedExtensions(exts)
}

// WithMaxSymlinkDepth sets the maximum symlink chain depth.
func WithMaxSymlinkDepth(depth int) config.Option {
	return config.WithMaxSymlinkDepth(depth)
}

// WithCacheSize sets the path validation cache size.
func WithCacheSize(size int) config.Option {
	return config.WithCacheSize(size)
}

// WithBypassDetection enables or disables bypass attempt detection.
func WithBypassDetection(enable bool) config.Option {
	return config.WithBypassDetection(enable)
}

// WithAbsolutePaths allows or disallows absolute paths.
func WithAbsolutePaths(allow bool) config.Option {
	return config.WithAbsolutePaths(allow)
}

// ============================================================================
// Re-export common error types
// ============================================================================

var (
	// ErrPathEscape indicates a path escapes the base directory.
	ErrPathEscape = sperrors.ErrPathEscape

	// ErrSymlinkEscape indicates a symlink target escapes the base directory.
	ErrSymlinkEscape = sperrors.ErrSymlinkEscape

	// ErrInvalidPath indicates an invalid path.
	ErrInvalidPath = sperrors.ErrInvalidPath

	// ErrBypassAttempt indicates a potential bypass attempt was detected.
	ErrBypassAttempt = sperrors.ErrBypassAttempt

	// ErrNullByte indicates a null byte was detected in the path.
	ErrNullByte = sperrors.ErrNullByte

	// ErrExceedsMaxDepth indicates a symlink chain exceeds maximum depth.
	ErrExceedsMaxDepth = sperrors.ErrExceedsMaxDepth

	// ErrAbsoluteNotAllowed indicates absolute paths are not allowed.
	ErrAbsoluteNotAllowed = sperrors.ErrAbsoluteNotAllowed

	// ErrInvalidExtension indicates the file extension is not allowed.
	ErrInvalidExtension = sperrors.ErrInvalidExtension

	// ErrPathTooLong indicates the path exceeds the maximum length.
	ErrPathTooLong = sperrors.ErrPathTooLong
)
