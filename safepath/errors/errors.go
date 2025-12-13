// Package errors defines custom error types for the safepath library.
// It provides structured error handling with context for security violations,
// path validation failures, and file operation errors.
package errors

import (
	"errors"
	"fmt"
)

// Sentinel errors for common security violations.
// These can be checked using errors.Is() for programmatic error handling.
var (
	// ErrPathEscape indicates the requested path resolves outside the base directory jail.
	// This is the primary security violation this library prevents.
	ErrPathEscape = errors.New("path escapes base directory")

	// ErrSymlinkEscape indicates a symlink target resolves outside the base directory.
	// This prevents symlink-based path traversal attacks.
	ErrSymlinkEscape = errors.New("symlink target escapes base directory")

	// ErrInvalidPath indicates the path is malformed or contains invalid characters.
	ErrInvalidPath = errors.New("invalid path")

	// ErrBypassAttempt indicates a potential security bypass attempt was detected.
	// This includes double encoding, Unicode tricks, or other evasion techniques.
	ErrBypassAttempt = errors.New("potential bypass attempt detected")

	// ErrNullByte indicates the path contains a null byte character.
	// Null bytes can be used to bypass extension checks and other validations.
	ErrNullByte = errors.New("null byte in path")

	// ErrExceedsMaxDepth indicates a symlink chain exceeds the configured maximum depth.
	// This prevents infinite loops from circular symlinks.
	ErrExceedsMaxDepth = errors.New("symlink chain exceeds maximum depth")

	// ErrAbsoluteNotAllowed indicates an absolute path was provided when not allowed.
	ErrAbsoluteNotAllowed = errors.New("absolute paths not allowed")

	// ErrCircularSymlink indicates a circular symlink reference was detected.
	ErrCircularSymlink = errors.New("circular symlink detected")

	// ErrInvalidExtension indicates the file extension is not in the allowed list.
	ErrInvalidExtension = errors.New("file extension not allowed")

	// ErrPathTooLong indicates the path exceeds the configured maximum length.
	ErrPathTooLong = errors.New("path exceeds maximum length")

	// ErrEmptyPath indicates an empty path was provided.
	ErrEmptyPath = errors.New("empty path")

	// ErrBaseDirNotExist indicates the base directory does not exist.
	ErrBaseDirNotExist = errors.New("base directory does not exist")

	// ErrBaseDirNotDir indicates the base directory path is not a directory.
	ErrBaseDirNotDir = errors.New("base directory is not a directory")
)

// PathError wraps an error with operation and path context.
// It implements the error interface and provides structured error information
// for debugging and security auditing.
type PathError struct {
	// Op is the operation that failed (e.g., "Open", "ReadFile", "Validate").
	Op string

	// Path is the original path provided by the caller.
	Path string

	// ResolvedPath is the canonicalized/resolved path, if available.
	// This may be empty if the error occurred during path resolution.
	ResolvedPath string

	// Err is the underlying error that caused the failure.
	Err error
}

// Error returns a formatted error message with full context.
// Format: "operation path: error message"
// If ResolvedPath is available, it's included for debugging.
func (e *PathError) Error() string {
	if e.ResolvedPath != "" && e.ResolvedPath != e.Path {
		return fmt.Sprintf("%s %s (resolved: %s): %v", e.Op, e.Path, e.ResolvedPath, e.Err)
	}
	return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
}

// Unwrap returns the underlying error for use with errors.Is() and errors.As().
func (e *PathError) Unwrap() error {
	return e.Err
}

// NewPathError creates a new PathError with the given operation, path, and underlying error.
func NewPathError(op, path string, err error) *PathError {
	return &PathError{
		Op:   op,
		Path: path,
		Err:  err,
	}
}

// NewPathErrorWithResolved creates a new PathError with both original and resolved paths.
func NewPathErrorWithResolved(op, path, resolvedPath string, err error) *PathError {
	return &PathError{
		Op:           op,
		Path:         path,
		ResolvedPath: resolvedPath,
		Err:          err,
	}
}

// ValidationError wraps validation-specific errors with additional context.
// This is used for more detailed validation failure information.
type ValidationError struct {
	// Path is the path that failed validation.
	Path string

	// Reason describes why validation failed.
	Reason string

	// Details provides additional context (e.g., detected pattern, invalid character).
	Details string

	// Err is the underlying error.
	Err error
}

// Error returns a formatted validation error message.
func (e *ValidationError) Error() string {
	if e.Details != "" {
		return fmt.Sprintf("validation failed for %s: %s (%s): %v", e.Path, e.Reason, e.Details, e.Err)
	}
	return fmt.Sprintf("validation failed for %s: %s: %v", e.Path, e.Reason, e.Err)
}

// Unwrap returns the underlying error.
func (e *ValidationError) Unwrap() error {
	return e.Err
}

// NewValidationError creates a new ValidationError.
func NewValidationError(path, reason string, err error) *ValidationError {
	return &ValidationError{
		Path:   path,
		Reason: reason,
		Err:    err,
	}
}

// NewValidationErrorWithDetails creates a new ValidationError with additional details.
func NewValidationErrorWithDetails(path, reason, details string, err error) *ValidationError {
	return &ValidationError{
		Path:    path,
		Reason:  reason,
		Details: details,
		Err:     err,
	}
}

// IsSecurityViolation checks if an error represents a security violation.
// This includes path escapes, symlink escapes, and bypass attempts.
// Returns false if err is nil.
func IsSecurityViolation(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrPathEscape) ||
		errors.Is(err, ErrSymlinkEscape) ||
		errors.Is(err, ErrBypassAttempt) ||
		errors.Is(err, ErrNullByte) ||
		errors.Is(err, ErrCircularSymlink)
}

// IsConfigurationError checks if an error represents a configuration issue.
// This includes invalid base directories and configuration validation errors.
// Returns false if err is nil.
func IsConfigurationError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrBaseDirNotExist) ||
		errors.Is(err, ErrBaseDirNotDir)
}

// IsValidationError checks if an error represents a path validation failure.
// This includes various validation failures that aren't security violations.
// Returns false if err is nil.
func IsValidationError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrInvalidPath) ||
		errors.Is(err, ErrInvalidExtension) ||
		errors.Is(err, ErrPathTooLong) ||
		errors.Is(err, ErrEmptyPath) ||
		errors.Is(err, ErrAbsoluteNotAllowed)
}
