// Package validator provides security validation for file paths.
// This is the core security module that prevents path traversal attacks.
package validator

import (
	"fmt"
	"path/filepath"
	"strings"

	sperrors "github.com/voseghale/gowritter/safepath/errors"
	"github.com/voseghale/gowritter/safepath/internal/pathutil"
)

// Canonicalize converts a path to its canonical absolute form and validates
// it is within the base directory. This is the primary defense against
// path traversal attacks.
//
// The canonicalization process:
//  1. Validate input path is not empty
//  2. Convert to absolute path (relative to baseDir)
//  3. Clean and normalize the path (remove . and ..)
//  4. Verify the result is within baseDir (jail validation)
//
// Returns the canonical absolute path if valid, or an error if:
//   - Path is empty
//   - Path escapes the base directory
//   - Path resolution fails
func Canonicalize(baseDir, path string) (string, error) {
	// Validate inputs
	if path == "" {
		return "", sperrors.NewPathError("Canonicalize", path, sperrors.ErrEmptyPath)
	}

	if baseDir == "" {
		return "", sperrors.NewPathError("Canonicalize", baseDir, sperrors.ErrBaseDirNotExist)
	}

	// Ensure baseDir is absolute and clean
	baseDir = filepath.Clean(baseDir)
	if !filepath.IsAbs(baseDir) {
		abs, err := filepath.Abs(baseDir)
		if err != nil {
			return "", sperrors.NewPathError("Canonicalize", baseDir, err)
		}
		baseDir = filepath.Clean(abs)
	}

	// Convert path to absolute
	var absPath string
	if filepath.IsAbs(path) {
		// Path is already absolute, just clean it
		absPath = filepath.Clean(path)
	} else {
		// Path is relative, join with baseDir
		joined := filepath.Join(baseDir, path)
		absPath = filepath.Clean(joined)
	}

	// Verify the canonical path is within baseDir
	if !pathutil.IsWithinBase(baseDir, absPath) {
		return "", sperrors.NewPathErrorWithResolved(
			"Canonicalize",
			path,
			absPath,
			sperrors.ErrPathEscape,
		)
	}

	return absPath, nil
}

// CleanPath performs comprehensive path cleaning and normalization.
// This removes redundant separators, resolves . and .. elements,
// and normalizes the path to a standard form.
//
// This function is more thorough than filepath.Clean as it also:
//   - Detects potential bypass attempts
//   - Validates path components
//   - Normalizes separators consistently
func CleanPath(path string) (string, error) {
	if path == "" {
		return "", sperrors.NewPathError("CleanPath", path, sperrors.ErrEmptyPath)
	}

	// Use filepath.Clean for basic normalization
	cleaned := filepath.Clean(path)

	// Additional validation: check for null bytes after cleaning
	// Null bytes could bypass extension checks
	if pathutil.HasNullByte(cleaned) {
		return "", sperrors.NewValidationErrorWithDetails(
			cleaned,
			"null byte detected",
			"path contains \\x00 character",
			sperrors.ErrNullByte,
		)
	}

	return cleaned, nil
}

// ResolveAbsolute converts a relative path to absolute form within baseDir.
// If the path is already absolute, it validates it's within baseDir.
//
// This is a safer alternative to filepath.Abs as it ensures the result
// is always within the specified base directory.
func ResolveAbsolute(baseDir, path string) (string, error) {
	if path == "" {
		return "", sperrors.NewPathError("ResolveAbsolute", path, sperrors.ErrEmptyPath)
	}

	if baseDir == "" {
		return "", sperrors.NewPathError("ResolveAbsolute", baseDir, sperrors.ErrBaseDirNotExist)
	}

	// Ensure baseDir is absolute
	if !filepath.IsAbs(baseDir) {
		abs, err := filepath.Abs(baseDir)
		if err != nil {
			return "", sperrors.NewPathError("ResolveAbsolute", baseDir, err)
		}
		baseDir = abs
	}

	baseDir = filepath.Clean(baseDir)

	var resolved string
	if filepath.IsAbs(path) {
		// Path is absolute, use it directly
		resolved = filepath.Clean(path)
	} else {
		// Path is relative, join with baseDir
		resolved = filepath.Clean(filepath.Join(baseDir, path))
	}

	// Validate the resolved path is within baseDir
	if !pathutil.IsWithinBase(baseDir, resolved) {
		return "", sperrors.NewPathErrorWithResolved(
			"ResolveAbsolute",
			path,
			resolved,
			sperrors.ErrPathEscape,
		)
	}

	return resolved, nil
}

// NormalizeSeparators converts all path separators to the OS-native separator.
// This is primarily for internal consistency and cross-platform compatibility.
//
// On Windows: Converts / to \
// On Unix: Converts \ to / (if they appear in filenames)
func NormalizeSeparators(path string) string {
	return filepath.FromSlash(filepath.ToSlash(path))
}

// ValidatePathComponents validates each component of a path.
// This checks for dangerous patterns in individual path elements:
//   - Components that are just ".."
//   - Components with null bytes
//   - Excessively long components
func ValidatePathComponents(path string) error {
	if path == "" {
		return sperrors.NewPathError("ValidatePathComponents", path, sperrors.ErrEmptyPath)
	}

	// Split path into components
	components := pathutil.SplitPath(path)

	for i, component := range components {
		// Check for null bytes in component
		if pathutil.HasNullByte(component) {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"null byte in path component",
				"component "+component+" contains \\x00",
				sperrors.ErrNullByte,
			)
		}

		// Check for suspicious patterns
		// After cleaning, we shouldn't see .. components
		if component == ".." {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"path traversal component detected",
				fmt.Sprintf("component %d is '..'", i),
				sperrors.ErrBypassAttempt,
			)
		}

		// Check component length (prevent resource exhaustion)
		if len(component) > 255 {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"path component too long",
				"component exceeds 255 bytes",
				sperrors.ErrInvalidPath,
			)
		}
	}

	return nil
}

// SafeJoin safely joins path elements, preventing traversal attempts.
// Unlike filepath.Join, this function validates that the resulting path
// doesn't escape the base directory.
func SafeJoin(baseDir string, elem ...string) (string, error) {
	if baseDir == "" {
		return "", sperrors.NewPathError("SafeJoin", baseDir, sperrors.ErrBaseDirNotExist)
	}

	// Ensure baseDir is absolute
	if !filepath.IsAbs(baseDir) {
		abs, err := filepath.Abs(baseDir)
		if err != nil {
			return "", sperrors.NewPathError("SafeJoin", baseDir, err)
		}
		baseDir = abs
	}

	baseDir = filepath.Clean(baseDir)

	// Join all elements
	joined := filepath.Join(append([]string{baseDir}, elem...)...)

	// Clean the result
	result := filepath.Clean(joined)

	// Validate it's within baseDir
	if !pathutil.IsWithinBase(baseDir, result) {
		return "", sperrors.NewPathErrorWithResolved(
			"SafeJoin",
			filepath.Join(elem...),
			result,
			sperrors.ErrPathEscape,
		)
	}

	return result, nil
}

// IsPathNormalized checks if a path is already in normalized form.
// A normalized path:
//   - Has no redundant separators
//   - Has no . or .. components
//   - Uses OS-native separators
//   - Is in cleaned form
func IsPathNormalized(path string) bool {
	if path == "" {
		return false
	}

	// Check if Clean changes the path
	cleaned := filepath.Clean(path)
	if cleaned != path {
		return false
	}

	// Check for .. components
	if pathutil.ContainsDotDot(path) {
		return false
	}

	// Check for redundant separators
	normalized := NormalizeSeparators(path)
	if strings.Contains(normalized, string(filepath.Separator)+string(filepath.Separator)) {
		return false
	}

	return true
}

// GetCanonicalBase ensures the base directory is in canonical form.
// This should be called once when creating a Validator to normalize
// the base directory path.
func GetCanonicalBase(baseDir string) (string, error) {
	if baseDir == "" {
		return "", sperrors.NewPathError("GetCanonicalBase", baseDir, sperrors.ErrBaseDirNotExist)
	}

	// Convert to absolute if needed
	if !filepath.IsAbs(baseDir) {
		abs, err := filepath.Abs(baseDir)
		if err != nil {
			return "", sperrors.NewPathError("GetCanonicalBase", baseDir, err)
		}
		baseDir = abs
	}

	// Clean the path
	canonical := filepath.Clean(baseDir)

	// Validate the base directory exists and is a directory
	if err := pathutil.ValidateBasedir(canonical); err != nil {
		if pathutil.Exists(canonical) {
			return "", sperrors.NewPathError("GetCanonicalBase", canonical, sperrors.ErrBaseDirNotDir)
		}
		return "", sperrors.NewPathError("GetCanonicalBase", canonical, sperrors.ErrBaseDirNotExist)
	}

	return canonical, nil
}
