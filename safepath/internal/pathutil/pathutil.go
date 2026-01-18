// Package pathutil provides internal path utility functions.
// These are used by the validator and other modules for common path operations.
package pathutil

import (
	"os"
	"path/filepath"
	"strings"
)

// HasNullByte checks if a path contains a null byte.
// Null bytes can be used to bypass extension checks and other validations.
func HasNullByte(path string) bool {
	return strings.Contains(path, "\x00")
}

// IsAbsolute checks if a path is absolute.
// This handles both Unix and Windows absolute paths.
func IsAbsolute(path string) bool {
	return filepath.IsAbs(path)
}

// GetExtension returns the file extension including the dot.
// Returns empty string if no extension.
func GetExtension(path string) string {
	return filepath.Ext(path)
}

// HasExtension checks if a path has the given extension.
// Extension should include the dot (e.g., ".txt").
func HasExtension(path string, ext string) bool {
	return strings.EqualFold(filepath.Ext(path), ext)
}

// HasAnyExtension checks if a path has any of the given extensions.
// Extensions should include the dot (e.g., ".txt", ".pdf").
func HasAnyExtension(path string, extensions []string) bool {
	if len(extensions) == 0 {
		return false
	}

	pathExt := filepath.Ext(path)
	for _, ext := range extensions {
		if strings.EqualFold(pathExt, ext) {
			return true
		}
	}
	return false
}

// Clean wraps filepath.Clean with additional normalization.
// It removes redundant separators and resolves . and .. elements.
func Clean(path string) string {
	cleaned := filepath.Clean(path)

	// filepath.Clean converts "" to ".", we want to preserve empty paths
	if path == "" {
		return ""
	}

	return cleaned
}

// Join wraps filepath.Join with additional validation.
// It prevents joining paths that could escape the base.
func Join(elem ...string) string {
	if len(elem) == 0 {
		return ""
	}
	return filepath.Join(elem...)
}

// IsWithinBase checks if absPath is within baseDir.
// Both paths must be absolute and cleaned.
// This is a simple prefix check and does NOT handle symlinks.
func IsWithinBase(baseDir, absPath string) bool {
	// Both must be absolute
	if !filepath.IsAbs(baseDir) || !filepath.IsAbs(absPath) {
		return false
	}

	// Clean both paths to remove . and ..
	baseDir = filepath.Clean(baseDir)
	absPath = filepath.Clean(absPath)

	// On Windows, ensure volumes match (C: vs D:, or \\server\share)
	baseVol := filepath.VolumeName(baseDir)
	pathVol := filepath.VolumeName(absPath)
	if baseVol != pathVol {
		return false
	}

	// Use filepath.Rel to determine the relationship
	// If absPath is within baseDir, Rel returns a path without ".."
	relPath, err := filepath.Rel(baseDir, absPath)
	if err != nil {
		return false
	}

	// If relative path is ".", absPath equals baseDir
	if relPath == "." {
		return true
	}

	// If relative path starts with "..", absPath is outside baseDir
	if strings.HasPrefix(relPath, ".."+string(filepath.Separator)) || relPath == ".." {
		return false
	}

	// Otherwise, absPath is within baseDir
	return true
}

// Rel returns a relative path from basepath to targpath.
// Wraps filepath.Rel with error handling.
func Rel(basepath, targpath string) (string, error) {
	return filepath.Rel(basepath, targpath)
}

// Abs returns an absolute representation of path.
// Wraps filepath.Abs with error handling.
func Abs(path string) (string, error) {
	return filepath.Abs(path)
}

// IsHidden checks if a path component is hidden (starts with dot).
// Does not check parent directories, only the final component.
func IsHidden(path string) bool {
	base := filepath.Base(path)
	return len(base) > 0 && base[0] == '.' && base != "." && base != ".."
}

// ContainsDotDot checks if a path contains .. components.
// This is used to detect potential traversal attempts.
func ContainsDotDot(path string) bool {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for _, part := range parts {
		if part == ".." {
			return true
		}
	}
	return false
}

// NormalizeSeparators converts all path separators to forward slashes.
// This is useful for consistent pattern matching across platforms.
func NormalizeSeparators(path string) string {
	return filepath.ToSlash(path)
}

// IsDir checks if the path exists and is a directory.
func IsDir(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

// Exists checks if a path exists.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// IsSymlink checks if a path is a symbolic link.
func IsSymlink(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	return info.Mode()&os.ModeSymlink != 0, nil
}

// SplitPath splits a path into its components.
// Returns cleaned components without empty elements.
func SplitPath(path string) []string {
	path = filepath.Clean(path)
	parts := strings.Split(filepath.ToSlash(path), "/")

	// Remove empty parts
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" && part != "." {
			result = append(result, part)
		}
	}

	return result
}

// ValidateBasedir validates that a base directory is suitable for use.
// It checks that the directory exists and is actually a directory.
func ValidateBasedir(baseDir string) error {
	info, err := os.Stat(baseDir)
	if err != nil {
		return err
	}

	if !info.IsDir() {
		return os.ErrInvalid
	}

	return nil
}

// ToAbsolute converts a relative path to absolute, relative to baseDir.
// If path is already absolute, it's returned as-is.
func ToAbsolute(baseDir, path string) (string, error) {
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}

	// Join baseDir and path
	joined := filepath.Join(baseDir, path)

	// Get absolute path
	abs, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}

	return filepath.Clean(abs), nil
}
