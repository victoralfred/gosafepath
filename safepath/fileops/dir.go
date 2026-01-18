package fileops

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// Mkdir creates a new directory with the specified name and permissions.
// If the directory already exists, Mkdir returns an error.
//
// The path is validated before creation, and the access is audited.
func Mkdir(v *validator.Validator, aud audit.Auditor, path string, perm os.FileMode) error {
	return validateAndAuditWithErrorHandler(v, aud, "Mkdir", path, func(canonicalPath string) error {
		return os.Mkdir(canonicalPath, perm)
	})
}

// MkdirAll creates a directory and all necessary parent directories.
// If the directory already exists, MkdirAll does nothing and returns nil.
//
// The path is validated before creation, and the access is audited.
func MkdirAll(v *validator.Validator, aud audit.Auditor, path string, perm os.FileMode) error {
	return validateAndAuditWithErrorHandler(v, aud, "MkdirAll", path, func(canonicalPath string) error {
		return os.MkdirAll(canonicalPath, perm)
	})
}

// Glob returns the names of all files matching pattern within the base directory.
// The pattern is validated to ensure it doesn't escape the base directory.
//
// The syntax of patterns is the same as in filepath.Match:
//   - * matches any sequence of non-separator characters
//   - ? matches any single non-separator character
//   - [...] matches any single character in the bracket
//
// Example:
//
//	matches, err := Glob(v, aud, "*.txt")
func Glob(v *validator.Validator, aud audit.Auditor, pattern string) ([]string, error) {
	// Security: check for null bytes and encoding attacks in pattern
	if strings.Contains(pattern, "\x00") {
		err := sperrors.ErrNullByte
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Glob",
				Path:         pattern,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return nil, sperrors.NewPathError("Glob", pattern, err)
	}

	// Join pattern with base directory to create full glob path
	baseDir := v.BaseDir()
	fullPattern := filepath.Join(baseDir, pattern)

	// Execute glob
	matches, err := filepath.Glob(fullPattern)
	if err != nil {
		logError(aud, "Glob", fullPattern, pattern, err.Error())
		return nil, sperrors.NewPathError("Glob", pattern, err)
	}

	// Validate all matched paths are within base directory
	validMatches := make([]string, 0, len(matches))

	for _, match := range matches {
		// Convert absolute match to relative path from base
		rel, err := filepath.Rel(baseDir, match)
		if err != nil {
			continue
		}

		// Validate the relative path to ensure it's within base directory
		// This provides defense-in-depth against symlink attacks and race conditions
		validatedPath, err := v.ValidatePath(rel)
		if err != nil {
			// Skip paths that fail validation (outside base directory)
			continue
		}

		// Double-check: ensure validated path is still within base
		validatedRel, err := filepath.Rel(baseDir, validatedPath)
		if err != nil {
			continue
		}

		// Additional check: skip paths that escape (starts with ..)
		// This catches edge cases like "..", "../", "../file", etc.
		if strings.HasPrefix(validatedRel, "..") {
			continue
		}

		validMatches = append(validMatches, validatedRel)
	}

	return validMatches, nil
}

// Walk walks the file tree rooted at root, calling walkFn for each file or directory.
// The root path is validated before walking, and the access is audited.
//
// All paths passed to walkFn are validated to ensure they're within the base directory.
// If walkFn returns filepath.SkipDir, Walk skips the directory.
// If walkFn returns any other error, Walk stops and returns that error.
func Walk(v *validator.Validator, aud audit.Auditor, root string, walkFn filepath.WalkFunc) error {
	canonicalRoot, err := validateAndAudit(v, aud, "Walk", root)
	if err != nil {
		return err
	}

	// Create wrapper function that validates each path
	baseDir := v.BaseDir()
	wrappedWalkFn := func(path string, info os.FileInfo, err error) error {
		validatedRel := validateWalkPath(v, baseDir, path)
		if validatedRel == "" {
			// Path is outside base directory or invalid, skip it
			if info != nil && info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Call user's walk function with relative path
		return walkFn(validatedRel, info, err)
	}

	// Execute walk
	err = filepath.Walk(canonicalRoot, wrappedWalkFn)
	if err != nil {
		logError(aud, "Walk", canonicalRoot, root, err.Error())
		return sperrors.NewPathError("Walk", root, err)
	}

	return nil
}

// WalkDir walks the file tree rooted at root, calling walkDirFn for each file or directory.
// This is more efficient than Walk as it doesn't stat each file.
//
// The root path is validated before walking, and the access is audited.
// All paths passed to walkDirFn are validated to ensure they're within the base directory.
func WalkDir(v *validator.Validator, aud audit.Auditor, root string, walkDirFn func(path string, d os.DirEntry, err error) error) error {
	canonicalRoot, err := validateAndAudit(v, aud, "WalkDir", root)
	if err != nil {
		return err
	}

	// Create wrapper function that validates each path
	baseDir := v.BaseDir()
	wrappedWalkDirFn := func(path string, d os.DirEntry, err error) error {
		validatedRel := validateWalkPath(v, baseDir, path)
		if validatedRel == "" {
			// Path is outside base directory or invalid, skip it
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Call user's walk function with relative path
		return walkDirFn(validatedRel, d, err)
	}

	// Execute walk
	err = filepath.WalkDir(canonicalRoot, wrappedWalkDirFn)
	if err != nil {
		logError(aud, "WalkDir", canonicalRoot, root, err.Error())
		return sperrors.NewPathError("WalkDir", root, err)
	}

	return nil
}
