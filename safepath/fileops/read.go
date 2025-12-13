// Package fileops provides secure file operation wrappers.
// All operations validate paths, audit access, and wrap errors with context.
package fileops

import (
	"os"
	"time"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// Open opens a file for reading using the specified validator and auditor.
// The file is opened with read-only permissions (os.O_RDONLY).
//
// The path is validated before opening, and all access attempts are audited.
// Returns an *os.File on success, or an error if validation or opening fails.
func Open(v *validator.Validator, aud audit.Auditor, path string) (*os.File, error) {
	return OpenFile(v, aud, path, os.O_RDONLY, 0)
}

// OpenFile is the generalized open call that allows specifying flags and permissions.
// It validates the path, audits the access, and opens the file with the specified mode.
//
// Common flags:
//   - os.O_RDONLY: Open read-only
//   - os.O_WRONLY: Open write-only
//   - os.O_RDWR: Open read-write
//   - os.O_CREATE: Create file if it doesn't exist
//   - os.O_APPEND: Append to file
//   - os.O_TRUNC: Truncate file on open
//
// Example:
//
//	f, err := OpenFile(v, aud, "data.txt", os.O_RDWR|os.O_CREATE, 0644)
func OpenFile(v *validator.Validator, aud audit.Auditor, path string, flag int, perm os.FileMode) (*os.File, error) {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "OpenFile",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return nil, sperrors.NewPathError("OpenFile", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "OpenFile",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Open the file
	// #nosec G304 -- canonicalPath is validated by validator.ValidatePath() to prevent path traversal
	file, err := os.OpenFile(canonicalPath, flag, perm)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "OpenFile",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return nil, sperrors.NewPathError("OpenFile", path, err)
	}

	return file, nil
}

// ReadFile reads the entire contents of a file and returns it as a byte slice.
// The file is validated before reading, and the access is audited.
//
// This is a convenience wrapper around os.ReadFile that adds validation and auditing.
// For large files, consider using Open() and reading in chunks.
func ReadFile(v *validator.Validator, aud audit.Auditor, path string) ([]byte, error) {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "ReadFile",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return nil, sperrors.NewPathError("ReadFile", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "ReadFile",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Read the file
	// #nosec G304 -- canonicalPath is validated by validator.ValidatePath() to prevent path traversal
	data, err := os.ReadFile(canonicalPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "ReadFile",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return nil, sperrors.NewPathError("ReadFile", path, err)
	}

	return data, nil
}

// ReadDir reads the directory and returns a list of directory entries.
// The directory path is validated before reading, and the access is audited.
//
// Returns a slice of os.DirEntry sorted by filename.
// This is a wrapper around os.ReadDir that adds validation and auditing.
func ReadDir(v *validator.Validator, aud audit.Auditor, path string) ([]os.DirEntry, error) {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "ReadDir",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return nil, sperrors.NewPathError("ReadDir", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "ReadDir",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Read directory
	entries, err := os.ReadDir(canonicalPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "ReadDir",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return nil, sperrors.NewPathError("ReadDir", path, err)
	}

	return entries, nil
}
