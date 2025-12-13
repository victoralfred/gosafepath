package fileops

import (
	"os"
	"time"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// Stat returns file information for the specified path.
// If the path is a symbolic link, it returns information about the link target.
//
// The path is validated before stat, and the access is audited.
func Stat(v *validator.Validator, aud audit.Auditor, path string) (os.FileInfo, error) {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Stat",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return nil, sperrors.NewPathError("Stat", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Stat",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Get file info
	info, err := os.Stat(canonicalPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Stat",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return nil, sperrors.NewPathError("Stat", path, err)
	}

	return info, nil
}

// Lstat returns file information for the specified path.
// If the path is a symbolic link, it returns information about the link itself.
//
// The path is validated before lstat, and the access is audited.
func Lstat(v *validator.Validator, aud audit.Auditor, path string) (os.FileInfo, error) {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Lstat",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return nil, sperrors.NewPathError("Lstat", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Lstat",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Get file info (without following symlinks)
	info, err := os.Lstat(canonicalPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Lstat",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return nil, sperrors.NewPathError("Lstat", path, err)
	}

	return info, nil
}

// Exists checks if a file or directory exists at the specified path.
// Returns true if the path exists, false otherwise.
//
// The path is validated before checking, and the access is audited.
// This is a convenience function that wraps Stat and checks for os.ErrNotExist.
func Exists(v *validator.Validator, aud audit.Auditor, path string) (bool, error) {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Exists",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return false, sperrors.NewPathError("Exists", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Exists",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Check if file exists
	_, err = os.Stat(canonicalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		// Log error for other errors
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Exists",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return false, sperrors.NewPathError("Exists", path, err)
	}

	return true, nil
}

// IsDir checks if the path exists and is a directory.
// Returns true if the path is a directory, false otherwise.
//
// The path is validated before checking, and the access is audited.
func IsDir(v *validator.Validator, aud audit.Auditor, path string) (bool, error) {
	info, err := Stat(v, aud, path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}

	return info.IsDir(), nil
}

// IsFile checks if the path exists and is a regular file.
// Returns true if the path is a regular file, false otherwise.
//
// The path is validated before checking, and the access is audited.
func IsFile(v *validator.Validator, aud audit.Auditor, path string) (bool, error) {
	info, err := Stat(v, aud, path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}

	return info.Mode().IsRegular(), nil
}
