package fileops

import (
	"os"
	"time"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// Remove removes the named file or empty directory.
// If the path is a directory that is not empty, Remove returns an error.
//
// The path is validated before removal, and the access is audited.
func Remove(v *validator.Validator, aud audit.Auditor, path string) error {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Remove",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("Remove", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Remove",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Remove file or directory
	err = os.Remove(canonicalPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Remove",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return sperrors.NewPathError("Remove", path, err)
	}

	return nil
}

// RemoveAll removes path and any children it contains.
// It removes everything it can but returns the first error it encounters.
// If the path does not exist, RemoveAll returns nil (no error).
//
// The path is validated before removal, and the access is audited.
func RemoveAll(v *validator.Validator, aud audit.Auditor, path string) error {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "RemoveAll",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("RemoveAll", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "RemoveAll",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Remove path and children
	err = os.RemoveAll(canonicalPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "RemoveAll",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return sperrors.NewPathError("RemoveAll", path, err)
	}

	return nil
}

// Rename renames (moves) oldPath to newPath.
// If newPath already exists and is not a directory, Rename replaces it.
//
// Both paths are validated to ensure they're within the base directory.
// The operation is audited for both paths.
func Rename(v *validator.Validator, aud audit.Auditor, oldPath, newPath string) error {
	// Validate old path
	canonicalOldPath, err := v.ValidatePath(oldPath)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Rename",
				Path:         oldPath,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("Rename", oldPath, err)
	}

	// Validate new path
	canonicalNewPath, err := v.ValidatePath(newPath)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Rename",
				Path:         newPath,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("Rename", newPath, err)
	}

	// Log access attempt for both paths
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Rename",
			Path:         oldPath + " -> " + newPath,
			ResolvedPath: canonicalOldPath + " -> " + canonicalNewPath,
			Success:      true,
		})
	}

	// Rename file or directory
	err = os.Rename(canonicalOldPath, canonicalNewPath)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Rename",
				Path:        canonicalOldPath + " -> " + canonicalNewPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return sperrors.NewPathError("Rename", oldPath, err)
	}

	return nil
}

// Chmod changes the mode of the named file to mode.
//
// The path is validated before changing permissions, and the access is audited.
func Chmod(v *validator.Validator, aud audit.Auditor, path string, mode os.FileMode) error {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Chmod",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("Chmod", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Chmod",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Change permissions
	err = os.Chmod(canonicalPath, mode)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Chmod",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return sperrors.NewPathError("Chmod", path, err)
	}

	return nil
}

// Chown changes the numeric uid and gid of the named file.
// If the file is a symbolic link, it changes the uid and gid of the link's target.
//
// The path is validated before changing ownership, and the access is audited.
// On Windows, this function always returns an error.
func Chown(v *validator.Validator, aud audit.Auditor, path string, uid, gid int) error {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Chown",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("Chown", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Chown",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Change ownership
	err = os.Chown(canonicalPath, uid, gid)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Chown",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return sperrors.NewPathError("Chown", path, err)
	}

	return nil
}

// Truncate changes the size of the named file.
// If the file is a symbolic link, it changes the size of the link's target.
//
// The path is validated before truncating, and the access is audited.
func Truncate(v *validator.Validator, aud audit.Auditor, path string, size int64) error {
	// Validate path
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    "Truncate",
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return sperrors.NewPathError("Truncate", path, err)
	}

	// Log access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    "Truncate",
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	// Truncate file
	err = os.Truncate(canonicalPath, size)
	if err != nil {
		// Log error
		if aud != nil {
			aud.LogError(&audit.ErrorEvent{
				Timestamp:   time.Now(),
				Operation:   "Truncate",
				Path:        canonicalPath,
				Error:       err.Error(),
				ErrorType:   "IOError",
				Recoverable: false,
			})
		}
		return sperrors.NewPathError("Truncate", path, err)
	}

	return nil
}
