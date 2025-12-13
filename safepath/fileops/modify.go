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
	return validateAndAuditWithErrorHandler(v, aud, "Remove", path, func(canonicalPath string) error {
		return os.Remove(canonicalPath)
	})
}

// RemoveAll removes path and any children it contains.
// It removes everything it can but returns the first error it encounters.
// If the path does not exist, RemoveAll returns nil (no error).
//
// The path is validated before removal, and the access is audited.
func RemoveAll(v *validator.Validator, aud audit.Auditor, path string) error {
	return validateAndAuditWithErrorHandler(v, aud, "RemoveAll", path, func(canonicalPath string) error {
		return os.RemoveAll(canonicalPath)
	})
}

// Rename renames (moves) oldPath to newPath.
// If newPath already exists and is not a directory, Rename replaces it.
//
// Both paths are validated to ensure they're within the base directory.
// The operation is audited for both paths.
func Rename(v *validator.Validator, aud audit.Auditor, oldPath, newPath string) error {
	// Validate old path
	canonicalOldPath, err := validateAndAudit(v, aud, "Rename", oldPath)
	if err != nil {
		return err
	}

	// Validate new path
	canonicalNewPath, err := validateAndAudit(v, aud, "Rename", newPath)
	if err != nil {
		return err
	}

	// Log access attempt for both paths (combined)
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
		logError(aud, "Rename", canonicalOldPath+" -> "+canonicalNewPath, oldPath, err.Error())
		return sperrors.NewPathError("Rename", oldPath, err)
	}

	return nil
}

// Chmod changes the mode of the named file to mode.
//
// The path is validated before changing permissions, and the access is audited.
func Chmod(v *validator.Validator, aud audit.Auditor, path string, mode os.FileMode) error {
	return validateAndAuditWithErrorHandler(v, aud, "Chmod", path, func(canonicalPath string) error {
		return os.Chmod(canonicalPath, mode)
	})
}

// Chown changes the numeric uid and gid of the named file.
// If the file is a symbolic link, it changes the uid and gid of the link's target.
//
// The path is validated before changing ownership, and the access is audited.
// On Windows, this function always returns an error.
func Chown(v *validator.Validator, aud audit.Auditor, path string, uid, gid int) error {
	return validateAndAuditWithErrorHandler(v, aud, "Chown", path, func(canonicalPath string) error {
		return os.Chown(canonicalPath, uid, gid)
	})
}

// Truncate changes the size of the named file.
// If the file is a symbolic link, it changes the size of the link's target.
//
// The path is validated before truncating, and the access is audited.
func Truncate(v *validator.Validator, aud audit.Auditor, path string, size int64) error {
	return validateAndAuditWithErrorHandler(v, aud, "Truncate", path, func(canonicalPath string) error {
		return os.Truncate(canonicalPath, size)
	})
}
