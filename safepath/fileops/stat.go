package fileops

import (
	"os"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// Stat returns file information for the specified path.
// If the path is a symbolic link, it returns information about the link target.
//
// The path is validated before stat, and the access is audited.
func Stat(v *validator.Validator, aud audit.Auditor, path string) (os.FileInfo, error) {
	canonicalPath, err := validateAndAudit(v, aud, "Stat", path)
	if err != nil {
		return nil, err
	}

	// Get file info
	info, err := os.Stat(canonicalPath)
	if err != nil {
		logError(aud, "Stat", canonicalPath, path, err.Error())
		return nil, sperrors.NewPathError("Stat", path, err)
	}

	return info, nil
}

// Lstat returns file information for the specified path.
// If the path is a symbolic link, it returns information about the link itself.
//
// The path is validated before lstat, and the access is audited.
func Lstat(v *validator.Validator, aud audit.Auditor, path string) (os.FileInfo, error) {
	canonicalPath, err := validateAndAudit(v, aud, "Lstat", path)
	if err != nil {
		return nil, err
	}

	// Get file info (without following symlinks)
	info, err := os.Lstat(canonicalPath)
	if err != nil {
		logError(aud, "Lstat", canonicalPath, path, err.Error())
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
	canonicalPath, err := validateAndAudit(v, aud, "Exists", path)
	if err != nil {
		return false, err
	}

	// Check if file exists
	_, err = os.Stat(canonicalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		// Log error for other errors
		logError(aud, "Exists", canonicalPath, path, err.Error())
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
