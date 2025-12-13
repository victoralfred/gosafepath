package fileops

import (
	"os"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// Create creates or truncates a file for writing.
// The file is created with permissions 0666 (before umask).
//
// If the file already exists, it will be truncated to zero length.
// The path is validated before creation, and the access is audited.
func Create(v *validator.Validator, aud audit.Auditor, path string) (*os.File, error) {
	return OpenFile(v, aud, path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
}

// WriteFile writes data to a file, creating it if necessary.
// If the file exists, it is truncated before writing.
//
// The path is validated before writing, and the access is audited.
// The file is created with the specified permissions.
//
// Example:
//
//	err := WriteFile(v, aud, "config.json", []byte("{}"), 0644)
func WriteFile(v *validator.Validator, aud audit.Auditor, path string, data []byte, perm os.FileMode) error {
	return validateAndAuditWithErrorHandler(v, aud, "WriteFile", path, func(canonicalPath string) error {
		return os.WriteFile(canonicalPath, data, perm)
	})
}

// AppendFile appends data to a file, creating it if necessary.
// Unlike WriteFile, this preserves existing content and appends to it.
//
// The path is validated before writing, and the access is audited.
// The file is created with the specified permissions if it doesn't exist.
func AppendFile(v *validator.Validator, aud audit.Auditor, path string, data []byte, perm os.FileMode) error {
	canonicalPath, err := validateAndAudit(v, aud, "AppendFile", path)
	if err != nil {
		return err
	}

	// Open file for appending
	// #nosec G304 -- canonicalPath is validated by validator.ValidatePath() to prevent path traversal
	file, err := os.OpenFile(canonicalPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, perm)
	if err != nil {
		logError(aud, "AppendFile", canonicalPath, path, err.Error())
		return sperrors.NewPathError("AppendFile", path, err)
	}
	defer file.Close()

	// Write data
	_, err = file.Write(data)
	if err != nil {
		logError(aud, "AppendFile", canonicalPath, path, err.Error())
		return sperrors.NewPathError("AppendFile", path, err)
	}

	return nil
}
