package fileops

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/victoralfred/gowritter/safepath/audit"
	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/validator"
)

// validateAndAudit validates a path and logs the access attempt.
// Returns the canonical path on success, or an error if validation fails.
func validateAndAudit(v *validator.Validator, aud audit.Auditor, operation, path string) (string, error) {
	canonicalPath, err := v.ValidatePath(path)
	if err != nil {
		// Log failed access
		if aud != nil {
			aud.LogAccess(&audit.AccessEvent{
				Timestamp:    time.Now(),
				Operation:    operation,
				Path:         path,
				ResolvedPath: "",
				Success:      false,
				Error:        err.Error(),
			})
		}
		return "", sperrors.NewPathError(operation, path, err)
	}

	// Log successful access attempt
	if aud != nil {
		aud.LogAccess(&audit.AccessEvent{
			Timestamp:    time.Now(),
			Operation:    operation,
			Path:         path,
			ResolvedPath: canonicalPath,
			Success:      true,
		})
	}

	return canonicalPath, nil
}

// logError logs an error event for a file operation.
func logError(aud audit.Auditor, operation, canonicalPath, originalPath, errMsg string) {
	if aud != nil {
		aud.LogError(&audit.ErrorEvent{
			Timestamp:   time.Now(),
			Operation:   operation,
			Path:        canonicalPath,
			Error:       errMsg,
			ErrorType:   "IOError",
			Recoverable: false,
		})
	}
}

// validateAndAuditWithErrorHandler validates a path, logs access, executes an operation,
// and handles errors with proper logging.
// The operation function should perform the actual file operation and return an error if it fails.
func validateAndAuditWithErrorHandler(
	v *validator.Validator,
	aud audit.Auditor,
	operation, path string,
	op func(canonicalPath string) error,
) error {
	canonicalPath, err := validateAndAudit(v, aud, operation, path)
	if err != nil {
		return err
	}

	err = op(canonicalPath)
	if err != nil {
		logError(aud, operation, canonicalPath, path, err.Error())
		return sperrors.NewPathError(operation, path, err)
	}

	return nil
}

// validateWalkPath validates a path encountered during Walk/WalkDir operations.
// Returns the validated relative path if valid, or empty string if the path should be skipped.
func validateWalkPath(v *validator.Validator, baseDir, absPath string) string {
	// Convert absolute path to relative path from base
	relPath, err := filepath.Rel(baseDir, absPath)
	if err != nil {
		return ""
	}

	// Validate the relative path to ensure it's still within base directory
	// This provides defense-in-depth against symlink attacks and race conditions
	validatedPath, err := v.ValidatePath(relPath)
	if err != nil {
		return ""
	}

	// Convert validated absolute path back to relative
	validatedRel, err := filepath.Rel(baseDir, validatedPath)
	if err != nil {
		return ""
	}

	// Additional check: ensure path doesn't escape base directory (starts with ..)
	// This catches edge cases like "..", "../", "../file", etc.
	if strings.HasPrefix(validatedRel, "..") {
		return ""
	}

	return validatedRel
}
