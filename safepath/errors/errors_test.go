package errors

import (
	"errors"
	"strings"
	"testing"
)

func TestPathError(t *testing.T) {
	tests := []struct {
		name         string
		pathErr      *PathError
		wantContains []string
		unwrapTo     error
	}{
		{
			name: "basic path error",
			pathErr: &PathError{
				Op:   "Open",
				Path: "../etc/passwd",
				Err:  ErrPathEscape,
			},
			wantContains: []string{"Open", "../etc/passwd", "path escapes base directory"},
			unwrapTo:     ErrPathEscape,
		},
		{
			name: "path error with resolved path",
			pathErr: &PathError{
				Op:           "ReadFile",
				Path:         "../../secret.txt",
				ResolvedPath: "/etc/secret.txt",
				Err:          ErrPathEscape,
			},
			wantContains: []string{"ReadFile", "../../secret.txt", "/etc/secret.txt", "resolved"},
			unwrapTo:     ErrPathEscape,
		},
		{
			name: "symlink escape error",
			pathErr: &PathError{
				Op:   "Stat",
				Path: "link_to_outside",
				Err:  ErrSymlinkEscape,
			},
			wantContains: []string{"Stat", "link_to_outside", "symlink target escapes"},
			unwrapTo:     ErrSymlinkEscape,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errStr := tt.pathErr.Error()
			for _, want := range tt.wantContains {
				if !strings.Contains(errStr, want) {
					t.Errorf("PathError.Error() = %q, want to contain %q", errStr, want)
				}
			}

			if !errors.Is(tt.pathErr, tt.unwrapTo) {
				t.Errorf("errors.Is(pathErr, %v) = false, want true", tt.unwrapTo)
			}
		})
	}
}

func TestNewPathError(t *testing.T) {
	err := NewPathError("Open", "/tmp/file.txt", ErrInvalidPath)
	if err.Op != "Open" {
		t.Errorf("NewPathError().Op = %q, want %q", err.Op, "Open")
	}
	if err.Path != "/tmp/file.txt" {
		t.Errorf("NewPathError().Path = %q, want %q", err.Path, "/tmp/file.txt")
	}
	if !errors.Is(err, ErrInvalidPath) {
		t.Error("NewPathError() should wrap ErrInvalidPath")
	}
}

func TestNewPathErrorWithResolved(t *testing.T) {
	err := NewPathErrorWithResolved("Validate", "../file.txt", "/home/user/file.txt", ErrPathEscape)
	if err.Op != "Validate" {
		t.Errorf("NewPathErrorWithResolved().Op = %q, want %q", err.Op, "Validate")
	}
	if err.Path != "../file.txt" {
		t.Errorf("NewPathErrorWithResolved().Path = %q, want %q", err.Path, "../file.txt")
	}
	if err.ResolvedPath != "/home/user/file.txt" {
		t.Errorf("NewPathErrorWithResolved().ResolvedPath = %q, want %q", err.ResolvedPath, "/home/user/file.txt")
	}
	if !errors.Is(err, ErrPathEscape) {
		t.Error("NewPathErrorWithResolved() should wrap ErrPathEscape")
	}
}

func TestValidationError(t *testing.T) {
	tests := []struct {
		name         string
		valErr       *ValidationError
		wantContains []string
		unwrapTo     error
	}{
		{
			name: "basic validation error",
			valErr: &ValidationError{
				Path:   "file\x00.txt",
				Reason: "null byte detected",
				Err:    ErrNullByte,
			},
			wantContains: []string{"validation failed", "file", "null byte detected"},
			unwrapTo:     ErrNullByte,
		},
		{
			name: "validation error with details",
			valErr: &ValidationError{
				Path:    "file%252e%252e.txt",
				Reason:  "bypass attempt",
				Details: "double URL encoding detected",
				Err:     ErrBypassAttempt,
			},
			wantContains: []string{"validation failed", "file%252e%252e.txt", "bypass attempt", "double URL encoding"},
			unwrapTo:     ErrBypassAttempt,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errStr := tt.valErr.Error()
			for _, want := range tt.wantContains {
				if !strings.Contains(errStr, want) {
					t.Errorf("ValidationError.Error() = %q, want to contain %q", errStr, want)
				}
			}

			if !errors.Is(tt.valErr, tt.unwrapTo) {
				t.Errorf("errors.Is(valErr, %v) = false, want true", tt.unwrapTo)
			}
		})
	}
}

func TestNewValidationError(t *testing.T) {
	err := NewValidationError("test.exe", "invalid extension", ErrInvalidExtension)
	if err.Path != "test.exe" {
		t.Errorf("NewValidationError().Path = %q, want %q", err.Path, "test.exe")
	}
	if err.Reason != "invalid extension" {
		t.Errorf("NewValidationError().Reason = %q, want %q", err.Reason, "invalid extension")
	}
	if !errors.Is(err, ErrInvalidExtension) {
		t.Error("NewValidationError() should wrap ErrInvalidExtension")
	}
}

func TestNewValidationErrorWithDetails(t *testing.T) {
	err := NewValidationErrorWithDetails("verylongpath.txt", "path too long", "exceeds 4096 characters", ErrPathTooLong)
	if err.Path != "verylongpath.txt" {
		t.Errorf("NewValidationErrorWithDetails().Path = %q, want %q", err.Path, "verylongpath.txt")
	}
	if err.Reason != "path too long" {
		t.Errorf("NewValidationErrorWithDetails().Reason = %q, want %q", err.Reason, "path too long")
	}
	if err.Details != "exceeds 4096 characters" {
		t.Errorf("NewValidationErrorWithDetails().Details = %q, want %q", err.Details, "exceeds 4096 characters")
	}
	if !errors.Is(err, ErrPathTooLong) {
		t.Error("NewValidationErrorWithDetails() should wrap ErrPathTooLong")
	}
}

func TestIsSecurityViolation(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"path escape", ErrPathEscape, true},
		{"symlink escape", ErrSymlinkEscape, true},
		{"bypass attempt", ErrBypassAttempt, true},
		{"null byte", ErrNullByte, true},
		{"circular symlink", ErrCircularSymlink, true},
		{"wrapped path escape", NewPathError("Open", "test", ErrPathEscape), true},
		{"invalid path", ErrInvalidPath, false},
		{"invalid extension", ErrInvalidExtension, false},
		{"base dir not exist", ErrBaseDirNotExist, false},
		{"nil error", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsSecurityViolation(tt.err); got != tt.want {
				t.Errorf("IsSecurityViolation(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestIsConfigurationError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"base dir not exist", ErrBaseDirNotExist, true},
		{"base dir not dir", ErrBaseDirNotDir, true},
		{"wrapped base dir error", NewPathError("New", "/invalid", ErrBaseDirNotExist), true},
		{"path escape", ErrPathEscape, false},
		{"invalid path", ErrInvalidPath, false},
		{"nil error", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsConfigurationError(tt.err); got != tt.want {
				t.Errorf("IsConfigurationError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestIsValidationError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"invalid path", ErrInvalidPath, true},
		{"invalid extension", ErrInvalidExtension, true},
		{"path too long", ErrPathTooLong, true},
		{"empty path", ErrEmptyPath, true},
		{"absolute not allowed", ErrAbsoluteNotAllowed, true},
		{"wrapped validation error", NewPathError("Open", "", ErrEmptyPath), true},
		{"path escape", ErrPathEscape, false},
		{"base dir not exist", ErrBaseDirNotExist, false},
		{"nil error", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsValidationError(tt.err); got != tt.want {
				t.Errorf("IsValidationError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestSentinelErrors(t *testing.T) {
	// Ensure all sentinel errors have non-empty messages
	sentinelErrors := []error{
		ErrPathEscape,
		ErrSymlinkEscape,
		ErrInvalidPath,
		ErrBypassAttempt,
		ErrNullByte,
		ErrExceedsMaxDepth,
		ErrAbsoluteNotAllowed,
		ErrCircularSymlink,
		ErrInvalidExtension,
		ErrPathTooLong,
		ErrEmptyPath,
		ErrBaseDirNotExist,
		ErrBaseDirNotDir,
	}

	for _, err := range sentinelErrors {
		if err.Error() == "" {
			t.Errorf("Sentinel error %v has empty message", err)
		}
	}
}

func TestErrorWrapping(t *testing.T) {
	// Test that errors.Is works through multiple layers of wrapping
	baseErr := ErrPathEscape
	pathErr := NewPathError("Open", "../file", baseErr)
	valErr := &ValidationError{
		Path:   "../file",
		Reason: "escape attempt",
		Err:    pathErr,
	}

	if !errors.Is(valErr, baseErr) {
		t.Error("errors.Is should work through multiple layers of wrapping")
	}
}
