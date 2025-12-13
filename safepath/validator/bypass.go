package validator

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/internal/pathutil"
)

// DetectBypassAttempts checks for common path traversal bypass techniques.
// This function detects:
//   - Double URL encoding (%252e%252e%252f)
//   - Unicode encoding tricks
//   - Null byte injection
//   - Mixed encoding attempts
//   - Special character sequences
//
// Returns ErrBypassAttempt if any bypass technique is detected.
func DetectBypassAttempts(path string) error {
	// Check for null bytes first (critical security issue)
	if err := CheckNullBytes(path); err != nil {
		return err
	}

	// Check for URL encoding (including double encoding)
	if err := CheckURLEncoding(path); err != nil {
		return err
	}

	// Check for Unicode normalization tricks
	if err := CheckUnicodeNormalization(path); err != nil {
		return err
	}

	// Check for suspicious character patterns
	if err := CheckSuspiciousPatterns(path); err != nil {
		return err
	}

	return nil
}

// CheckNullBytes detects null byte injection attempts.
// Null bytes can be used to bypass extension checks and other validations.
// Example: "file.txt\x00.jpg" might bypass a ".jpg" extension check.
func CheckNullBytes(path string) error {
	if pathutil.HasNullByte(path) {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"null byte injection detected",
			"path contains \\x00 character",
			sperrors.ErrNullByte,
		)
	}
	return nil
}

// CheckURLEncoding detects URL encoding bypass attempts.
// This includes:
//   - Single encoding: %2e%2e%2f (../)
//   - Double encoding: %252e%252e%252f (encoded twice)
//   - Mixed encoding: ..%2f
//   - Partial encoding: %2e.%2f
func CheckURLEncoding(path string) error {
	// Check for URL encoded characters
	if !strings.Contains(path, "%") {
		return nil // Fast path: no encoding
	}

	// Check for double encoding (% encoded as %25)
	if strings.Contains(path, "%25") {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"double URL encoding detected",
			"contains %25 (encoded %)",
			sperrors.ErrBypassAttempt,
		)
	}

	// Decode the path and check if it changes significantly
	decoded, err := url.QueryUnescape(path)
	if err == nil && decoded != path {
		// Path was URL encoded
		// Check if decoded version contains path traversal patterns
		if strings.Contains(decoded, "..") {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"URL encoded path traversal detected",
				"decodes to path containing '..'",
				sperrors.ErrBypassAttempt,
			)
		}

		// Check for encoded slashes
		if strings.Contains(strings.ToLower(path), "%2f") || strings.Contains(strings.ToLower(path), "%5c") {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"URL encoded path separator detected",
				"contains %2F or %5C (encoded / or \\)",
				sperrors.ErrBypassAttempt,
			)
		}

		// Check for encoded dots
		if strings.Contains(strings.ToLower(path), "%2e") {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"URL encoded dot detected",
				"contains %2E (encoded .)",
				sperrors.ErrBypassAttempt,
			)
		}
	}

	return nil
}

// CheckDoubleEncoding specifically checks for double URL encoding.
// Double encoding: %252e%252e%252f -> %2e%2e%2f -> ../.
func CheckDoubleEncoding(path string) error {
	if !strings.Contains(path, "%25") {
		return nil
	}

	// Try double decoding
	decoded1, err1 := url.QueryUnescape(path)
	if err1 != nil {
		return nil
	}

	decoded2, err2 := url.QueryUnescape(decoded1)
	if err2 != nil {
		return nil
	}

	// If double decoding produces different result, it's double encoded
	if decoded2 != decoded1 && decoded2 != path {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"double URL encoding detected",
			"path is double-encoded",
			sperrors.ErrBypassAttempt,
		)
	}

	return nil
}

// CheckUnicodeNormalization detects Unicode normalization bypass attempts.
// Attackers can use Unicode characters that normalize to path traversal sequences.
// Example: Unicode character U+002E (.) can be represented in various forms.
func CheckUnicodeNormalization(path string) error {
	// Check for Unicode characters that could normalize to dots or slashes
	for _, r := range path {
		// Check for fullwidth characters (often used in bypass attempts)
		// Fullwidth range: U+FF00 to U+FFEF
		if r >= 0xFF00 && r <= 0xFFEF {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"fullwidth Unicode character detected",
				"path contains fullwidth Unicode",
				sperrors.ErrBypassAttempt,
			)
		}

		// Check for Unicode lookalike characters
		// These are characters that look like dots or slashes but aren't
		switch r {
		case '\u2024': // ONE DOT LEADER
			fallthrough
		case '\u2025': // TWO DOT LEADER
			fallthrough
		case '\u2026': // HORIZONTAL ELLIPSIS
			fallthrough
		case '\u02D9': // DOT ABOVE
			fallthrough
		case '\u22C5': // DOT OPERATOR
			fallthrough
		case '\u2215': // DIVISION SLASH
			fallthrough
		case '\u2044': // FRACTION SLASH
			fallthrough
		case '\u29F8': // BIG SOLIDUS
			return sperrors.NewValidationErrorWithDetails(
				path,
				"Unicode lookalike character detected",
				"path contains Unicode character resembling . or /",
				sperrors.ErrBypassAttempt,
			)
		}

		// Check for combining characters that could alter meaning
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r) {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"Unicode combining character detected",
				"path contains combining character",
				sperrors.ErrBypassAttempt,
			)
		}
	}

	return nil
}

// CheckSuspiciousPatterns detects suspicious character patterns.
// This includes:
//   - Multiple consecutive dots (...)
//   - Mixed separators (..\/ or ..\\)
//   - Control characters
//   - Unusual whitespace
func CheckSuspiciousPatterns(path string) error {
	// Check for control characters (except tab and newline in specific contexts)
	for i, r := range path {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			return sperrors.NewValidationErrorWithDetails(
				path,
				"control character detected",
				fmt.Sprintf("path contains control character at position %d", i),
				sperrors.ErrBypassAttempt,
			)
		}
	}

	// Check for multiple consecutive dots (more than 2)
	if strings.Contains(path, "...") {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"multiple consecutive dots detected",
			"path contains '...'",
			sperrors.ErrBypassAttempt,
		)
	}

	// Check for mixed separators (both forward and back slashes)
	hasForward := strings.Contains(path, "/")
	hasBackward := strings.Contains(path, "\\")
	if hasForward && hasBackward {
		// Mixed separators can indicate bypass attempt
		// However, on Windows, this might be legitimate in some cases
		// We'll flag it as suspicious
		return sperrors.NewValidationErrorWithDetails(
			path,
			"mixed path separators detected",
			"path contains both / and \\",
			sperrors.ErrBypassAttempt,
		)
	}

	// Check for unusual whitespace patterns
	if strings.Contains(path, "\t") || strings.Contains(path, "\n") || strings.Contains(path, "\r") {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"unusual whitespace detected",
			"path contains tab or newline characters",
			sperrors.ErrBypassAttempt,
		)
	}

	// Check for leading/trailing dots (excluding . and ..)
	trimmed := strings.Trim(path, "/\\")
	if trimmed != "" && trimmed != "." && trimmed != ".." {
		if strings.HasPrefix(trimmed, ".") || strings.HasSuffix(trimmed, ".") {
			// This is actually valid for hidden files on Unix
			// Only flag if there are multiple leading dots
			if strings.HasPrefix(trimmed, "..") && len(trimmed) > 2 && trimmed[2] != '/' && trimmed[2] != '\\' {
				return sperrors.NewValidationErrorWithDetails(
					path,
					"suspicious dot pattern detected",
					"path has unusual leading dots",
					sperrors.ErrBypassAttempt,
				)
			}
		}
	}

	return nil
}

// CheckEncodingBypass is a comprehensive check for various encoding bypass techniques.
// It combines multiple detection methods for thorough validation.
func CheckEncodingBypass(path string) error {
	// Check for various encoding schemes
	checks := []struct {
		name string
		fn   func(string) error
	}{
		{"null bytes", CheckNullBytes},
		{"URL encoding", CheckURLEncoding},
		{"double encoding", CheckDoubleEncoding},
		{"Unicode normalization", CheckUnicodeNormalization},
	}

	for _, check := range checks {
		if err := check.fn(path); err != nil {
			return err
		}
	}

	return nil
}

// NormalizeAndValidate normalizes a path and validates it for bypass attempts.
// This is a convenience function that combines normalization with bypass detection.
func NormalizeAndValidate(path string) (string, error) {
	// First check for bypass attempts on the original path
	if err := DetectBypassAttempts(path); err != nil {
		return "", err
	}

	// Normalize the path
	normalized := pathutil.Clean(path)

	// Check the normalized path for bypasses
	if err := DetectBypassAttempts(normalized); err != nil {
		return "", err
	}

	return normalized, nil
}

// IsEncodedPath checks if a path contains any URL encoding.
func IsEncodedPath(path string) bool {
	return strings.Contains(path, "%")
}

// DecodePathSafely attempts to URL decode a path safely.
// It returns an error if the decoded path contains suspicious patterns.
func DecodePathSafely(path string) (string, error) {
	if !IsEncodedPath(path) {
		return path, nil
	}

	// Attempt to decode
	decoded, err := url.QueryUnescape(path)
	if err != nil {
		return "", sperrors.NewValidationErrorWithDetails(
			path,
			"invalid URL encoding",
			err.Error(),
			sperrors.ErrInvalidPath,
		)
	}

	// Check if decoded path contains path traversal sequences
	// URL encoding path traversal is inherently suspicious
	if pathutil.ContainsDotDot(decoded) {
		return "", sperrors.NewValidationErrorWithDetails(
			path,
			"URL encoded path traversal detected",
			"decoded path contains '..'",
			sperrors.ErrBypassAttempt,
		)
	}

	// Validate the decoded path for other bypass attempts
	if err := DetectBypassAttempts(decoded); err != nil {
		return "", err
	}

	return decoded, nil
}
