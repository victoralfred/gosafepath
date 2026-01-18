package validator

import (
	"errors"
	"path/filepath"
	"testing"

	sperrors "github.com/victoralfred/gowritter/safepath/errors"
)

func TestCheckNullBytes(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"clean path", "file.txt", false},
		{"path with subdirectory", "sub/dir/file.txt", false},
		{"null byte at end", "file.txt\x00", true},
		{"null byte in middle", "file\x00.txt", true},
		{"null byte at start", "\x00file.txt", true},
		{"multiple null bytes", "fi\x00le.t\x00xt", true},
		{"null byte bypass extension", "file.txt\x00.jpg", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckNullBytes(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckNullBytes() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, sperrors.ErrNullByte) {
				t.Errorf("CheckNullBytes() wrong error type = %v", err)
			}
		})
	}
}

func TestCheckURLEncoding(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"clean path", "file.txt", false},
		{"path with spaces (valid)", "my file.txt", false},
		{"single encoded traversal", "../%2e%2e/file.txt", true},
		{"double encoded traversal", "%252e%252e%252f", true},
		{"encoded slash", "path%2Fto%2Ffile", true},
		{"encoded backslash", "path%5Cto%5Cfile", true},
		{"encoded dot", "file%2Etxt", true},
		{"mixed encoding", "..%2f%2e%2e", true},
		{"uppercase encoding", "%2E%2E%2F", true},
		{"legitimate URL encoded space", "my%20file.txt", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckURLEncoding(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckURLEncoding() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, sperrors.ErrBypassAttempt) {
				t.Errorf("CheckURLEncoding() wrong error type = %v", err)
			}
		})
	}
}

func TestCheckDoubleEncoding(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"clean path", "file.txt", false},
		{"single encoding", "%2e%2e%2f", false}, // Not double encoded
		{"double encoded dot", "%252e", true},
		{"double encoded slash", "%252f", true},
		{"double encoded traversal", "%252e%252e%252f", true},
		{"triple encoded", "%25252e", true},
		{"no encoding", "normal/path", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckDoubleEncoding(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckDoubleEncoding() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCheckUnicodeNormalization(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"clean ASCII path", "file.txt", false},
		{"legitimate Unicode (é)", "café.txt", false},
		{"fullwidth period", "file\uff0etxt", true}, // Fullwidth dot
		{"one dot leader", "file\u2024txt", true},
		{"two dot leader", "file\u2025txt", true},
		{"horizontal ellipsis", "file\u2026", true},
		{"dot above", "file\u02d9txt", true},
		{"dot operator", "file\u22c5txt", true},
		{"division slash", "path\u2215file", true},
		{"fraction slash", "path\u2044file", true},
		{"big solidus", "path\u29f8file", true},
		{"combining diacritical", "file\u0301.txt", true}, // Combining accent
		{"combining enclosing", "file\u20dftxt", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckUnicodeNormalization(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckUnicodeNormalization() error = %v, wantErr %v for path %q", err, tt.wantErr, tt.path)
			}
		})
	}
}

func TestCheckSuspiciousPatterns(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"clean path", "file.txt", false},
		{"hidden file (Unix)", ".hidden", false},
		{"double dot parent", "..", false},
		{"triple dots", "file...txt", true},
		{"multiple consecutive dots", ".....", true},
		{"mixed separators", "path/to\\file", true},
		{"tab character", "file\ttxt", true},
		{"newline character", "file\ntxt", true},
		{"carriage return", "file\rtxt", true},
		{"control character", "file\x01txt", true},
		{"bell character", "file\x07txt", true},
		{"path with hyphen", "my-file.txt", false},
		{"path with underscore", "my_file.txt", false},
		{"suspicious leading dots", "...file", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckSuspiciousPatterns(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckSuspiciousPatterns() error = %v, wantErr %v for path %q", err, tt.wantErr, tt.path)
			}
		})
	}
}

func TestDetectBypassAttempts(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		// Valid paths
		{"simple file", "file.txt", false},
		{"subdirectory", "sub/dir/file.txt", false},
		{"hidden file", ".hidden", false},
		{"file with dots", "version.1.0.txt", false},

		// Null byte attacks
		{"null byte extension bypass", "file.txt\x00.jpg", true},
		{"null byte in path", "path\x00/file.txt", true},

		// URL encoding attacks
		{"single encoded traversal", "%2e%2e%2ffile", true},
		{"double encoded traversal", "%252e%252e%252f", true},
		{"encoded slash", "path%2Ffile", true},
		{"encoded backslash", "path%5Cfile", true},

		// Unicode attacks
		{"fullwidth dot", "file\uff0etxt", true},
		{"division slash", "path\u2215file", true},
		{"combining character", "file\u0301txt", true},

		// Suspicious patterns
		{"triple dots", "file...txt", true},
		{"mixed separators", "path/to\\file", true},
		{"tab in path", "file\ttxt", true},
		{"control character", "file\x01txt", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := DetectBypassAttempts(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("DetectBypassAttempts() error = %v, wantErr %v for path %q", err, tt.wantErr, tt.path)
			}
			if err != nil && !sperrors.IsSecurityViolation(err) && !errors.Is(err, sperrors.ErrInvalidPath) {
				t.Errorf("DetectBypassAttempts() should return security violation, got %v", err)
			}
		})
	}
}

func TestCheckEncodingBypass(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"clean path", "file.txt", false},
		{"null byte", "file\x00.txt", true},
		{"single URL encoding", "%2e%2e%2f", true},
		{"double URL encoding", "%252e%252e", true},
		{"Unicode fullwidth", "file\uff0etxt", true},
		{"legitimate path", "my-file_v1.0.txt", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckEncodingBypass(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckEncodingBypass() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestNormalizeAndValidate(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		want    string
		wantErr bool
	}{
		{"clean path", "file.txt", "file.txt", false},
		{"path with dots", "./file.txt", "file.txt", false},
		{"path with redundant separators", "path//to/file", filepath.Join("path", "to", "file"), false},
		{"null byte attack", "file\x00.txt", "", true},
		{"URL encoded attack", "%2e%2e%2f", "", true},
		{"Unicode attack", "file\uff0etxt", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeAndValidate(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("NormalizeAndValidate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("NormalizeAndValidate() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIsEncodedPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"clean path", "file.txt", false},
		{"encoded space", "my%20file.txt", true},
		{"encoded dot", "%2e%2e", true},
		{"percent in name", "100%.txt", true}, // Technically has %, but not encoded
		{"no encoding", "normal/path/file", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsEncodedPath(tt.path); got != tt.want {
				t.Errorf("IsEncodedPath() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecodePathSafely(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		want    string
		wantErr bool
	}{
		{"clean path", "file.txt", "file.txt", false},
		{"legitimate encoded space", "my%20file.txt", "my file.txt", false},
		{"encoded traversal attack", "%2e%2e%2f", "", true},
		{"double encoded attack", "%252e%252e", "", true},
		{"invalid encoding", "%ZZ", "", true},
		{"no encoding", "normal/path", "normal/path", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodePathSafely(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodePathSafely() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("DecodePathSafely() = %q, want %q", got, tt.want)
			}
		})
	}
}

// Security-focused test cases based on OWASP recommendations.
func TestOWASPBypassTechniques(t *testing.T) {
	owaspTests := []struct {
		name       string
		path       string
		technique  string
		shouldFail bool
	}{
		// Basic encoding
		{"dot-dot slash", "../../../etc/passwd", "none", false}, // Will be caught by canonicalization
		{"URL encoded", "%2e%2e%2f%2e%2e%2f", "URL encoding", true},
		{"double encoded", "%252e%252e%252f", "double encoding", true},

		// Unicode tricks
		{"fullwidth dot", "\uff0e\uff0e/", "fullwidth Unicode", true},
		{"division slash", "\u2215etc\u2215passwd", "Unicode slash", true},

		// Null byte injection
		{"null byte extension", "safe.txt\x00.php", "null byte", true},
		{"null byte path", "path\x00/../../etc/passwd", "null byte", true},

		// Mixed techniques
		{"URL + null", "%2e%2e\x00/etc", "URL + null byte", true},
		{"Unicode + dots", "\uff0e..", "Unicode + dots", true},

		// Control characters
		{"tab separator", "path\t/\tfile", "tab characters", true},
		{"newline separator", "path\n/\nfile", "newline characters", true},

		// Multiple encoding layers
		{"triple encoded", "%25252e", "triple encoding", true},

		// Legitimate paths (should pass)
		{"normal file", "documents/report.pdf", "none", false},
		{"hidden file", ".bashrc", "none", false},
		{"version dots", "app.v1.2.3.tar.gz", "none", false},
	}

	for _, tt := range owaspTests {
		t.Run(tt.name, func(t *testing.T) {
			err := DetectBypassAttempts(tt.path)
			hasBypass := err != nil

			if hasBypass != tt.shouldFail {
				if tt.shouldFail {
					t.Errorf("OWASP technique %q not detected for path %q", tt.technique, tt.path)
				} else {
					t.Errorf("False positive for legitimate path %q: %v", tt.path, err)
				}
			}
		})
	}
}

// Benchmark tests for performance validation.
func BenchmarkDetectBypassAttempts(b *testing.B) {
	paths := []string{
		"normal/path/file.txt",
		"%2e%2e%2f%2e%2e%2f",
		"file\x00.txt",
		"file\uff0etxt",
		"path...file",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, path := range paths {
			_ = DetectBypassAttempts(path)
		}
	}
}

func BenchmarkCheckNullBytes(b *testing.B) {
	path := "normal/path/to/file.txt"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = CheckNullBytes(path)
	}
}

func BenchmarkCheckURLEncoding(b *testing.B) {
	path := "%2e%2e%2fpath%2ffile"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = CheckURLEncoding(path)
	}
}

func BenchmarkCheckUnicodeNormalization(b *testing.B) {
	path := "path/to/file.txt"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = CheckUnicodeNormalization(path)
	}
}
