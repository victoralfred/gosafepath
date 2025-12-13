// Package safepath_test provides fuzz testing for path traversal prevention.
// Fuzz tests use randomized inputs to discover edge cases and potential crashes.
package safepath_test

import (
	"os"
	"testing"

	"github.com/victoralfred/gowritter/safepath"
)

// FuzzValidatePath fuzzes the main ValidatePath function.
// This is the critical entry point for all path validation.
func FuzzValidatePath(f *testing.F) {
	// Create a temporary base directory for fuzzing
	baseDir := f.TempDir()

	// Seed corpus with interesting inputs
	corpus := []string{
		"test.txt",
		"../../../etc/passwd",
		".",
		"..",
		"",
		"/",
		"//",
		"test/../../../secret",
		"%2e%2e%2f",
		"\x00",
		"test\x00.txt",
		"very/long/path/with/many/components",
		"test\n.txt",
		"test\r\n.txt",
		"\u002e\u002e\u002f",
		string(make([]byte, 10000)), // Very long path
		"test\\..\\..\\secret",
		"C:\\Windows\\System32",
		"//server/share",
		"../../../../../../../../../../../../../etc/passwd",
	}

	for _, c := range corpus {
		f.Add(c)
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		// Just ensure ValidatePath doesn't panic
		// We don't care about the result, just that it handles all inputs gracefully
		_, _ = sp.ReadFile(path)
	})
}

// FuzzBypassDetection fuzzes the bypass detection logic.
func FuzzBypassDetection(f *testing.F) {
	baseDir := f.TempDir()

	// Seed with bypass attempt patterns
	corpus := []string{
		"%2e%2e%2f",
		"%252e%252e%252f",
		"\u002e\u002e\u002f",
		"test\x00.txt",
		"%00",
		"%2e%2e/",
		"..%2f",
		"\uff0e\uff0e/",
		string([]byte{0xc0, 0xae}), // Overlong UTF-8
	}

	for _, c := range corpus {
		f.Add(c)
	}

	sp, err := safepath.New(baseDir, safepath.WithBypassDetection(true))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		// Should not panic even with malicious inputs
		_, _ = sp.ReadFile(path)
	})
}

// FuzzSafePath_ReadFile fuzzes the ReadFile operation test.
func FuzzSafePath_ReadFile(f *testing.F) {
	baseDir := f.TempDir()

	// Create some test files
	testFiles := []string{"test.txt", "file.dat", "document.pdf"}
	for _, name := range testFiles {
		// #nosec G306 -- 0600 is secure permission for test files
		if err := os.WriteFile(baseDir+"/"+name, []byte("test"), 0600); err != nil {
			f.Fatal(err)
		}
		f.Add(name)
	}

	// Add malicious paths
	f.Add("../../../etc/passwd")
	f.Add("\x00../etc/passwd")
	f.Add("%2e%2e%2f%2e%2e%2f")

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_, _ = sp.ReadFile(path)
	})
}

// FuzzSafePath_WriteFile fuzzes the WriteFile operation.
func FuzzSafePath_WriteFile(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("test.txt", []byte("content"))
	f.Add("../../../etc/passwd", []byte("malicious"))
	f.Add("\x00test.txt", []byte("nullbyte"))
	f.Add("%2e%2e%2ftest", []byte("encoded"))

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string, data []byte) {
		_ = sp.WriteFile(path, data, 0600)
	})
}

// FuzzSafePath_Stat fuzzes the Stat operation.
func FuzzSafePath_Stat(f *testing.F) {
	baseDir := f.TempDir()

	// Create test file
	testFile := baseDir + "/test.txt"
	if err := os.WriteFile(testFile, []byte("test"), 0600); err != nil {
		f.Fatal(err)
	}

	f.Add("test.txt")
	f.Add("../../../etc/passwd")
	f.Add("\x00")
	f.Add(".")
	f.Add("..")

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_, _ = sp.Stat(path)
	})
}

// FuzzSafePath_Remove fuzzes the Remove operation.
func FuzzSafePath_Remove(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("test.txt")
	f.Add("../../../etc/passwd")
	f.Add("\x00test.txt")
	f.Add("/")
	f.Add("..")

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		// Create file first (might fail, that's okay)
		_ = sp.WriteFile(path, []byte("test"), 0600)

		// Try to remove it
		_ = sp.Remove(path)
	})
}

// FuzzSafePath_Mkdir fuzzes the Mkdir operation.
func FuzzSafePath_Mkdir(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("testdir")
	f.Add("../../../tmp/evil")
	f.Add("\x00dir")
	f.Add("/etc")
	f.Add(".")

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_ = sp.Mkdir(path, 0700)
	})
}

// FuzzSafePath_Rename fuzzes the Rename operation.
func FuzzSafePath_Rename(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("old.txt", "new.txt")
	f.Add("test.txt", "../../../etc/passwd")
	f.Add("\x00old.txt", "new.txt")
	f.Add("old.txt", "\x00new.txt")

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, oldPath, newPath string) {
		// Create source file (might fail, that's okay)
		_ = sp.WriteFile(oldPath, []byte("test"), 0600)

		// Try to rename
		_ = sp.Rename(oldPath, newPath)
	})
}

// FuzzSafePath_WithExtensions fuzzes extension validation.
func FuzzSafePath_WithExtensions(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("test.txt")
	f.Add("test.exe")
	f.Add("test.exe.txt")
	f.Add("test")
	f.Add(".hidden")
	f.Add("test.")

	sp, err := safepath.New(baseDir,
		safepath.WithAllowedExtensions(".txt", ".pdf"),
	)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_, _ = sp.ReadFile(path)
	})
}

// FuzzSafePath_LongPaths fuzzes handling of very long paths.
func FuzzSafePath_LongPaths(f *testing.F) {
	baseDir := f.TempDir()

	// Seed with paths of various lengths
	for length := 1; length <= 10000; length *= 10 {
		path := string(make([]byte, length))
		for i := range path {
			path = string([]byte{byte('a' + (i % 26))})
		}
		f.Add(path)
	}

	sp, err := safepath.New(baseDir, safepath.WithMaxPathLength(8192))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_, _ = sp.ReadFile(path)
	})
}

// FuzzSafePath_SpecialCharacters fuzzes paths with special characters.
func FuzzSafePath_SpecialCharacters(f *testing.F) {
	baseDir := f.TempDir()

	// Seed with various special characters
	specialChars := []string{
		"\x00",                     // Null byte
		"\r",                       // Carriage return
		"\n",                       // Newline
		"\t",                       // Tab
		"\\",                       // Backslash
		"/",                        // Forward slash
		"*",                        // Asterisk
		"?",                        // Question mark
		"<",                        // Less than
		">",                        // Greater than
		"|",                        // Pipe
		":",                        // Colon
		"\"",                       // Quote
		"\u0000",                   // Unicode null
		"\uffff",                   // Unicode max BMP
		string([]byte{0xff, 0xfe}), // Invalid UTF-8
	}

	for _, char := range specialChars {
		f.Add("test" + char + ".txt")
		f.Add(char + "test.txt")
		f.Add("test.txt" + char)
	}

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_, _ = sp.ReadFile(path)
	})
}

// FuzzSafePath_UnicodeNormalization fuzzes Unicode path handling.
func FuzzSafePath_UnicodeNormalization(f *testing.F) {
	baseDir := f.TempDir()

	// Unicode normalization forms
	corpus := []string{
		"\u002e\u002e\u002f",       // Unicode dots and slash
		"\uff0e\uff0e\uff0f",       // Full-width dots and slash
		"\u00b7\u00b7/",            // Middle dots
		"\u0041\u0300",             // A with combining grave accent
		"café",                     // é as single character
		"café",                     // é as e + combining acute
		"\u212b",                   // Angstrom sign
		"Å",                        // A + combining ring above
		string([]byte{0xc0, 0x80}), // Overlong encoding of NULL
		string([]byte{0xc0, 0xae}), // Overlong encoding of .
		string([]byte{0xc0, 0xaf}), // Overlong encoding of /
	}

	for _, c := range corpus {
		f.Add(c)
	}

	sp, err := safepath.New(baseDir, safepath.WithBypassDetection(true))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		_, _ = sp.ReadFile(path)
	})
}

// FuzzSafePath_ConcurrentOperations fuzzes concurrent access.
func FuzzSafePath_ConcurrentOperations(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("test.txt")
	f.Add("../../../etc/passwd")

	sp, err := safepath.New(baseDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		// Launch multiple operations concurrently
		done := make(chan bool, 5)

		go func() {
			_, _ = sp.ReadFile(path)
			done <- true
		}()

		go func() {
			_ = sp.WriteFile(path, []byte("test"), 0600)
			done <- true
		}()

		go func() {
			_, _ = sp.Stat(path)
			done <- true
		}()

		go func() {
			_, _ = sp.Exists(path)
			done <- true
		}()

		go func() {
			_ = sp.Remove(path)
			done <- true
		}()

		// Wait for all operations
		for i := 0; i < 5; i++ {
			<-done
		}
	})
}

// FuzzSafePath_CacheValidation fuzzes the caching mechanism.
func FuzzSafePath_CacheValidation(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("test.txt")
	f.Add("../../../etc/passwd")
	f.Add("same/path/repeated")

	sp, err := safepath.New(baseDir,
		safepath.WithCacheSize(100),
	)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, path string) {
		// Call multiple times to test cache hits
		for i := 0; i < 10; i++ {
			_, _ = sp.ReadFile(path)
		}
	})
}

// FuzzSafePath_ConfigOptions fuzzes various configuration combinations.
func FuzzSafePath_ConfigOptions(f *testing.F) {
	baseDir := f.TempDir()

	f.Add("test.txt", true, true, false)
	f.Add("../../../etc/passwd", false, false, true)

	f.Fuzz(func(_ *testing.T, path string, symlinks, bypass, strict bool) {
		sp, err := safepath.New(baseDir,
			safepath.WithSymlinks(symlinks),
			safepath.WithBypassDetection(bypass),
			safepath.WithStrictMode(strict),
		)
		if err != nil {
			return // Invalid config, skip
		}

		_, _ = sp.ReadFile(path)
	})
}
