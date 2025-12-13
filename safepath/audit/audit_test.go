package audit

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestNoopAuditor verifies that NoopAuditor does nothing and has no side effects.
func TestNoopAuditor(t *testing.T) {
	auditor := NewNoopAuditor()
	if auditor == nil {
		t.Fatal("NewNoopAuditor() returned nil")
	}

	// All operations should be no-op (no panics, no errors)
	auditor.LogAccess(&AccessEvent{
		Timestamp: time.Now(),
		Operation: "Test",
		Path:      "/test",
		Success:   true,
	})

	auditor.LogViolation(&ViolationEvent{
		Timestamp:     time.Now(),
		ViolationType: "Test",
		Severity:      SeverityHigh,
		Path:          "/test",
	})

	auditor.LogError(&ErrorEvent{
		Timestamp: time.Now(),
		Operation: "Test",
		Path:      "/test",
		Error:     "test error",
	})

	if err := auditor.Close(); err != nil {
		t.Errorf("NoopAuditor.Close() returned error: %v", err)
	}
}

// TestWriterAuditor_LogAccess verifies WriterAuditor logs access events correctly.
func TestWriterAuditor_LogAccess(t *testing.T) {
	tests := []struct {
		name  string
		event *AccessEvent
		want  []string // substrings that must be present
	}{
		{
			name: "successful access",
			event: &AccessEvent{
				Timestamp:    time.Date(2025, 12, 13, 10, 30, 0, 0, time.UTC),
				Operation:    "ReadFile",
				Path:         "test.txt",
				ResolvedPath: "/base/test.txt",
				Success:      true,
			},
			want: []string{"[ACCESS]", "SUCCESS", "op=ReadFile", "path=test.txt", "resolved=/base/test.txt"},
		},
		{
			name: "denied access",
			event: &AccessEvent{
				Timestamp:    time.Date(2025, 12, 13, 10, 30, 0, 0, time.UTC),
				Operation:    "ReadFile",
				Path:         "../../../etc/passwd",
				ResolvedPath: "",
				Success:      false,
				Error:        "path traversal detected",
			},
			want: []string{"[ACCESS]", "DENIED", "op=ReadFile", "path=../../../etc/passwd"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			auditor := NewWriterAuditor(&buf)

			auditor.LogAccess(tt.event)

			output := buf.String()
			for _, substr := range tt.want {
				if !strings.Contains(output, substr) {
					t.Errorf("LogAccess() output missing %q\nGot: %s", substr, output)
				}
			}
		})
	}
}

// TestWriterAuditor_LogViolation verifies WriterAuditor logs violations correctly.
func TestWriterAuditor_LogViolation(t *testing.T) {
	tests := []struct {
		name  string
		event *ViolationEvent
		want  []string
	}{
		{
			name: "path traversal attempt",
			event: &ViolationEvent{
				Timestamp:     time.Date(2025, 12, 13, 10, 30, 0, 0, time.UTC),
				ViolationType: "PathTraversal",
				Severity:      SeverityHigh,
				Path:          "../../../etc/passwd",
				AttemptedOp:   "ReadFile",
				Reason:        "path escapes base directory",
			},
			want: []string{"[VIOLATION]", "HIGH", "PathTraversal", "op=ReadFile", "path=../../../etc/passwd", "reason=path escapes base directory"},
		},
		{
			name: "symlink escape",
			event: &ViolationEvent{
				Timestamp:     time.Date(2025, 12, 13, 10, 30, 0, 0, time.UTC),
				ViolationType: "SymlinkEscape",
				Severity:      SeverityCritical,
				Path:          "/jail/link",
				AttemptedOp:   "Open",
				Reason:        "symlink points outside jail",
			},
			want: []string{"[VIOLATION]", "CRITICAL", "SymlinkEscape", "op=Open", "reason=symlink points outside jail"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			auditor := NewWriterAuditor(&buf)

			auditor.LogViolation(tt.event)

			output := buf.String()
			for _, substr := range tt.want {
				if !strings.Contains(output, substr) {
					t.Errorf("LogViolation() output missing %q\nGot: %s", substr, output)
				}
			}
		})
	}
}

// TestWriterAuditor_LogError verifies WriterAuditor logs errors correctly.
func TestWriterAuditor_LogError(t *testing.T) {
	var buf bytes.Buffer
	auditor := NewWriterAuditor(&buf)

	event := &ErrorEvent{
		Timestamp:  time.Date(2025, 12, 13, 10, 30, 0, 0, time.UTC),
		Operation:  "ReadFile",
		Path:       "/test/file.txt",
		Error:      "permission denied",
		ErrorType:  "PermissionDenied",
		Recoverable: false,
	}

	auditor.LogError(event)

	output := buf.String()
	wantSubstrings := []string{"[ERROR]", "op=ReadFile", "path=/test/file.txt", "error=permission denied"}

	for _, substr := range wantSubstrings {
		if !strings.Contains(output, substr) {
			t.Errorf("LogError() output missing %q\nGot: %s", substr, output)
		}
	}
}

// TestWriterAuditor_Close verifies Close returns no error.
func TestWriterAuditor_Close(t *testing.T) {
	var buf bytes.Buffer
	auditor := NewWriterAuditor(&buf)

	if err := auditor.Close(); err != nil {
		t.Errorf("WriterAuditor.Close() returned error: %v", err)
	}
}

// TestMultiAuditor verifies MultiAuditor logs to all wrapped auditors.
func TestMultiAuditor(t *testing.T) {
	var buf1, buf2, buf3 bytes.Buffer

	auditor1 := NewWriterAuditor(&buf1)
	auditor2 := NewWriterAuditor(&buf2)
	auditor3 := NewWriterAuditor(&buf3)

	multi := NewMultiAuditor(auditor1, auditor2, auditor3)

	// Test LogAccess
	accessEvent := &AccessEvent{
		Timestamp: time.Now(),
		Operation: "Test",
		Path:      "/test",
		Success:   true,
	}
	multi.LogAccess(accessEvent)

	if buf1.Len() == 0 {
		t.Error("MultiAuditor did not log to first auditor")
	}
	if buf2.Len() == 0 {
		t.Error("MultiAuditor did not log to second auditor")
	}
	if buf3.Len() == 0 {
		t.Error("MultiAuditor did not log to third auditor")
	}

	// Verify all have the same content
	if buf1.String() != buf2.String() || buf1.String() != buf3.String() {
		t.Error("MultiAuditor logged different content to different auditors")
	}

	// Reset buffers
	buf1.Reset()
	buf2.Reset()
	buf3.Reset()

	// Test LogViolation
	violationEvent := &ViolationEvent{
		Timestamp:     time.Now(),
		ViolationType: "Test",
		Severity:      SeverityMedium,
		Path:          "/test",
	}
	multi.LogViolation(violationEvent)

	if buf1.Len() == 0 || buf2.Len() == 0 || buf3.Len() == 0 {
		t.Error("MultiAuditor did not log violation to all auditors")
	}

	// Reset buffers
	buf1.Reset()
	buf2.Reset()
	buf3.Reset()

	// Test LogError
	errorEvent := &ErrorEvent{
		Timestamp: time.Now(),
		Operation: "Test",
		Path:      "/test",
		Error:     "test error",
	}
	multi.LogError(errorEvent)

	if buf1.Len() == 0 || buf2.Len() == 0 || buf3.Len() == 0 {
		t.Error("MultiAuditor did not log error to all auditors")
	}
}

// TestMultiAuditor_Close verifies Close is called on all wrapped auditors.
func TestMultiAuditor_Close(t *testing.T) {
	tests := []struct {
		name        string
		auditors    []Auditor
		wantErr     bool
		errContains string
	}{
		{
			name: "all close successfully",
			auditors: []Auditor{
				NewNoopAuditor(),
				NewNoopAuditor(),
			},
			wantErr: false,
		},
		{
			name: "first auditor fails",
			auditors: []Auditor{
				&mockAuditor{closeErr: errors.New("close error 1")},
				NewNoopAuditor(),
			},
			wantErr:     true,
			errContains: "close error 1",
		},
		{
			name: "multiple auditors fail, returns first error",
			auditors: []Auditor{
				&mockAuditor{closeErr: errors.New("first error")},
				&mockAuditor{closeErr: errors.New("second error")},
			},
			wantErr:     true,
			errContains: "first error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			multi := NewMultiAuditor(tt.auditors...)
			err := multi.Close()

			if tt.wantErr && err == nil {
				t.Error("MultiAuditor.Close() expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("MultiAuditor.Close() unexpected error: %v", err)
			}
			if tt.wantErr && err != nil {
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("MultiAuditor.Close() error = %v, want to contain %q", err, tt.errContains)
				}
			}
		})
	}
}

// TestSeverity_String verifies Severity.String() returns correct values.
func TestSeverity_String(t *testing.T) {
	tests := []struct {
		severity Severity
		want     string
	}{
		{SeverityLow, "LOW"},
		{SeverityMedium, "MEDIUM"},
		{SeverityHigh, "HIGH"},
		{SeverityCritical, "CRITICAL"},
		{Severity(999), "UNKNOWN"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := tt.severity.String()
			if got != tt.want {
				t.Errorf("Severity.String() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestConcurrentAccess verifies auditors work correctly with concurrent access
// when using a thread-safe writer.
func TestConcurrentAccess(t *testing.T) {
	// Use a thread-safe buffer wrapper
	safeBuf := &safeBuffer{}
	auditor := NewWriterAuditor(safeBuf)

	const goroutines = 50
	const iterations = 100

	var wg sync.WaitGroup
	wg.Add(goroutines * 3) // 3 types of operations

	// Concurrent LogAccess
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				auditor.LogAccess(&AccessEvent{
					Timestamp: time.Now(),
					Operation: "Test",
					Path:      "/test",
					Success:   true,
				})
			}
		}()
	}

	// Concurrent LogViolation
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				auditor.LogViolation(&ViolationEvent{
					Timestamp:     time.Now(),
					ViolationType: "Test",
					Severity:      SeverityMedium,
					Path:          "/test",
				})
			}
		}()
	}

	// Concurrent LogError
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				auditor.LogError(&ErrorEvent{
					Timestamp: time.Now(),
					Operation: "Test",
					Path:      "/test",
					Error:     "test error",
				})
			}
		}()
	}

	wg.Wait()

	// Verify we logged the expected number of events
	output := safeBuf.String()
	accessCount := strings.Count(output, "[ACCESS]")
	violationCount := strings.Count(output, "[VIOLATION]")
	errorCount := strings.Count(output, "[ERROR]")

	expectedCount := goroutines * iterations

	if accessCount != expectedCount {
		t.Errorf("Expected %d access events, got %d", expectedCount, accessCount)
	}
	if violationCount != expectedCount {
		t.Errorf("Expected %d violation events, got %d", expectedCount, violationCount)
	}
	if errorCount != expectedCount {
		t.Errorf("Expected %d error events, got %d", expectedCount, errorCount)
	}
}

// TestAccessEvent_Fields verifies AccessEvent fields are correctly set.
func TestAccessEvent_Fields(t *testing.T) {
	now := time.Now()
	userContext := map[string]string{"request_id": "123", "session_id": "abc"}

	event := &AccessEvent{
		Timestamp:    now,
		Operation:    "ReadFile",
		Path:         "test.txt",
		ResolvedPath: "/base/test.txt",
		Success:      true,
		Error:        "",
		UserID:       "user123",
		UserContext:  userContext,
	}

	if event.Timestamp != now {
		t.Error("AccessEvent.Timestamp not set correctly")
	}
	if event.Operation != "ReadFile" {
		t.Error("AccessEvent.Operation not set correctly")
	}
	if event.Path != "test.txt" {
		t.Error("AccessEvent.Path not set correctly")
	}
	if event.ResolvedPath != "/base/test.txt" {
		t.Error("AccessEvent.ResolvedPath not set correctly")
	}
	if !event.Success {
		t.Error("AccessEvent.Success not set correctly")
	}
	if event.UserID != "user123" {
		t.Error("AccessEvent.UserID not set correctly")
	}
	if event.UserContext["request_id"] != "123" {
		t.Error("AccessEvent.UserContext not set correctly")
	}
}

// TestViolationEvent_Fields verifies ViolationEvent fields are correctly set.
func TestViolationEvent_Fields(t *testing.T) {
	now := time.Now()
	details := map[string]string{"target": "/etc/passwd", "depth": "5"}

	event := &ViolationEvent{
		Timestamp:     now,
		ViolationType: "PathTraversal",
		Severity:      SeverityHigh,
		Path:          "../../../etc/passwd",
		AttemptedOp:   "ReadFile",
		Reason:        "path escapes jail",
		Details:       details,
		UserID:        "user123",
		SourceIP:      "192.168.1.100",
	}

	if event.Timestamp != now {
		t.Error("ViolationEvent.Timestamp not set correctly")
	}
	if event.ViolationType != "PathTraversal" {
		t.Error("ViolationEvent.ViolationType not set correctly")
	}
	if event.Severity != SeverityHigh {
		t.Error("ViolationEvent.Severity not set correctly")
	}
	if event.Path != "../../../etc/passwd" {
		t.Error("ViolationEvent.Path not set correctly")
	}
	if event.AttemptedOp != "ReadFile" {
		t.Error("ViolationEvent.AttemptedOp not set correctly")
	}
	if event.Reason != "path escapes jail" {
		t.Error("ViolationEvent.Reason not set correctly")
	}
	if event.Details["target"] != "/etc/passwd" {
		t.Error("ViolationEvent.Details not set correctly")
	}
	if event.UserID != "user123" {
		t.Error("ViolationEvent.UserID not set correctly")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Error("ViolationEvent.SourceIP not set correctly")
	}
}

// TestErrorEvent_Fields verifies ErrorEvent fields are correctly set.
func TestErrorEvent_Fields(t *testing.T) {
	now := time.Now()
	details := map[string]string{"errno": "EACCES", "code": "13"}

	event := &ErrorEvent{
		Timestamp:   now,
		Operation:   "WriteFile",
		Path:        "/readonly/file.txt",
		Error:       "permission denied",
		ErrorType:   "PermissionDenied",
		Details:     details,
		Recoverable: false,
	}

	if event.Timestamp != now {
		t.Error("ErrorEvent.Timestamp not set correctly")
	}
	if event.Operation != "WriteFile" {
		t.Error("ErrorEvent.Operation not set correctly")
	}
	if event.Path != "/readonly/file.txt" {
		t.Error("ErrorEvent.Path not set correctly")
	}
	if event.Error != "permission denied" {
		t.Error("ErrorEvent.Error not set correctly")
	}
	if event.ErrorType != "PermissionDenied" {
		t.Error("ErrorEvent.ErrorType not set correctly")
	}
	if event.Details["errno"] != "EACCES" {
		t.Error("ErrorEvent.Details not set correctly")
	}
	if event.Recoverable {
		t.Error("ErrorEvent.Recoverable not set correctly")
	}
}

// TestMultiAuditor_EmptyList verifies MultiAuditor works with no auditors.
func TestMultiAuditor_EmptyList(t *testing.T) {
	multi := NewMultiAuditor()

	// Should not panic
	multi.LogAccess(&AccessEvent{Timestamp: time.Now()})
	multi.LogViolation(&ViolationEvent{Timestamp: time.Now()})
	multi.LogError(&ErrorEvent{Timestamp: time.Now()})

	if err := multi.Close(); err != nil {
		t.Errorf("MultiAuditor.Close() with empty list returned error: %v", err)
	}
}

// mockAuditor is a test helper that simulates an auditor with configurable Close behavior.
type mockAuditor struct {
	closeErr error
}

func (m *mockAuditor) LogAccess(event *AccessEvent)       {}
func (m *mockAuditor) LogViolation(event *ViolationEvent) {}
func (m *mockAuditor) LogError(event *ErrorEvent)         {}
func (m *mockAuditor) Close() error                       { return m.closeErr }

// safeBuffer is a thread-safe buffer for testing concurrent writes.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
