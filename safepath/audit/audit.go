// Package audit provides security audit logging for the safepath library.
// It enables monitoring, compliance, and security incident detection by logging
// all file access attempts, violations, and errors.
package audit

import (
	"fmt"
	"io"
	"time"
)

// Auditor is the interface for audit logging implementations.
// All auditors must be safe for concurrent use by multiple goroutines.
type Auditor interface {
	// LogAccess logs a file access attempt (both successful and failed).
	// This should be called for every file operation to maintain an audit trail.
	LogAccess(event *AccessEvent)

	// LogViolation logs a security violation (e.g., path traversal attempt).
	// This should be called when a security policy is violated.
	LogViolation(event *ViolationEvent)

	// LogError logs an error that occurred during validation or file operation.
	// This should be called for operational errors (not security violations).
	LogError(event *ErrorEvent)

	// Close closes the auditor and releases any resources.
	// Implementations should flush any buffered logs before returning.
	Close() error
}

// AccessEvent represents a file access attempt.
type AccessEvent struct {
	// Timestamp is when the access was attempted
	Timestamp time.Time

	// Operation is the operation being performed (e.g., "Open", "ReadFile", "WriteFile")
	Operation string

	// Path is the original path provided by the caller
	Path string

	// ResolvedPath is the canonicalized/resolved absolute path
	// May be empty if validation failed before resolution
	ResolvedPath string

	// Success indicates whether the access was allowed
	Success bool

	// Error contains the error message if Success is false
	Error string

	// UserID is an optional identifier for the user/process performing the operation
	UserID string

	// UserContext contains optional additional context (e.g., request ID, session ID)
	UserContext map[string]string
}

// ViolationEvent represents a security violation.
type ViolationEvent struct {
	// Timestamp is when the violation occurred
	Timestamp time.Time

	// ViolationType categorizes the violation (e.g., "PathTraversal", "SymlinkEscape")
	ViolationType string

	// Severity indicates the severity level (Low, Medium, High, Critical)
	Severity Severity

	// Path is the path that caused the violation
	Path string

	// AttemptedOp is the operation that was attempted
	AttemptedOp string

	// Reason describes why the access was denied
	Reason string

	// Details contains additional context about the violation
	Details map[string]string

	// UserID is an optional identifier for the user/process that attempted the violation
	UserID string

	// SourceIP is an optional source IP address (useful for network-based applications)
	SourceIP string
}

// ErrorEvent represents an error during validation or file operation.
type ErrorEvent struct {
	// Timestamp is when the error occurred
	Timestamp time.Time

	// Operation is the operation that failed
	Operation string

	// Path is the path involved in the error
	Path string

	// Error is the error message
	Error string

	// ErrorType categorizes the error (e.g., "IOError", "PermissionDenied")
	ErrorType string

	// Details contains additional error context
	Details map[string]string

	// Recoverable indicates if the error is recoverable
	Recoverable bool
}

// Severity represents the severity level of a security violation.
type Severity int

const (
	// SeverityLow indicates a low-severity violation (informational)
	SeverityLow Severity = iota

	// SeverityMedium indicates a medium-severity violation (suspicious activity)
	SeverityMedium

	// SeverityHigh indicates a high-severity violation (likely attack attempt)
	SeverityHigh

	// SeverityCritical indicates a critical-severity violation (definite attack)
	SeverityCritical
)

// String returns the string representation of a severity level.
func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// MultiAuditor wraps multiple auditors and logs to all of them.
// This is useful for logging to both file and structured logger simultaneously.
type MultiAuditor struct {
	auditors []Auditor
}

// NewMultiAuditor creates a new MultiAuditor that logs to all provided auditors.
func NewMultiAuditor(auditors ...Auditor) *MultiAuditor {
	return &MultiAuditor{
		auditors: auditors,
	}
}

// LogAccess logs to all wrapped auditors.
func (m *MultiAuditor) LogAccess(event *AccessEvent) {
	for _, auditor := range m.auditors {
		auditor.LogAccess(event)
	}
}

// LogViolation logs to all wrapped auditors.
func (m *MultiAuditor) LogViolation(event *ViolationEvent) {
	for _, auditor := range m.auditors {
		auditor.LogViolation(event)
	}
}

// LogError logs to all wrapped auditors.
func (m *MultiAuditor) LogError(event *ErrorEvent) {
	for _, auditor := range m.auditors {
		auditor.LogError(event)
	}
}

// Close closes all wrapped auditors.
func (m *MultiAuditor) Close() error {
	var firstErr error
	for _, auditor := range m.auditors {
		if err := auditor.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// NoopAuditor is an auditor that does nothing.
// Use this for maximum performance when audit logging is disabled.
type NoopAuditor struct{}

// NewNoopAuditor creates a new no-op auditor.
func NewNoopAuditor() *NoopAuditor {
	return &NoopAuditor{}
}

// LogAccess does nothing.
func (n *NoopAuditor) LogAccess(event *AccessEvent) {}

// LogViolation does nothing.
func (n *NoopAuditor) LogViolation(event *ViolationEvent) {}

// LogError does nothing.
func (n *NoopAuditor) LogError(event *ErrorEvent) {}

// Close does nothing.
func (n *NoopAuditor) Close() error {
	return nil
}

// WriterAuditor is a simple auditor that writes plain text logs to an io.Writer.
// This is useful for logging to stdout, stderr, or a simple file.
type WriterAuditor struct {
	writer io.Writer
}

// NewWriterAuditor creates a new auditor that writes to the given writer.
func NewWriterAuditor(w io.Writer) *WriterAuditor {
	return &WriterAuditor{
		writer: w,
	}
}

// LogAccess writes an access event to the writer.
func (w *WriterAuditor) LogAccess(event *AccessEvent) {
	status := "SUCCESS"
	if !event.Success {
		status = "DENIED"
	}
	w.write("[ACCESS] %s | %s | op=%s path=%s resolved=%s\n",
		event.Timestamp.Format(time.RFC3339),
		status,
		event.Operation,
		event.Path,
		event.ResolvedPath,
	)
}

// LogViolation writes a violation event to the writer.
func (w *WriterAuditor) LogViolation(event *ViolationEvent) {
	w.write("[VIOLATION] %s | %s | %s | op=%s path=%s reason=%s\n",
		event.Timestamp.Format(time.RFC3339),
		event.Severity.String(),
		event.ViolationType,
		event.AttemptedOp,
		event.Path,
		event.Reason,
	)
}

// LogError writes an error event to the writer.
func (w *WriterAuditor) LogError(event *ErrorEvent) {
	w.write("[ERROR] %s | op=%s path=%s error=%s\n",
		event.Timestamp.Format(time.RFC3339),
		event.Operation,
		event.Path,
		event.Error,
	)
}

// Close does nothing for WriterAuditor (caller manages the writer lifecycle).
func (w *WriterAuditor) Close() error {
	return nil
}

// write is a helper to write formatted output to the writer.
func (w *WriterAuditor) write(format string, args ...interface{}) {
	// Ignore write errors - audit logging should not cause application failures
	_, _ = io.WriteString(w.writer, fmt.Sprintf(format, args...))
}
