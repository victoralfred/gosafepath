// Package audit provides security audit logging interfaces and implementations.
// This is a stub file that will be fully implemented in Phase 3.
package audit

// Auditor is the interface for audit logging implementations.
// Implementations should log security-relevant events for monitoring and compliance.
type Auditor interface {
	// LogAccess logs a file access attempt.
	LogAccess(event AccessEvent)

	// LogViolation logs a security violation.
	LogViolation(event ViolationEvent)

	// LogError logs an error that occurred during validation or operation.
	LogError(event ErrorEvent)
}

// AccessEvent represents a file access attempt.
type AccessEvent struct {
	// Timestamp is when the access was attempted.
	Timestamp int64

	// Operation is the operation being performed (e.g., "Open", "ReadFile").
	Operation string

	// Path is the original path provided by the caller.
	Path string

	// ResolvedPath is the canonicalized/resolved path.
	ResolvedPath string

	// Success indicates whether the access was allowed.
	Success bool

	// UserContext contains optional user/request context.
	UserContext interface{}
}

// ViolationEvent represents a security violation.
type ViolationEvent struct {
	// Timestamp is when the violation occurred.
	Timestamp int64

	// Reason describes why the access was denied.
	Reason string

	// Path is the path that caused the violation.
	Path string

	// AttemptedOp is the operation that was attempted.
	AttemptedOp string

	// Details contains additional context about the violation.
	Details map[string]interface{}
}

// ErrorEvent represents an error during validation or operation.
type ErrorEvent struct {
	// Timestamp is when the error occurred.
	Timestamp int64

	// Operation is the operation that failed.
	Operation string

	// Path is the path involved in the error.
	Path string

	// Error is the error message.
	Error string

	// Details contains additional error context.
	Details map[string]interface{}
}
