# GoSafePath AI Coding Instructions

## Project Overview
GoSafePath is a security-critical Go library for safe file path validation and operations. It prevents path traversal attacks through defense-in-depth validation including canonicalization, symlink resolution, bypass detection, and TOCTOU protection.

## Architecture
- **Modular design**: Separate packages for config, errors, validation, audit logging, and file operations
- **Functional options pattern**: Use `config.With*` functions for configuration (e.g., `config.WithSymlinks(true)`)
- **Sentinel errors**: 13 predefined errors in `errors` package, check with `errors.Is(err, errors.ErrPathEscape)`
- **Structured errors**: Use `errors.PathError` for context-rich errors with Op, Path, ResolvedPath fields
- **Internal utilities**: Path operations in `internal/pathutil` package

## Key Patterns
### Configuration
```go
// Secure defaults with functional options
validator := safepath.New("/base/dir",
    config.WithSymlinks(false),        // Default: deny symlinks
    config.WithBypassDetection(true),  // Default: detect encoding tricks
    config.WithAuditLogging(true),     // Default: log security events
)
```

### Error Handling
```go
// Wrap errors with context
if err != nil {
    return fmt.Errorf("failed to validate path: %w", err)
}

// Use custom error types
return &errors.PathError{
    Op:   "Open",
    Path: path,
    Err:  errors.ErrPathEscape,
}
```

### Testing
- **Table-driven tests**: Use `[]struct` for test cases
- **Security tests**: Test OWASP bypasses (double encoding, Unicode, null bytes)
- **Coverage requirement**: ≥80% overall, 100% for security code
- **Benchmarks**: Use `func Benchmark*(b *testing.B)` for performance

### Code Organization
```go
// Package comment required
package validator

import (
    // Standard library
    "fmt"
    "os"

    // External dependencies
    "github.com/external/package"

    // Internal packages
    "github.com/victoralfred/gowritter/safepath/errors"
)
```

## Development Workflow
- **Branch naming**: `type/issue-description` (e.g., `feature/123-add-validation`)
- **Commits**: Conventional commits (`feat: add bypass detection`)
- **Testing**: `go test -race -cover ./...`
- **Linting**: `golangci-lint run`
- **Security**: `gosec ./...` and `govulncheck ./...`
- **Formatting**: `gofmt -s` (enforced in CI)

## Security Principles
- **Defense in depth**: Multiple validation layers
- **Fail securely**: Deny by default, explicit opt-in for permissive modes
- **Audit everything**: Log all access attempts and violations
- **No trust**: Validate all inputs, assume malicious intent
- **TOCTOU protection**: Re-validate immediately before operations

## Common Patterns
- Use `filepath.Clean()` but wrap with additional normalization
- Check `pathutil.IsWithinBase()` for jail validation
- Detect bypasses: double encoding (`%252e`), Unicode tricks, null bytes
- Handle symlinks carefully: resolve vs. allow but not follow
- Cache canonicalization for performance, but invalidate on config changes

Reference: `safepath/config/config.go`, `safepath/errors/errors.go`, `safepath/internal/pathutil/pathutil.go`