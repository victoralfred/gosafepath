# Contributing to GoSafePath

Thank you for your interest in contributing to GoSafePath! This document provides guidelines for contributing to this security-critical library.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Workflow](#development-workflow)
- [Commit Guidelines](#commit-guidelines)
- [Pull Request Process](#pull-request-process)
- [Coding Standards](#coding-standards)
- [Testing Requirements](#testing-requirements)
- [Security Guidelines](#security-guidelines)
- [Documentation](#documentation)

## Code of Conduct

- Be respectful and inclusive
- Focus on constructive feedback
- Assume good intentions
- Security issues should be reported privately

## Getting Started

### Prerequisites

- Go 1.21 or higher
- Git
- golangci-lint (for local linting)
- gosec (for security scanning)

### Initial Setup

```bash
# Clone the repository
git clone https://github.com/victoralfred/gowritter.git
cd gowritter/source

# Install dependencies
go mod download

# Run tests to ensure everything works
go test ./...

# Install development tools
go install github.com/securego/gosec/v2/cmd/gosec@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
```

## Development Workflow

### 1. Create a Feature Branch

```bash
# Update main branch
git checkout main
git pull origin main

# Create feature branch (use conventional naming)
git checkout -b feature/123-description
# or
git checkout -b fix/456-bug-description
# or
git checkout -b security/789-vulnerability-fix
```

### Branch Naming Convention

```
<type>/<issue-number>-<short-description>

Types:
  feature/    - New functionality
  fix/        - Bug fixes
  security/   - Security patches
  refactor/   - Code refactoring
  docs/       - Documentation
  test/       - Test improvements
  perf/       - Performance improvements
  chore/      - Maintenance
```

### 2. Make Changes

- Write clean, idiomatic Go code
- Add comprehensive tests
- Update documentation
- Follow security best practices

### 3. Test Locally

```bash
# Run all tests
go test ./...

# Run with race detector
go test -race ./...

# Check coverage
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# Run linter
golangci-lint run

# Run security scanner
gosec ./...

# Check for vulnerabilities
govulncheck ./...
```

### 4. Commit Changes

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```bash
git add .
git commit -m "feat(validator): add Unicode normalization check

Implements Unicode normalization detection to prevent
bypass attempts using Unicode encoding tricks.

Closes #123"
```

### 5. Push and Create PR

```bash
git push origin feature/123-description
# Create pull request on GitHub
```

## Commit Guidelines

### Commit Message Format

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Types

- `feat`: New feature
- `fix`: Bug fix
- `security`: Security patch
- `perf`: Performance improvement
- `refactor`: Code refactoring
- `test`: Test additions/changes
- `docs`: Documentation only
- `style`: Code style changes
- `chore`: Maintenance tasks
- `build`: Build system changes

### Examples

**Good Commits**:
```
feat(symlink): add TOCTOU protection

Implements re-validation immediately before file operations
to prevent race conditions in symlink resolution.

Closes #456
```

```
fix(config): correct validation logic

Fixed bug where FollowSymlinks could be true when
AllowSymlinks was false, creating inconsistent state.

Fixes #789
```

**Bad Commits** (avoid):
```
❌ Fixed stuff
❌ WIP
❌ Updated code
❌ Minor changes
```

### Commit Rules

1. Use imperative mood ("add" not "added")
2. First line ≤ 72 characters
3. Explain WHAT and WHY, not HOW
4. Reference issues in footer
5. One logical change per commit

## Pull Request Process

### Before Creating PR

- [ ] All tests pass locally
- [ ] Code coverage ≥ 80% for new code
- [ ] golangci-lint passes
- [ ] gosec passes
- [ ] Documentation updated
- [ ] CHANGELOG.md updated
- [ ] Commits follow conventional format

### PR Requirements

1. **Title**: Follow commit message format
   ```
   feat(module): add new feature
   ```

2. **Description**: Use the PR template (auto-filled)

3. **Tests**: Include comprehensive tests
   - Unit tests for all functions
   - Integration tests for workflows
   - Security tests for validation logic

4. **Documentation**: Update as needed
   - Code comments
   - API documentation
   - README examples
   - CHANGELOG.md

### PR Review Process

- Minimum 1 approval required
- All CI checks must pass
- All conversations must be resolved
- Reviewer feedback addressed promptly

### After Approval

- Maintainer will merge using "Squash and Merge"
- Branch will be automatically deleted
- CHANGELOG will be updated for next release

## Coding Standards

### Go Style

Follow official [Go Code Review Comments](https://github.com/golang/go/wiki/CodeReviewComments):

- Use `gofmt` for formatting
- Follow effective Go principles
- Keep functions focused and small
- Use meaningful variable names
- Add comments for exported items

### Code Organization

```go
// Package comment (required for all packages)
package packagename

import (
    // Standard library
    "fmt"
    "os"

    // External dependencies
    "github.com/external/package"

    // Internal packages
    "github.com/victoralfred/gowritter/safepath/errors"
)

// Exported constant documentation
const MaxPathLength = 4096

// Exported type documentation
type Config struct {
    // Field documentation
    MaxDepth int
}

// Exported function documentation
func NewConfig() *Config {
    // Implementation
}
```

### Error Handling

```go
// Good - wrap errors with context
if err != nil {
    return fmt.Errorf("failed to validate path: %w", err)
}

// Good - use custom error types
return &errors.PathError{
    Op:   "Open",
    Path: path,
    Err:  errors.ErrPathEscape,
}

// Bad - ignoring errors
_ = file.Close()  // DON'T DO THIS

// Bad - generic error messages
return errors.New("error")  // Too vague
```

### Naming Conventions

```go
// Interfaces: noun or adjective ending in "er"
type Validator interface {}

// Functions: verb or verb phrase
func ValidatePath() error {}

// Constants: MixedCaps or SCREAMING_SNAKE for sentinel values
const MaxRetries = 3
const ErrNotFound = "not found"

// Variables: descriptive nouns
var configPath string
var isEnabled bool
```

## Testing Requirements

### Test Coverage

- **Minimum**: 80% coverage for all packages
- **Security code**: 100% coverage required
- **Critical paths**: 100% coverage required

### Test Types

```go
// Unit tests
func TestValidatePath(t *testing.T) {
    tests := []struct {
        name    string
        path    string
        want    string
        wantErr bool
    }{
        {"valid path", "file.txt", "/base/file.txt", false},
        {"escape attempt", "../etc/passwd", "", true},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            got, err := ValidatePath(tt.path)
            if (err != nil) != tt.wantErr {
                t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
            }
            if got != tt.want {
                t.Errorf("got = %v, want %v", got, tt.want)
            }
        })
    }
}
```

### Security Tests

```go
// Test all OWASP bypass techniques
func TestOWASPBypass(t *testing.T) {
    bypasses := []string{
        "../../../etc/passwd",           // Basic traversal
        "..%2F..%2F..%2Fetc%2Fpasswd",  // URL encoding
        "%252e%252e%252fetc%252fpasswd", // Double encoding
        "..\\..\\..\\etc\\passwd",       // Windows separators
    }

    for _, bypass := range bypasses {
        t.Run(bypass, func(t *testing.T) {
            _, err := ValidatePath(bypass)
            if !errors.Is(err, ErrPathEscape) {
                t.Errorf("bypass not detected: %s", bypass)
            }
        })
    }
}
```

### Benchmark Tests

```go
func BenchmarkValidatePath(b *testing.B) {
    for i := 0; i < b.N; i++ {
        ValidatePath("test/file.txt")
    }
}
```

## Security Guidelines

### Security-First Development

1. **Never trust user input**
   - Validate all paths
   - Sanitize all inputs
   - Assume malicious intent

2. **Defense in depth**
   - Multiple validation layers
   - Fail securely
   - Log security events

3. **Secure defaults**
   - Most restrictive by default
   - Explicit opt-in for permissive modes

### Security Testing

- Test all OWASP path traversal techniques
- Test symlink escape scenarios
- Test race conditions (TOCTOU)
- Test encoding bypass attempts
- Test null byte injection
- Test platform-specific issues

### Reporting Security Issues

**DO NOT** create public GitHub issues for security vulnerabilities.

Instead:
1. Use GitHub Security Advisories (private disclosure)
2. Or email: security@example.com (update with actual email)

Include:
- Vulnerability description
- Steps to reproduce
- Impact assessment
- Suggested fix (if any)

## Documentation

### Code Comments

```go
// Package validator provides path validation with security checks.
//
// This package implements defense-in-depth validation including:
//   - Path canonicalization
//   - Symlink resolution
//   - Bypass detection
//   - TOCTOU protection
package validator

// Validator performs security validation on file paths.
// It ensures paths resolve within a configured base directory
// and detects common path traversal bypass techniques.
type Validator struct {
    baseDir string
}

// ValidatePath checks if path is safe and returns its canonical form.
// It returns ErrPathEscape if the path attempts to escape the base
// directory, or ErrBypassAttempt if bypass techniques are detected.
//
// Example:
//   v := NewValidator("/safe/base")
//   canonical, err := v.ValidatePath("subdir/file.txt")
//   if err != nil {
//       // Handle error
//   }
func (v *Validator) ValidatePath(path string) (string, error) {
    // Implementation
}
```

### API Documentation

- All exported types, functions, constants documented
- Include usage examples
- Describe error conditions
- Note security implications

### README Updates

Update README when:
- Adding new features
- Changing API
- Adding examples
- Updating requirements

## Questions?

- Open a discussion on GitHub
- Check existing issues
- Review documentation

## Thank You!

Your contributions make this library more secure and reliable for everyone. We appreciate your time and effort!
