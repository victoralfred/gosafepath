# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **Windows Path Corruption** - Completely resolved drive letter corruption bug (Issue #9) ✅
  - **Root Cause Fix:** Fixed `ContainsSymlink` function in `validator/symlink.go` (lines 249-304)
    - Properly initialize Windows paths with volume name (`C:\` instead of just `\`)
    - Fixed bug where `string(filepath.Separator)` produced invalid root `\` on Windows
    - Eliminated all `\C::` path corruption errors
  - **Supporting Fix:** Improved `IsWithinBase` function in `internal/pathutil/pathutil.go`
    - Replaced string-based prefix matching with `filepath.Rel()` for correct path relationships
    - Added `filepath.VolumeName()` validation to prevent cross-drive escapes
  - **Testing:** Added comprehensive Windows-specific tests
    - Windows unit tests for drive roots, UNC paths, and cross-drive attacks
    - Integration tests for Windows drive path validation
    - Security regression tests for Windows path traversal prevention
  - **CI/CD:** Enhanced pipeline with multi-platform testing
    - Added Windows test runner to CI (previously Linux-only)
    - Added macOS test runner for completeness
    - Fixed PowerShell command parsing issues
  - **Impact:** All core file operations now work correctly on Windows
    - ReadFile, WriteFile, Open, Create, Stat, Exists, Mkdir, Remove, Rename, WalkDir all pass
    - Zero path corruption errors
    - All OWASP security tests pass on Windows

- **macOS Symlink Detection** - Fixed symlink validation to work with macOS temp directories ✅
  - **Root Cause:** `ContainsSymlink` was checking entire absolute path from root, including system directories like `/var/folders/` which contain symlinks on macOS
  - **Solution:** Modified `ContainsSymlink` to only check user-provided relative path components
    - Now accepts `baseDir` parameter to define the trusted root
    - Only validates symlinks within the jail directory, not in the baseDir itself
    - Allows baseDir to be in locations with symlinks (like macOS temp) while still preventing escapes
  - **Security:** Maintains full security while fixing macOS compatibility
    - User-provided paths with symlinks are still detected and blocked
    - Symlink-based jail escapes are still prevented
    - No security regressions introduced
  - **Impact:** All tests now pass on macOS
    - Fixed all file operations on macOS temp directories
    - Works correctly with macOS system paths containing symlinks
    - All OWASP security tests pass on macOS

---

## [1.0.0] - 2025-12-13

### Added
- **Complete Path Traversal Prevention Library** - Production-ready CWE-22 prevention
- **Core Validation System** - 8-step validation pipeline with canonicalization, symlink resolution, and bypass detection
- **Comprehensive File Operations** - All os/filepath operations wrapped with security validation
  - File I/O: ReadFile, WriteFile, AppendFile, Open, OpenFile, Create
  - File Info: Stat, Lstat, Exists, IsDir, IsFile
  - Directory Ops: Mkdir, MkdirAll, ReadDir, Walk, WalkDir, Glob
  - Modifications: Remove, RemoveAll, Rename, Chmod, Chown, Truncate
- **Audit Logging System** - Built-in security event logging with multiple implementations
  - Auditor interface for custom implementations
  - WriterAuditor for file-based logging
  - NoopAuditor for performance
  - MultiAuditor for logging to multiple destinations
- **Configuration Options** - 11 functional options for customization
  - Security modes: StrictMode, BypassDetection
  - Symlink handling: AllowSymlinks, FollowSymlinks, MaxSymlinkDepth
  - Validation: AllowedExtensions, DeniedExtensions, MaxPathLength
  - Performance: CacheSize with LRU caching
- **Comprehensive Testing** - 1,800+ lines of security tests
  - 17 OWASP security test functions (798 lines)
  - 15 fuzz test functions with 450K+ executions (440 lines)
  - 17 race condition tests (550+ lines)
  - 100+ unit tests across all packages
- **Complete Documentation**
  - 13 runnable Example functions in godoc
  - Comprehensive README with API reference
  - Package-level documentation with Quick Start guide
  - Security features and attack prevention documentation
- **Error Handling** - 13 sentinel errors for precise error detection
- **Performance Optimization** - LRU caching with <20μs validation overhead

### Security
- **Zero Security Issues** - Passes gosec, staticcheck, and golangci-lint
- **CWE-22 Prevention** - Blocks all known path traversal techniques:
  - Basic traversal (../, ..\)
  - URL encoding (%2e%2e%2f)
  - Double encoding (%252e)
  - Unicode tricks (\u002e)
  - Null byte injection (\x00)
  - Absolute path escapes
  - Symlink escape attempts
  - Windows UNC paths
- **CWE-276 Compliance** - Secure file permissions (0600/0700)
- **Thread-Safe** - All operations safe for concurrent use
- **TOCTOU Mitigation** - Validation immediately before operations

### Changed
- File permissions changed from 0644 to 0600 throughout test suite for CWE-276 compliance

### Fixed
- Cache race condition in validator (RLock → Lock for stateful LRU cache)
- All linting errors (unused parameters, error comparisons, constants)
- Example test exit-after-defer warnings

---

## [0.1.0] - 2025-12-12

### Added
- Initial project setup
- Go module initialization
- Directory structure for modular architecture

---

## Release Template

Use this template for new releases:

```markdown
## [X.Y.Z] - YYYY-MM-DD

### Added
- New features and capabilities

### Changed
- Changes to existing functionality

### Deprecated
- Features that will be removed in future versions

### Removed
- Features that have been removed

### Fixed
- Bug fixes

### Security
- Security fixes and improvements

[X.Y.Z]: https://github.com/victoralfred/gowritter/compare/vX.Y.Z-1...vX.Y.Z
```

---

**Versioning Guide**:
- **MAJOR** (X.0.0): Breaking changes, incompatible API changes
- **MINOR** (0.X.0): New features, backward-compatible additions
- **PATCH** (0.0.X): Bug fixes, backward-compatible fixes

**Security Severity Levels**:
- **Critical**: Immediate action required, actively exploited
- **High**: Action required soon, easily exploitable
- **Medium**: Action recommended, moderate risk
- **Low**: Informational, minimal risk

[Unreleased]: https://github.com/victoralfred/gowritter/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/victoralfred/gowritter/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/victoralfred/gowritter/releases/tag/v0.1.0
