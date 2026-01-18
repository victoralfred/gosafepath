package validator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sperrors "github.com/victoralfred/gowritter/safepath/errors"
	"github.com/victoralfred/gowritter/safepath/internal/pathutil"
)

// ValidateSymlink validates that a symlink and its target are within the base directory.
// This prevents symlink-based path traversal attacks where a symlink points outside
// the jail directory.
//
// The validation process:
//  1. Verify the symlink path itself is within baseDir
//  2. Read the symlink target
//  3. Resolve the target to absolute path
//  4. Verify the resolved target is within baseDir
//
// Returns an error if:
//   - The symlink path escapes baseDir
//   - The symlink target escapes baseDir
//   - The symlink cannot be read
//   - Circular symlink is detected
func ValidateSymlink(baseDir, symlinkPath string) error {
	// Canonicalize the symlink path itself
	canonicalSymlink, err := Canonicalize(baseDir, symlinkPath)
	if err != nil {
		return err
	}

	// Check if path is actually a symlink
	info, err := os.Lstat(canonicalSymlink)
	if err != nil {
		return sperrors.NewPathError("ValidateSymlink", symlinkPath, err)
	}

	// If not a symlink, nothing to validate
	if info.Mode()&os.ModeSymlink == 0 {
		return nil
	}

	// Read the symlink target
	target, err := os.Readlink(canonicalSymlink)
	if err != nil {
		return sperrors.NewPathError("ValidateSymlink", symlinkPath, err)
	}

	// Resolve the target to absolute path
	var absoluteTarget string
	if filepath.IsAbs(target) {
		// Target is absolute, use it directly
		absoluteTarget = filepath.Clean(target)
	} else {
		// Target is relative, resolve from symlink's directory
		symlinkDir := filepath.Dir(canonicalSymlink)
		absoluteTarget = filepath.Clean(filepath.Join(symlinkDir, target))
	}

	// Validate the target is within baseDir
	if !pathutil.IsWithinBase(baseDir, absoluteTarget) {
		return sperrors.NewPathErrorWithResolved(
			"ValidateSymlink",
			symlinkPath,
			absoluteTarget,
			sperrors.ErrSymlinkEscape,
		)
	}

	return nil
}

// ResolveSymlinkChain resolves a complete symlink chain, validating each hop.
// This prevents attacks where individual symlinks are safe but the chain escapes.
//
// The function:
//  1. Follows each symlink in the chain
//  2. Validates each intermediate target is within baseDir
//  3. Detects circular symlinks (exceeding maxDepth)
//  4. Returns the final resolved path
//
// Parameters:
//   - baseDir: The jail directory
//   - path: The path to resolve (may contain symlinks)
//   - maxDepth: Maximum symlink chain depth (prevents infinite loops)
//
// Returns the fully resolved path or an error if:
//   - Any symlink in the chain escapes baseDir
//   - The chain exceeds maxDepth (circular symlink)
//   - Any symlink cannot be read
func ResolveSymlinkChain(baseDir, path string, maxDepth int) (string, error) {
	if maxDepth <= 0 {
		maxDepth = 40 // Default to system limit
	}

	// Canonicalize the starting path
	current, err := Canonicalize(baseDir, path)
	if err != nil {
		return "", err
	}

	// Track visited paths to detect loops
	visited := make(map[string]bool)
	depth := 0

	for {
		// Check for circular symlink
		if visited[current] {
			return "", sperrors.NewPathError(
				"ResolveSymlinkChain",
				path,
				sperrors.ErrCircularSymlink,
			)
		}

		// Check depth limit
		if depth >= maxDepth {
			return "", sperrors.NewPathErrorWithResolved(
				"ResolveSymlinkChain",
				path,
				current,
				sperrors.ErrExceedsMaxDepth,
			)
		}

		visited[current] = true

		// Check if current path is a symlink
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				// Path doesn't exist yet, return it (for creation operations)
				return current, nil
			}
			return "", sperrors.NewPathError("ResolveSymlinkChain", current, err)
		}

		// If not a symlink, we're done
		if info.Mode()&os.ModeSymlink == 0 {
			return current, nil
		}

		// Read symlink target
		target, err := os.Readlink(current)
		if err != nil {
			return "", sperrors.NewPathError("ResolveSymlinkChain", current, err)
		}

		// Resolve target to absolute path
		var absoluteTarget string
		if filepath.IsAbs(target) {
			absoluteTarget = filepath.Clean(target)
		} else {
			currentDir := filepath.Dir(current)
			absoluteTarget = filepath.Clean(filepath.Join(currentDir, target))
		}

		// Validate target is within baseDir
		if !pathutil.IsWithinBase(baseDir, absoluteTarget) {
			return "", sperrors.NewPathErrorWithResolved(
				"ResolveSymlinkChain",
				path,
				absoluteTarget,
				sperrors.ErrSymlinkEscape,
			)
		}

		// Move to the next hop
		current = absoluteTarget
		depth++
	}
}

// IsSymlink checks if a path is a symbolic link.
// This uses Lstat to avoid following the symlink.
func IsSymlink(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return info.Mode()&os.ModeSymlink != 0, nil
}

// ResolveSymlinkSafe safely resolves a symlink within the base directory.
// Unlike os.Readlink, this function:
//  1. Validates the symlink path is within baseDir
//  2. Reads the symlink target
//  3. Resolves relative targets correctly
//  4. Validates the final target is within baseDir
//
// This is a convenience function that combines validation with resolution.
func ResolveSymlinkSafe(baseDir, path string) (string, error) {
	// Canonicalize the path
	canonical, err := Canonicalize(baseDir, path)
	if err != nil {
		return "", err
	}

	// Check if it's a symlink
	isSymlink, err := IsSymlink(canonical)
	if err != nil {
		return "", sperrors.NewPathError("ResolveSymlinkSafe", path, err)
	}

	if !isSymlink {
		// Not a symlink, return as-is
		return canonical, nil
	}

	// Read the target
	target, err := os.Readlink(canonical)
	if err != nil {
		return "", sperrors.NewPathError("ResolveSymlinkSafe", path, err)
	}

	// Resolve to absolute
	var absoluteTarget string
	if filepath.IsAbs(target) {
		absoluteTarget = filepath.Clean(target)
	} else {
		dir := filepath.Dir(canonical)
		absoluteTarget = filepath.Clean(filepath.Join(dir, target))
	}

	// Validate target is within baseDir
	if !pathutil.IsWithinBase(baseDir, absoluteTarget) {
		return "", sperrors.NewPathErrorWithResolved(
			"ResolveSymlinkSafe",
			path,
			absoluteTarget,
			sperrors.ErrSymlinkEscape,
		)
	}

	return absoluteTarget, nil
}

// ContainsSymlink checks if any component in the path (relative to baseDir) is a symlink.
// This walks through each path component and checks if it's a symlink.
//
// The baseDir itself is not checked for symlinks - only the components within it.
// This allows the baseDir to be in a location with symlinks (like macOS /var/folders).
//
// Returns true if any component relative to baseDir is a symlink, false otherwise.
// This is useful for strict mode where symlinks are completely disallowed.
func ContainsSymlink(baseDir, path string) (bool, error) {
	// Clean paths
	baseDir = filepath.Clean(baseDir)
	path = filepath.Clean(path)

	// Get the relative portion of the path
	var relPath string
	if filepath.IsAbs(path) {
		var err error
		relPath, err = filepath.Rel(baseDir, path)
		if err != nil {
			// Path is not relative to baseDir
			return false, err
		}
	} else {
		relPath = path
	}

	// If the relative path escapes baseDir (starts with ..), we can't check it
	if strings.HasPrefix(relPath, "..") {
		return false, fmt.Errorf("path escapes baseDir")
	}

	// Start from baseDir and check each component of the relative path
	current := baseDir
	components := pathutil.SplitPath(relPath)

	for _, component := range components {
		if component == "" || component == "." {
			continue
		}

		current = filepath.Join(current, component)

		isSymlink, err := IsSymlink(current)
		if err != nil {
			if os.IsNotExist(err) {
				// Path doesn't exist, can't be a symlink
				return false, nil
			}
			return false, err
		}

		if isSymlink {
			return true, nil
		}
	}

	return false, nil
}

// ValidateNoSymlinks validates that a path contains no symlinks relative to baseDir.
// This is used in strict mode where symlinks are completely disallowed.
//
// Returns an error if any component in the path (relative to baseDir) is a symlink.
func ValidateNoSymlinks(baseDir, path string) error {
	hasSymlink, err := ContainsSymlink(baseDir, path)
	if err != nil {
		return sperrors.NewPathError("ValidateNoSymlinks", path, err)
	}

	if hasSymlink {
		return sperrors.NewValidationErrorWithDetails(
			path,
			"symlink detected in path",
			"strict mode disallows all symlinks",
			sperrors.ErrSymlinkEscape,
		)
	}

	return nil
}

// GetSymlinkChainDepth returns the depth of a symlink chain.
// This is useful for monitoring and debugging.
//
// Returns:
//   - 0 if the path is not a symlink
//   - N if the path is a symlink chain of depth N
//   - error if chain exceeds maxDepth or contains circular reference
func GetSymlinkChainDepth(path string, maxDepth int) (int, error) {
	if maxDepth <= 0 {
		maxDepth = 40
	}

	visited := make(map[string]bool)
	depth := 0
	current := filepath.Clean(path)

	for {
		if visited[current] {
			return 0, sperrors.NewPathError(
				"GetSymlinkChainDepth",
				path,
				sperrors.ErrCircularSymlink,
			)
		}

		if depth >= maxDepth {
			return 0, sperrors.NewPathError(
				"GetSymlinkChainDepth",
				path,
				sperrors.ErrExceedsMaxDepth,
			)
		}

		visited[current] = true

		isSymlink, err := IsSymlink(current)
		if err != nil {
			return 0, err
		}

		if !isSymlink {
			return depth, nil
		}

		target, err := os.Readlink(current)
		if err != nil {
			return 0, err
		}

		// Resolve relative target
		if !filepath.IsAbs(target) {
			dir := filepath.Dir(current)
			target = filepath.Join(dir, target)
		}

		current = filepath.Clean(target)
		depth++
	}
}

// SymlinkInfo contains information about a symlink.
type SymlinkInfo struct {
	// Path is the original symlink path
	Path string

	// Target is the immediate target of the symlink
	Target string

	// Resolved is the fully resolved path (following all symlinks)
	Resolved string

	// Depth is the number of symlinks in the chain
	Depth int

	// IsWithinBase indicates if the resolved path is within the base directory
	IsWithinBase bool
}

// InspectSymlink provides detailed information about a symlink.
// This is useful for debugging and audit logging.
func InspectSymlink(baseDir, path string, maxDepth int) (*SymlinkInfo, error) {
	canonical, err := Canonicalize(baseDir, path)
	if err != nil {
		return nil, err
	}

	isSymlink, err := IsSymlink(canonical)
	if err != nil {
		return nil, err
	}

	if !isSymlink {
		// Not a symlink, return basic info
		return &SymlinkInfo{
			Path:         path,
			Target:       "",
			Resolved:     canonical,
			Depth:        0,
			IsWithinBase: true,
		}, nil
	}

	// Read immediate target
	target, err := os.Readlink(canonical)
	if err != nil {
		return nil, err
	}

	// Resolve the complete chain
	resolved, err := ResolveSymlinkChain(baseDir, path, maxDepth)
	withinBase := err == nil
	if err != nil && !errors.Is(err, sperrors.ErrSymlinkEscape) {
		// Non-security error, return it
		return nil, err
	}

	// Get chain depth
	depth, err := GetSymlinkChainDepth(canonical, maxDepth)
	if err != nil {
		// Ignore depth errors for info purposes
		depth = -1
	}

	return &SymlinkInfo{
		Path:         path,
		Target:       target,
		Resolved:     resolved,
		Depth:        depth,
		IsWithinBase: withinBase,
	}, nil
}

// String returns a human-readable representation of SymlinkInfo.
func (si *SymlinkInfo) String() string {
	if si == nil {
		return "<nil>"
	}
	if si.Depth == 0 {
		return fmt.Sprintf("Not a symlink: %s", si.Path)
	}

	status := "SAFE"
	if !si.IsWithinBase {
		status = "ESCAPE"
	}

	return fmt.Sprintf("Symlink [%s]: %s -> %s (resolved: %s, depth: %d)",
		status, si.Path, si.Target, si.Resolved, si.Depth)
}
