package workspacefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrPathEscapesWorkspace is returned when a requested relative path attempts
	// to traverse outside the workspace root directory.
	ErrPathEscapesWorkspace = errors.New("requested path escapes workspace boundary")

	// ErrSymlinkOutOfBounds is returned when a symbolic link targets a path
	// outside the workspace root boundary.
	ErrSymlinkOutOfBounds = errors.New("symlink target points outside workspace boundary")

	// ErrCircularSymlink is returned when a circular symlink chain is detected.
	ErrCircularSymlink = errors.New("circular symlink chain detected")

	// ErrInvalidWorkspaceRoot is returned when the specified root path is invalid or not a directory.
	ErrInvalidWorkspaceRoot = errors.New("invalid workspace root directory")
)

const maxSymlinkHops = 32

// WorkspaceFS provides descriptor-relative and boundary-enforced filesystem access
// restricted strictly beneath a designated workspace root directory.
type WorkspaceFS struct {
	rootPath string
	osRoot   *os.Root
}

// OpenRoot initializes and returns a WorkspaceFS anchored at the specified directory.
// It verifies that rootPath exists, is a directory, and initializes an os.Root handle.
func OpenRoot(rootPath string) (*WorkspaceFS, error) {
	resolvedRoot, err := validateAndResolveRoot(rootPath)
	if err != nil {
		return nil, err
	}

	osRoot, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to open descriptor root: %w", ErrInvalidWorkspaceRoot, err)
	}

	return &WorkspaceFS{
		rootPath: resolvedRoot,
		osRoot:   osRoot,
	}, nil
}

func validateAndResolveRoot(rootPath string) (string, error) {
	if rootPath == "" || !filepath.IsAbs(rootPath) || strings.ContainsRune(rootPath, '\x00') {
		return "", fmt.Errorf("%w: root path must be a non-empty absolute path", ErrInvalidWorkspaceRoot)
	}

	cleanRoot := filepath.Clean(rootPath)
	resolvedRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return "", fmt.Errorf("%w: cannot resolve root directory: %w", ErrInvalidWorkspaceRoot, err)
	}

	info, err := os.Stat(resolvedRoot)
	if err != nil {
		return "", fmt.Errorf("%w: cannot stat root directory: %w", ErrInvalidWorkspaceRoot, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: path is not a directory", ErrInvalidWorkspaceRoot)
	}

	return resolvedRoot, nil
}

// RootPath returns the absolute, symlink-evaluated root path of the workspace.
func (w *WorkspaceFS) RootPath() string {
	return w.rootPath
}

// Close releases the underlying descriptor root handle.
func (w *WorkspaceFS) Close() error {
	if w.osRoot != nil {
		return w.osRoot.Close()
	}
	return nil
}

// Resolve validates and resolves a relative subpath beneath the workspace root.
func (w *WorkspaceFS) Resolve(relPath string) (string, error) {
	return ResolveSafePath(w.rootPath, relPath)
}

// Open opens the named file for reading relative to the workspace root.
func (w *WorkspaceFS) Open(relPath string) (*os.File, error) {
	cleanRel, err := sanitizeRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if _, err := w.Resolve(cleanRel); err != nil {
		return nil, err
	}
	return w.osRoot.Open(cleanRel)
}

// OpenFile opens the named file with the specified flag and permissions beneath the workspace root.
func (w *WorkspaceFS) OpenFile(relPath string, flag int, perm os.FileMode) (*os.File, error) {
	cleanRel, err := sanitizeRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if _, err := w.Resolve(cleanRel); err != nil {
		return nil, err
	}
	return w.osRoot.OpenFile(cleanRel, flag, perm)
}

// Stat returns file information for the named file relative to the workspace root.
func (w *WorkspaceFS) Stat(relPath string) (os.FileInfo, error) {
	cleanRel, err := sanitizeRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if _, err := w.Resolve(cleanRel); err != nil {
		return nil, err
	}
	return w.osRoot.Stat(cleanRel)
}

// FS returns an fs.FS view of the workspace.
func (w *WorkspaceFS) FS() fs.FS {
	return w.osRoot.FS()
}

// ResolveSafePath evaluates requestedPath relative to rootDir, verifying that all
// components and intermediate symbolic links remain strictly inside rootDir.
func ResolveSafePath(rootDir, requestedPath string) (string, error) {
	cleanRel, err := sanitizeRelPath(requestedPath)
	if err != nil {
		return "", err
	}

	resolvedRoot, err := validateAndResolveRoot(rootDir)
	if err != nil {
		return "", err
	}

	if cleanRel == "." || cleanRel == "" {
		return resolvedRoot, nil
	}

	current := resolvedRoot
	parts := strings.Split(cleanRel, string(filepath.Separator))
	hops := 0

	for i := 0; i < len(parts); i++ {
		part := parts[i]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", ErrPathEscapesWorkspace
		}

		next := filepath.Join(current, part)
		if _, err := os.Lstat(next); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return verifyRemainingNonexistent(current, parts[i:], resolvedRoot)
			}
			return "", err
		}

		resolvedNext, err := followSymlinks(next, &hops, resolvedRoot)
		if err != nil {
			return "", err
		}
		current = resolvedNext
	}

	return verifyFinalResolvedPath(current, resolvedRoot)
}

func verifyRemainingNonexistent(current string, remaining []string, resolvedRoot string) (string, error) {
	remainder := filepath.Join(append([]string{current}, remaining...)...)
	if !isSubpath(resolvedRoot, remainder) {
		return "", ErrPathEscapesWorkspace
	}
	return remainder, nil
}

func followSymlinks(start string, hops *int, resolvedRoot string) (string, error) {
	current := start
	for {
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return current, nil
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			break
		}

		*hops++
		if *hops > maxSymlinkHops {
			return "", ErrCircularSymlink
		}

		target, err := os.Readlink(current)
		if err != nil {
			return "", err
		}

		var resolvedTarget string
		if filepath.IsAbs(target) {
			resolvedTarget = filepath.Clean(target)
		} else {
			resolvedTarget = filepath.Clean(filepath.Join(filepath.Dir(current), target))
		}

		if !isSubpath(resolvedRoot, resolvedTarget) {
			return "", ErrSymlinkOutOfBounds
		}

		current = resolvedTarget
	}
	return current, nil
}

func verifyFinalResolvedPath(current, resolvedRoot string) (string, error) {
	finalResolved, err := filepath.EvalSymlinks(current)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !isSubpath(resolvedRoot, current) {
				return "", ErrPathEscapesWorkspace
			}
			return current, nil
		}
		return "", ErrCircularSymlink
	}

	if !isSubpath(resolvedRoot, finalResolved) {
		return "", ErrSymlinkOutOfBounds
	}
	return finalResolved, nil
}

func sanitizeRelPath(p string) (string, error) {
	if strings.ContainsRune(p, '\x00') {
		return "", errors.New("path contains null character")
	}

	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || filepath.VolumeName(p) != "" {
		return "", ErrPathEscapesWorkspace
	}

	cleaned := filepath.Clean(filepath.FromSlash(p))
	if filepath.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", ErrPathEscapesWorkspace
	}

	return cleaned, nil
}

func isSubpath(parent, child string) bool {
	parent = filepath.Clean(parent)
	child = filepath.Clean(child)

	if parent == child {
		return true
	}

	prefix := parent + string(filepath.Separator)
	return strings.HasPrefix(child, prefix)
}
