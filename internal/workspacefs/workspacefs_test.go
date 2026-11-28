package workspacefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceFS_ConformanceMatrix(t *testing.T) {
	tempDir := t.TempDir()
	workspaceRoot := filepath.Join(tempDir, "workspace")
	if err := os.MkdirAll(workspaceRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	// Create test files inside workspace
	regularFile := filepath.Join(workspaceRoot, "regular.txt")
	if err := os.WriteFile(regularFile, []byte("valid content"), 0o600); err != nil {
		t.Fatal(err)
	}

	nestedDir := filepath.Join(workspaceRoot, "sub", "nested")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedFile := filepath.Join(nestedDir, "child.txt")
	if err := os.WriteFile(nestedFile, []byte("nested content"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid in-bounds symlink
	validSymlink := filepath.Join(workspaceRoot, "link-to-regular.txt")
	if err := os.Symlink("regular.txt", validSymlink); err != nil {
		t.Fatal(err)
	}

	wfs, err := OpenRoot(workspaceRoot)
	if err != nil {
		t.Fatalf("OpenRoot failed: %v", err)
	}
	defer wfs.Close()

	t.Run("open regular file in bounds", func(t *testing.T) {
		f, err := wfs.Open("regular.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer f.Close()
	})

	t.Run("open nested file in bounds", func(t *testing.T) {
		f, err := wfs.Open("sub/nested/child.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer f.Close()
	})

	t.Run("open valid in-bounds symlink", func(t *testing.T) {
		f, err := wfs.Open("link-to-regular.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer f.Close()
	})
}

func TestWorkspaceFS_NegativeControls(t *testing.T) {
	tempDir := t.TempDir()
	workspaceRoot := filepath.Join(tempDir, "workspace")
	if err := os.MkdirAll(workspaceRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	// External directory outside the workspace
	outsideDir := filepath.Join(tempDir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret content"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink pointing outside workspace root
	escapeSymlink := filepath.Join(workspaceRoot, "escape-link")
	if err := os.Symlink(outsideFile, escapeSymlink); err != nil {
		t.Fatal(err)
	}

	// Symlink pointing to outside directory
	dirEscapeSymlink := filepath.Join(workspaceRoot, "dir-escape-link")
	if err := os.Symlink(outsideDir, dirEscapeSymlink); err != nil {
		t.Fatal(err)
	}

	// Circular symlinks
	loopA := filepath.Join(workspaceRoot, "loopA")
	loopB := filepath.Join(workspaceRoot, "loopB")
	if err := os.Symlink("loopB", loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loopA", loopB); err != nil {
		t.Fatal(err)
	}

	wfs, err := OpenRoot(workspaceRoot)
	if err != nil {
		t.Fatalf("OpenRoot failed: %v", err)
	}
	defer wfs.Close()

	t.Run("relative path traversal escapes root fails closed", func(t *testing.T) {
		traversalPaths := []string{
			"../outside/secret.txt",
			"sub/../../outside/secret.txt",
			"../../../../etc/passwd",
			"/etc/passwd",
		}
		for _, p := range traversalPaths {
			_, err := wfs.Resolve(p)
			if !errors.Is(err, ErrPathEscapesWorkspace) {
				t.Errorf("path %q: got err=%v, want %v", p, err, ErrPathEscapesWorkspace)
			}
		}
	})

	t.Run("symlink to outside file fails closed", func(t *testing.T) {
		_, err := wfs.Resolve("escape-link")
		if !errors.Is(err, ErrSymlinkOutOfBounds) {
			t.Fatalf("got err=%v, want %v", err, ErrSymlinkOutOfBounds)
		}
	})

	t.Run("path traversing through outside symlink directory fails closed", func(t *testing.T) {
		_, err := wfs.Resolve("dir-escape-link/secret.txt")
		if !errors.Is(err, ErrSymlinkOutOfBounds) {
			t.Fatalf("got err=%v, want %v", err, ErrSymlinkOutOfBounds)
		}
	})

	t.Run("circular symlink loop fails closed", func(t *testing.T) {
		_, err := wfs.Resolve("loopA")
		if !errors.Is(err, ErrCircularSymlink) {
			t.Fatalf("got err=%v, want %v", err, ErrCircularSymlink)
		}
	})

	t.Run("null byte injection fails closed", func(t *testing.T) {
		_, err := wfs.Resolve("regular\x00.txt")
		if err == nil {
			t.Fatal("null byte path was accepted without error")
		}
	})
}
