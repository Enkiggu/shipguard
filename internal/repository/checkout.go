package repository

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

var (
	ErrOversizedRepo = errors.New("repository exceeds maximum permitted size limit (200MB)")
	ErrCloneTimeout  = errors.New("git clone timed out")
	ErrPathTraversal = errors.New("invalid path containing directory traversal sequence")
)

type Workspace struct {
	Path        string
	RepoName    string
	CommitSHA   string
	CreatedAt   time.Time
	IsEphemeral bool
}

func (w *Workspace) Close() error {
	if w.IsEphemeral && w.Path != "" {
		slog.Info("Cleaning up isolated workspace", "path", w.Path)
		return os.RemoveAll(w.Path)
	}
	return nil
}

type CheckoutService struct {
	MaxRepoSizeBytes int64
	DefaultTimeout   time.Duration
}

func NewCheckoutService() *CheckoutService {
	return &CheckoutService{
		MaxRepoSizeBytes: 200 * 1024 * 1024, // 200 MB
		DefaultTimeout:   120 * time.Second,
	}
}

func (s *CheckoutService) CreateWorkspace(ctx context.Context, repoFullName, commitSHA, cloneURL string) (*Workspace, error) {
	tempDir, err := os.MkdirTemp("", "shipguard-scan-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary workspace: %w", err)
	}

	ws := &Workspace{
		Path:        tempDir,
		RepoName:    repoFullName,
		CommitSHA:   commitSHA,
		CreatedAt:   time.Now().UTC(),
		IsEphemeral: true,
	}

	if cloneURL == "" {
		// Used for mock / synthetic directory scans
		return ws, nil
	}

	// Git clone with strict timeout and shallow depth
	cloneCtx, cancel := context.WithTimeout(ctx, s.DefaultTimeout)
	defer cancel()

	cmd := exec.CommandContext(cloneCtx, "git", "clone", "--depth", "1", "--single-branch", cloneURL, tempDir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")

	if output, err := cmd.CombinedOutput(); err != nil {
		_ = ws.Close()
		if cloneCtx.Err() == context.DeadlineExceeded {
			return nil, ErrCloneTimeout
		}
		return nil, fmt.Errorf("git clone failed: %s (err: %w)", string(output), err)
	}

	// Verify repo size
	size, err := s.calculateDirSize(tempDir)
	if err != nil {
		_ = ws.Close()
		return nil, fmt.Errorf("failed to measure repository size: %w", err)
	}

	if size > s.MaxRepoSizeBytes {
		_ = ws.Close()
		return nil, ErrOversizedRepo
	}

	return ws, nil
}

func (s *CheckoutService) calculateDirSize(path string) (int64, error) {
	var size int64
	err := filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size, err
}

func ValidateSafePath(baseDir, relativePath string) (string, error) {
	cleanRel := filepath.Clean(relativePath)
	if filepath.IsAbs(cleanRel) || filepath.HasPrefix(cleanRel, "..") {
		return "", ErrPathTraversal
	}

	fullPath := filepath.Join(baseDir, cleanRel)
	rel, err := filepath.Rel(baseDir, fullPath)
	if err != nil || filepath.HasPrefix(rel, "..") {
		return "", ErrPathTraversal
	}

	return fullPath, nil
}

func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
