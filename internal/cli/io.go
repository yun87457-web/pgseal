package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/yun87457-web/pgseal/internal/model"
)

// MaxFileSize is the hard upper bound (50 MiB) for baseline, DSN, and input files.
const MaxFileSize = 50 * 1024 * 1024

// ReadSafeFile reads a regular non-symlink file strictly under MaxFileSize.
func ReadSafeFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("file path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlink: %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular file: %s", path)
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("file %s exceeds %d byte safety limit (%d bytes)", path, MaxFileSize, info.Size())
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("file %s exceeds %d byte safety limit", path, MaxFileSize)
	}
	return data, nil
}

// ReadSnapshot safely reads and unmarshals a baseline schema lockfile.
func ReadSnapshot(path string) (*model.Snapshot, error) {
	data, err := ReadSafeFile(path)
	if err != nil {
		return nil, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	var snap model.Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parse snapshot %s: %w", path, err)
	}
	if snap.SchemaVersion != 0 && snap.SchemaVersion != model.SchemaVersion {
		return nil, fmt.Errorf("unsupported snapshot schema_version %d in %s (expected %d)",
			snap.SchemaVersion, path, model.SchemaVersion)
	}
	if err := snap.Canonicalize(); err != nil {
		return nil, fmt.Errorf("canonicalize snapshot %s: %w", path, err)
	}
	return &snap, nil
}

// ReadDSNFromFile reads a trimmed DSN from a regular non-symlink file.
func ReadDSNFromFile(path string) (string, error) {
	data, err := ReadSafeFile(path)
	if err != nil {
		return "", fmt.Errorf("read dsn file: %w", err)
	}
	dsn := strings.TrimSpace(string(data))
	if dsn == "" {
		return "", fmt.Errorf("dsn file %s is empty", path)
	}
	return dsn, nil
}

// WriteFileAtomic writes data via a sibling temp file + fsync + atomic rename.
// Refuses to overwrite a symlink destination.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("output path is empty")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through symlink: %s", path)
		}
		if info.IsDir() {
			return fmt.Errorf("output path is a directory: %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".pgseal-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return nil
}
