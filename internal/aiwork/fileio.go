package aiwork

import (
	"errors"
	"os"
	"path/filepath"
)

// atomicWriteFile writes data to path via a temp file in the same directory and
// an atomic rename, so a crash can never leave a half-written state file.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(perm); err != nil {
		// Chmod is best-effort on Windows; mode bits are advisory there.
		if !errors.Is(err, os.ErrPermission) {
			cleanup()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
