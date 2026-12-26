//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const sshKeyJournalDir = "/var/lib/fast-vps-setup"
const sshKeyJournalName = "pending-ssh-keys.json"
const maxSSHKeyJournalSize = 32 << 20

type sshKeyJournalEntry struct {
	Path     string `json:"path"`
	Dev      uint64 `json:"dev"`
	Ino      uint64 `json:"ino"`
	Before   []byte `json:"before"`
	Addition []byte `json:"addition"`
}

type sshKeyJournal struct {
	Version int                  `json:"version"`
	Entries []sshKeyJournalEntry `json:"entries"`
	dir     string
}

func openJournalDir(dir string, create bool) (*os.File, error) {
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 || st.Uid != uint32(os.Geteuid()) {
		_ = f.Close()
		return nil, fmt.Errorf("unsafe SSH recovery directory %s", dir)
	}
	return f, nil
}

func syncJournalDir(dir string) error {
	f, err := openJournalDir(dir, false)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (j *sshKeyJournal) save() error {
	return saveSSHJournal(j.dir, sshKeyJournalName, j)
}

func saveSSHJournal(dir, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > maxSSHKeyJournalSize {
		return fmt.Errorf("SSH recovery journal is too large")
	}
	f, err := os.CreateTemp(dir, ".ssh-journal-*")
	if err != nil {
		return err
	}
	path := f.Name()
	defer os.Remove(path)
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(path, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncJournalDir(dir)
}

func prepareSSHJournal(dir, name string) error {
	f, err := openJournalDir(dir, true)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Persist creation of the directory itself before a key can be changed.
	parent, err := os.Open(filepath.Dir(dir))
	if err != nil {
		return err
	}
	err = parent.Sync()
	_ = parent.Close()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
		return fmt.Errorf("SSH recovery journal already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func createSSHKeyJournal(dir string) (*sshKeyJournal, error) {
	if err := prepareSSHJournal(dir, sshKeyJournalName); err != nil {
		return nil, err
	}
	j := &sshKeyJournal{Version: 1, dir: dir}
	if err := j.save(); err != nil {
		return nil, err
	}
	return j, nil
}

func (j *sshKeyJournal) record(path string, f *os.File, before []byte, addition string) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() {
		return fmt.Errorf("cannot identify %s", path)
	}
	j.Entries = append(j.Entries, sshKeyJournalEntry{Path: path, Dev: uint64(st.Dev), Ino: st.Ino, Before: bytes.Clone(before), Addition: []byte(addition)})
	return j.save()
}

func (j *sshKeyJournal) remove() error {
	return removeSSHJournal(j.dir, sshKeyJournalName)
}

func removeSSHJournal(dir, name string) error {
	err := os.Remove(filepath.Join(dir, name))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncJournalDir(dir)
}

func readSSHJournal(dir, name string) ([]byte, error) {
	dirFile, err := openJournalDir(dir, false)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dirFile.Close()
	fd, err := syscall.Openat(int(dirFile.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || st.Uid != uint32(os.Geteuid()) {
		_ = f.Close()
		return nil, fmt.Errorf("unsafe SSH recovery journal")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSSHKeyJournalSize+1))
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	if len(data) > maxSSHKeyJournalSize {
		return nil, fmt.Errorf("SSH recovery journal is too large")
	}
	return data, nil
}

func recoverSSHKeyJournal(dir string) (bool, error) {
	data, err := readSSHJournal(dir, sshKeyJournalName)
	if err != nil || data == nil {
		return false, err
	}
	var j sshKeyJournal
	if err := json.Unmarshal(data, &j); err != nil || j.Version != 1 {
		return false, fmt.Errorf("invalid SSH recovery journal: %v", err)
	}
	j.dir = dir
	var failures []error
	for i := len(j.Entries) - 1; i >= 0; i-- {
		if err := recoverSSHKeyEntry(j.Entries[i]); err != nil {
			failures = append(failures, err)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return false, err
	}
	if err := j.remove(); err != nil {
		return false, err
	}
	return true, nil
}

func recoverSSHKeyEntry(e sshKeyJournalEntry) error {
	if !filepath.IsAbs(e.Path) || filepath.Base(e.Path) != "authorized_keys" || filepath.Base(filepath.Dir(e.Path)) != ".ssh" || len(e.Addition) == 0 {
		return fmt.Errorf("invalid SSH recovery entry")
	}
	dir, err := os.OpenFile(filepath.Dir(e.Path), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open SSH recovery directory for %s: %w", e.Path, err)
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), "authorized_keys", syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open SSH recovery file %s: %w", e.Path, err)
	}
	f := os.NewFile(uintptr(fd), e.Path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || uint64(st.Dev) != e.Dev || st.Ino != e.Ino {
		return fmt.Errorf("SSH recovery file changed: %s", e.Path)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(e.Before)+len(e.Addition)+1)))
	if err != nil {
		return err
	}
	if bytes.Equal(data, e.Before) {
		return nil
	}
	if !bytes.HasPrefix(data, e.Before) || !bytes.HasPrefix(e.Addition, data[len(e.Before):]) {
		return fmt.Errorf("SSH recovery file has unexpected changes: %s", e.Path)
	}
	if err := f.Truncate(int64(len(e.Before))); err != nil {
		return err
	}
	return errors.Join(f.Sync(), dir.Sync())
}
