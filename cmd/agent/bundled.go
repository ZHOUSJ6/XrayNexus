//go:build bundled

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

//go:embed xray.gz
var embedded []byte
var coreSHA string

// externalCore honors an explicit NEXUS_EXTERNAL_CORE only when it names a
// clean absolute path to a regular file owned by root and not writable by
// group or other, with every parent directory equally protected and free of
// symlink components, so an unprivileged user cannot replace or redirect the
// core. The supervisor still probes the executable's version before use.
// Anything else — including an unset or unsafe variable — keeps the built-in
// core. The development-only NEXUS_XRAY variable is never honored here.
func externalCore() (string, bool) {
	path := os.Getenv("NEXUS_EXTERNAL_CORE")
	if path == "" || !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return "", false
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || !rootProtected(info) {
		return "", false
	}
	for current := filepath.Dir(path); ; current = filepath.Dir(current) {
		if info, err := os.Lstat(current); err != nil || !info.IsDir() || !rootProtected(info) {
			return "", false
		}
		if current == "/" {
			break
		}
	}
	return path, true
}

func rootProtected(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.Mode().Perm()&0022 == 0
}

func coreExecutable(dir string) (string, error) {
	if path, ok := externalCore(); ok {
		return path, nil
	}
	if len(coreSHA) != 64 {
		return "", errors.New("missing bundled core digest")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("unsafe runtime directory")
	}
	target := filepath.Join(dir, "xray-"+coreSHA)
	if info, err := os.Lstat(target); err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0500 {
		file, e := os.Open(target)
		if e != nil {
			return "", e
		}
		h := sha256.New()
		_, e = io.Copy(h, file)
		file.Close()
		if e == nil && hex.EncodeToString(h.Sum(nil)) == coreSHA {
			return target, nil
		}
	}
	reader, err := gzip.NewReader(bytes.NewReader(embedded))
	if err != nil {
		return "", err
	}
	defer reader.Close()
	temp, err := os.CreateTemp(dir, ".core-")
	if err != nil {
		return "", err
	}
	defer os.Remove(temp.Name())
	h := sha256.New()
	if _, err = io.Copy(io.MultiWriter(temp, h), reader); err == nil && hex.EncodeToString(h.Sum(nil)) != coreSHA {
		err = errors.New("core digest mismatch")
	}
	if err == nil {
		err = temp.Chmod(0500)
	}
	if err == nil {
		err = temp.Sync()
	}
	if e := temp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return "", err
	}
	if err = os.Rename(temp.Name(), target); err != nil {
		return "", err
	}
	d, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer d.Close()
	return target, d.Sync()
}
