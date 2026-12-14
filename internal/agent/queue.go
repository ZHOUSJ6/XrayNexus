package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var errFull = errors.New("offline queue is full")

// Queue has one consumer. Acknowledging the core is safe only after both
// the new file and its directory entry have reached stable storage.
type Queue struct {
	dir   *os.File
	limit int64
	mu    sync.Mutex
	size  int64
	next  int64
	files []string
}

func Open(path string, limit int64) (*Queue, error) {
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("state directory must be private and owned by current user")
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	q := &Queue{dir: dir, limit: limit}
	if err = q.restore(); err != nil {
		dir.Close()
		return nil, err
	}
	return q, nil
}
func (q *Queue) Close() error            { return q.dir.Close() }
func (q *Queue) path(name string) string { return filepath.Join(q.dir.Name(), name) }
func (q *Queue) restore() error {
	if syscall.Flock(int(q.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("another agent holds this queue")
	}
	entries, err := q.dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, f := range entries {
		name := f.Name()
		if strings.HasPrefix(name, ".staging-") && f.Type().IsRegular() {
			if err := os.Remove(q.path(name)); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".batch") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimSuffix(name, ".batch"), 10, 64)
		if err != nil || id < 1 || !f.Type().IsRegular() || fmt.Sprintf("%020d.batch", id) != name {
			return errors.New("unsafe queue entry")
		}
		info, err := f.Info()
		if err != nil {
			return err
		}
		q.next = max(q.next, id)
		q.files = append(q.files, name)
		q.size += info.Size()
	}
	sort.Strings(q.files)
	return nil
}
func (q *Queue) Push(data []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n := len(q.files); n > 0 {
		tail, err := os.ReadFile(q.path(q.files[n-1]))
		if err != nil {
			return err
		}
		if bytes.Equal(tail, data) {
			return q.dir.Sync()
		}
	}
	if q.size+int64(len(data)) > q.limit || len(q.files) >= 16384 {
		return errFull
	}
	temp, err := os.CreateTemp(q.dir.Name(), ".staging-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.Write(data); err == nil {
		err = temp.Sync()
	}
	if e := temp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%020d.batch", q.next+1)
	if err = os.Rename(temp.Name(), q.path(name)); err != nil {
		return err
	}
	q.next++
	q.size += int64(len(data))
	q.files = append(q.files, name)
	return q.dir.Sync()
}
func (q *Queue) front() (string, []byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.files) == 0 {
		return "", nil, io.EOF
	}
	name := q.files[0]
	data, err := os.ReadFile(q.path(name))
	return name, data, err
}
func (q *Queue) pop(name string, size int) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.files) == 0 || q.files[0] != name {
		return errors.New("unexpected queue position")
	}
	if err := os.Remove(q.path(name)); err != nil {
		return err
	}
	q.files[0] = ""
	q.files = q.files[1:]
	q.size -= int64(size)
	return q.dir.Sync()
}
