package jobs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// DefaultSocket is where the agent listens for job reports. It has a
// directory of its own because every local user must be able to reach it.
const DefaultSocket = "/run/tailcoat-jobs/jobs.sock"

// maxReport bounds one report on the wire.
const maxReport = 16 << 10

type reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Serve accepts reports on a Unix socket at path until ctx is cancelled.
//
// The socket is open to every local user: a job can run from anyone's
// crontab. Who is on the other end comes from the kernel, not from the
// report, and Record decides whether that user may speak for the job.
func (s *Store) Serve(ctx context.Context, path string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	// The directory must let other users through to the socket, and the
	// socket must let them connect.
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return err
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		s.log.Warn("cannot open the job socket's directory to other users; only root and the agent's user will be able to report", "err", err)
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	// Anyone on the machine can connect here. Each connection costs a
	// descriptor and a goroutine for up to five seconds, so the number at
	// once is bounded, for one user and in all. And a failed accept, which
	// is what running out of descriptors looks like, is waited out: if
	// the loop ended there, jobs could never report again, and a backup
	// that failed would look like one that had not run.
	//
	// Users no job names can borrow user numbers, and so are also counted
	// together: they never hold more than part of the total, and a job
	// that has something to report always finds room.
	var (
		slots = reportSlots{perUser: map[uint32]int{}}
		delay time.Duration
	)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if delay == 0 {
				s.log.Error("cannot accept a job report; trying again", "err", err)
				delay = 10 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		uc := conn.(*net.UnixConn)
		uid, err := peerUID(uc)
		if err != nil {
			uc.Close()
			continue
		}
		stranger := !s.reports(uid)
		if !slots.take(uid, stranger) {
			uc.Close()
			continue
		}
		go func() {
			defer slots.give(uid, stranger)
			s.handle(uc)
		}()
	}
}

// How many connections to the job socket are served at once.
const (
	maxReportConns        = 64
	maxReportConnsPerUser = 4
	// maxStrangerConns is how many of them users no job names may hold
	// between them.
	maxStrangerConns = 16
)

// reportSlots counts the connections being served.
type reportSlots struct {
	mu        sync.Mutex
	total     int
	strangers int
	perUser   map[uint32]int
}

// take counts one more connection in, if there is room for it.
func (r *reportSlots) take(uid uint32, stranger bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.total >= maxReportConns || r.perUser[uid] >= maxReportConnsPerUser || (stranger && r.strangers >= maxStrangerConns) {
		return false
	}
	r.total++
	r.perUser[uid]++
	if stranger {
		r.strangers++
	}
	return true
}

func (r *reportSlots) give(uid uint32, stranger bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total--
	if stranger {
		r.strangers--
	}
	if r.perUser[uid]--; r.perUser[uid] <= 0 {
		delete(r.perUser, uid)
	}
}

// reports tells whether uid is root or a user some job names: one whose
// reports can be accepted.
func (s *Store) reports(uid uint32) bool {
	if uid == 0 {
		return true
	}
	for _, job := range s.jobs {
		for _, name := range job.Users {
			if id, ok := s.lookup(name); ok && id == uid {
				return true
			}
		}
	}
	return false
}

func (s *Store) handle(conn *net.UnixConn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	send := func(err error) {
		r := reply{OK: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		data, _ := json.Marshal(r)
		conn.Write(append(data, '\n'))
	}
	uid, err := peerUID(conn)
	if err != nil {
		return
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxReport)).ReadBytes('\n')
	if err != nil {
		send(ErrBadReport)
		return
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		send(ErrBadReport)
		return
	}
	err = s.Record(uid, rep)
	if err != nil && !errors.Is(err, ErrTooMany) && s.mayWarn() {
		// The ID is not logged: it came from whoever connected.
		s.log.Warn("a job report was refused", "uid", uid, "reason", err.Error())
	}
	send(err)
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

// Send delivers a report to the agent listening at path. It is what the
// wrapper calls when a job ends.
func Send(path string, rep Report) error {
	conn, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return errors.New("cannot reach the agent (is tailcoatd running?)")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	data, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if len(data)+1 > maxReport {
		return errors.New("the report is too large")
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return errors.New("cannot reach the agent")
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxReport)).ReadBytes('\n')
	if err != nil {
		return errors.New("the agent did not answer")
	}
	var r reply
	if err := json.Unmarshal(line, &r); err != nil {
		return errors.New("the agent sent an unreadable answer")
	}
	if !r.OK {
		return errors.New(r.Error)
	}
	return nil
}

// mayWarn limits how often a refused report is logged. Anyone can have
// reports refused, as fast as they can connect.
func (s *Store) mayWarn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.warnedAt) < 10*time.Second {
		return false
	}
	s.warnedAt = now
	return true
}
