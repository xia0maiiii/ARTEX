package frida

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// driver.go runs the python driver (assets/driver.py) as one child process per device
// and speaks its JSON-lines protocol:
//
//	{"id":N,"op":...} -> {"id":N,"ok":true,"result":...} | {"id":N,"ok":false,"error":"..."}

const (
	opPing     = "ping"
	opProbe    = "probe"
	opAttach   = "attach"
	opCall     = "call"
	opMessages = "messages"
	opDetach   = "detach"

	driverHost      = "127.0.0.1"
	driverLineMax   = 64 << 20
	driverStopWait  = 3 * time.Second
	driverStderrCap = 12 // lines kept for error messages
)

// OpError is an error the driver (or the agent script) reported for a single request.
type OpError struct {
	Op  string
	Err error
}

func (e *OpError) Error() string { return "frida " + e.Op + ": " + e.Err.Error() }
func (e *OpError) Unwrap() error { return e.Err }

type driverResponse struct {
	ID     int             `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

// driverProc is one live python process; it is replaced whenever the process exits.
type driverProc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser

	mu            sync.Mutex // guards pending, timedOut, stuck and tail
	pending       map[int]chan driverResponse
	timedOut      map[int]bool // requests their caller gave up on; the process is behind them until they answer
	stuck         bool         // such a request has not answered yet
	tail          []string
	dead          chan struct{} // closed once the process exited and pending calls were failed
	stderrDrained chan struct{}
	exitErr       error // written before close(dead)
}

func (p *driverProc) reason() string {
	p.mu.Lock()
	lines := append([]string(nil), p.tail...)
	p.mu.Unlock()
	text := "exited"
	if p.exitErr != nil {
		text = p.exitErr.Error()
	}
	if n := len(lines); n > 0 {
		if n > 2 {
			lines = lines[n-2:]
		}
		text += ": " + strings.Join(lines, " | ")
	}
	return text
}

// driver owns the python process serving one device serial.
type driver struct {
	m      *Manager
	serial string

	mu     sync.Mutex // guards proc and nextID
	wmu    sync.Mutex // serializes request writes
	proc   *driverProc
	nextID int
}

func (d *driver) call(ctx context.Context, op string, fields map[string]any) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	proc := d.proc
	if proc == nil {
		var err error
		if proc, err = d.startLocked(); err != nil {
			d.mu.Unlock()
			return nil, err
		}
	}
	d.nextID++
	id := d.nextID
	ch := make(chan driverResponse, 1)
	proc.mu.Lock()
	// The python driver serves one request at a time: while an abandoned one is
	// still being worked on, another would only queue behind it until its own
	// deadline. It fails at once instead, and never under a session lock.
	if proc.stuck {
		proc.mu.Unlock()
		d.mu.Unlock()
		return nil, fmt.Errorf("frida driver %q: still busy with an earlier request that did not return", op)
	}
	proc.pending[id] = ch
	proc.mu.Unlock()
	d.mu.Unlock()

	req := make(map[string]any, len(fields)+2)
	for k, v := range fields {
		req[k] = v
	}
	req["id"] = id
	req["op"] = op
	line, err := json.Marshal(req)
	if err != nil {
		d.forget(proc, id)
		return nil, err
	}
	line = append(line, '\n')

	d.wmu.Lock()
	_, werr := proc.stdin.Write(line)
	d.wmu.Unlock()
	if werr != nil {
		<-proc.dead // the write error always precedes or coincides with the process exit
		return nil, fmt.Errorf("frida driver request %q: %w (%s)", op, werr, proc.reason())
	}

	select {
	case resp := <-ch:
		if !resp.OK {
			return nil, &OpError{Op: op, Err: errors.New(resp.Error)}
		}
		return resp.Result, nil
	case <-ctx.Done():
		d.abandon(proc, id)
		return nil, ctx.Err()
	case <-proc.dead:
		d.forget(proc, id)
		return nil, fmt.Errorf("frida driver %q: %s", op, proc.reason())
	}
}

func (d *driver) forget(proc *driverProc, id int) {
	proc.mu.Lock()
	delete(proc.pending, id)
	proc.mu.Unlock()
}

// abandon drops a request whose caller stopped waiting. The process is still
// working on it, which marks it stuck until that request's reply arrives.
func (d *driver) abandon(proc *driverProc, id int) {
	proc.mu.Lock()
	delete(proc.pending, id)
	proc.timedOut[id] = true
	proc.stuck = true
	proc.mu.Unlock()
}

// isStuck reports whether the process is still inside a request nobody waits for.
func (p *driverProc) isStuck() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stuck
}

// kill ends the process at once; the pending calls fail through the read loop.
func (p *driverProc) kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
}

func (d *driver) startLocked() (*driverProc, error) {
	path, err := d.m.driverFile(d.serial)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(d.m.opts.Python, "-u", path)
	cmd.Env = os.Environ()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		stdin.Close()
		stdout.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		stderr.Close()
		return nil, fmt.Errorf("frida driver: %w", err)
	}
	proc := &driverProc{
		cmd:           cmd,
		stdin:         stdin,
		stdout:        stdout,
		pending:       map[int]chan driverResponse{},
		timedOut:      map[int]bool{},
		dead:          make(chan struct{}),
		stderrDrained: make(chan struct{}),
	}
	d.proc = proc
	go d.readLoop(proc)
	go d.drainStderr(proc, stderr)
	return proc, nil
}

// readLoop dispatches response lines; when the process goes away every request still
// waiting on it is failed.
func (d *driver) readLoop(proc *driverProc) {
	sc := bufio.NewScanner(proc.stdout)
	sc.Buffer(make([]byte, 64*1024), driverLineMax)
	var scanErr error
	for sc.Scan() {
		var resp driverResponse
		if err := json.Unmarshal(sc.Bytes(), &resp); err != nil || resp.ID == 0 {
			d.m.logf("frida driver[%s]: unexpected output: %s", d.serial, sc.Text())
			continue
		}
		proc.mu.Lock()
		ch := proc.pending[resp.ID]
		delete(proc.pending, resp.ID)
		if proc.timedOut[resp.ID] {
			delete(proc.timedOut, resp.ID)
			proc.stuck = len(proc.timedOut) > 0
		}
		proc.mu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
	if err := sc.Err(); err != nil {
		scanErr = err
	}
	d.finish(proc, scanErr)
}

// drainStderr keeps the last lines for error reporting and forwards them to the log.
func (d *driver) drainStderr(proc *driverProc, stderr io.ReadCloser) {
	defer close(proc.stderrDrained)
	sc := bufio.NewScanner(stderr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		proc.mu.Lock()
		proc.tail = append(proc.tail, line)
		if len(proc.tail) > driverStderrCap {
			proc.tail = proc.tail[len(proc.tail)-driverStderrCap:]
		}
		proc.mu.Unlock()
		d.m.logf("frida driver[%s]: %s", d.serial, line)
	}
}

func (d *driver) finish(proc *driverProc, scanErr error) {
	<-proc.stderrDrained
	exitErr := proc.cmd.Wait()
	if exitErr == nil {
		exitErr = scanErr
	}
	proc.exitErr = exitErr
	d.mu.Lock()
	if d.proc == proc {
		d.proc = nil // the next request starts a fresh process
	}
	d.mu.Unlock()

	proc.mu.Lock()
	pending := proc.pending
	proc.pending = map[int]chan driverResponse{}
	proc.mu.Unlock()
	for id, ch := range pending {
		ch <- driverResponse{ID: id, OK: false, Error: "driver " + proc.reason()}
	}
	close(proc.dead)
}

// stop terminates the current process (if any); pending requests fail with the exit reason.
func (d *driver) stop() {
	d.mu.Lock()
	proc := d.proc
	d.proc = nil
	d.mu.Unlock()
	if proc == nil {
		return
	}
	// EOF on stdin makes a responsive driver detach its sessions and exit. One
	// stuck in an agent call never reads it: that process is killed at once, so a
	// hung target cannot hold up a lease release.
	if proc.isStuck() {
		proc.kill()
		<-proc.dead
		return
	}
	proc.stdin.Close()
	select {
	case <-proc.dead:
	case <-time.After(driverStopWait):
		proc.kill()
		<-proc.dead
	}
}
