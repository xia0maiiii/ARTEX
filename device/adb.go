package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Runner executes adb. It is a seam so the pool can be driven by a scripted adb in
// tests; the production implementation shells out to the adb binary.
type Runner interface {
	// Run executes adb and returns merged stdout+stderr (adb reports most failures on
	// stderr). A non-zero exit is returned as *ExitError carrying that output.
	Run(ctx context.Context, args ...string) (string, error)
	// Output executes adb and returns stdout verbatim (binary safe; used for exec-out).
	Output(ctx context.Context, args ...string) ([]byte, error)
}

// ExitError is a non-zero adb exit. Output is the merged output, trimmed for errors.
type ExitError struct {
	Args   []string
	Code   int
	Output string
}

func (e *ExitError) Error() string {
	out := strings.TrimSpace(e.Output)
	if len(out) > 400 {
		out = out[:400] + "…"
	}
	if out == "" {
		return fmt.Sprintf("adb %s: exit status %d", strings.Join(e.Args, " "), e.Code)
	}
	return fmt.Sprintf("adb %s: exit status %d: %s", strings.Join(e.Args, " "), e.Code, out)
}

type execRunner struct{ bin string }

func (r execRunner) Run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if err == nil {
		return out, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, &ExitError{Args: args, Code: ee.ExitCode(), Output: out}
	}
	return out, fmt.Errorf("run %s: %w", r.bin, err)
}

func (r execRunner) Output(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, r.bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return stdout.Bytes(), &ExitError{Args: args, Code: ee.ExitCode(), Output: stderr.String()}
	}
	return stdout.Bytes(), fmt.Errorf("run %s: %w", r.bin, err)
}

// Per-command budgets. A ctx that already expires sooner wins.
const (
	connectTimeout = 5 * time.Second
	shellTimeout   = 30 * time.Second
	pullTimeout    = 2 * time.Minute
)

// adbEntry is one row of `adb devices -l`.
type adbEntry struct {
	Serial string
	State  string
	Props  map[string]string
}

// adbState maps the adb state token to the pool's two-state model: only "device" is
// usable; offline / unauthorized / recovery / sideload are all unavailable.
func adbState(token string) State {
	if token == "device" {
		return StateOnline
	}
	return StateOffline
}

var (
	propTokenRe   = regexp.MustCompile(`^([A-Za-z_]+):(.*)$`)
	connectRe     = regexp.MustCompile(`connected to (\S+)`)
	pushedBytesRe = regexp.MustCompile(`1 file pushed[,.] ([\d,]+) bytes`)
)

// parseDevicesList parses `adb devices -l`. Lines that are not device rows (the
// header, "* daemon started" notices, adb warnings) are ignored: a real row starts
// with a serial token free of brackets, quotes and commas.
func parseDevicesList(out string) []adbEntry {
	var entries []adbEntry
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "adb:") || strings.HasPrefix(line, "List of devices") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.ContainsAny(fields[0], "()[]{},'\"") {
			continue
		}
		e := adbEntry{Serial: fields[0], State: fields[1]}
		for _, tok := range fields[2:] {
			if m := propTokenRe.FindStringSubmatch(tok); m != nil {
				if e.Props == nil {
					e.Props = map[string]string{}
				}
				e.Props[m[1]] = m[2]
			}
		}
		entries = append(entries, e)
	}
	return entries
}

// parseConnect reads the outcome of `adb connect host:port`.
func parseConnect(out string) bool {
	return connectRe.MatchString(out)
}

// classifyTransport derives host/port from an adb serial.
func classifyTransport(serial string) (transport Transport, host string, port int) {
	if strings.HasPrefix(serial, "emulator-") {
		n, _ := strconv.Atoi(strings.TrimPrefix(serial, "emulator-"))
		return TransportEmulator, "", n
	}
	if h, p, ok := splitSerial(serial); ok {
		return TransportTCP, h, p
	}
	return TransportUSB, "", 0
}

const (
	mumuBasePort  = 16384
	mumuPortStep  = 32
	mumuInstances = 8
	mumuLegacy    = 7555
)

// mumuPorts lists the adb ports MuMu instances listen on: 16384 + 32*(n-1) on current
// builds and the legacy 7555 on older ones.
func mumuPorts() []int {
	ports := make([]int, 0, mumuInstances+1)
	for i := range mumuInstances {
		ports = append(ports, mumuBasePort+mumuPortStep*i)
	}
	return append(ports, mumuLegacy)
}

// mumuInstance returns the 0-based MuMu instance index a loopback serial belongs to.
func mumuInstance(serial string) (int, bool) {
	host, port, ok := splitSerial(serial)
	if !ok || (host != "127.0.0.1" && host != "localhost") {
		return 0, false
	}
	if port == mumuLegacy {
		return 0, true
	}
	if port >= mumuBasePort && (port-mumuBasePort)%mumuPortStep == 0 && (port-mumuBasePort)/mumuPortStep < mumuInstances {
		return (port - mumuBasePort) / mumuPortStep, true
	}
	return 0, false
}

// splitSerial splits "host:port" serials (IPv6 hosts keep their brackets).
func splitSerial(serial string) (host string, port int, ok bool) {
	i := strings.LastIndex(serial, ":")
	if i <= 0 || i == len(serial)-1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(serial[i+1:])
	if err != nil {
		return "", 0, false
	}
	return strings.Trim(serial[:i], "[]"), n, true
}

// shellQuote quotes s as one POSIX shell word: single quotes keep every character
// literal, and an embedded quote is spliced in as '\”.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// suWrap quotes a command for `su -c`.
func suWrap(cmd string) string {
	return "su -c " + shellQuote(cmd)
}

// isExitErr reports whether err is an adb exit error (as opposed to a transport
// failure such as a context deadline or a missing binary).
func isExitErr(err error) bool {
	var ee *ExitError
	return errors.As(err, &ee)
}
