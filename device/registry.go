package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const registryVersion = 1

// registryFile is the on-disk shape of <data dir>/devices/registry.json. It keeps what
// the host cannot rediscover by itself — settings, user labels, iOS entries — plus the
// last observed android records so offline devices stay listed. Leases are never
// persisted: a restart starts with every device free.
type registryFile struct {
	Version  int                `json:"version"`
	Settings Settings           `json:"settings"`
	Devices  map[string]*Device `json:"devices"`
}

// loadRegistry reads the registry, applying defaults for a fresh or older file.
func (p *Pool) loadRegistry() error {
	p.reg = registryFile{Version: registryVersion, Settings: defaultSettings(), Devices: map[string]*Device{}}
	data, err := os.ReadFile(p.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("device pool: read registry: %w", err)
	}
	var reg registryFile
	if err := json.Unmarshal(data, &reg); err != nil {
		return fmt.Errorf("device pool: parse registry %s: %w", p.path, err)
	}
	if reg.Devices == nil {
		reg.Devices = map[string]*Device{}
	}
	if reg.Settings.PythonPath == "" {
		reg.Settings.PythonPath = defaultSettings().PythonPath
	}
	for id, d := range reg.Devices {
		// A lease that was live when the process went down is nobody's now, and an
		// adb device is offline until a scan sees it again.
		d.Lease = nil
		d.holder = nil
		if d.Kind == KindAndroid {
			d.State = StateOffline
		}
		if id == "" {
			delete(reg.Devices, id)
			continue
		}
		d.ID = id
	}
	p.reg = reg
	return nil
}

// saveLocked writes the registry atomically. Callers hold p.mu.
func (p *Pool) saveLocked() error {
	if dir := filepath.Dir(p.path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("device pool: create registry dir: %w", err)
		}
	}
	data, err := json.MarshalIndent(p.reg, "", "  ")
	if err != nil {
		return fmt.Errorf("device pool: encode registry: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.path), ".registry-*.json")
	if err != nil {
		return fmt.Errorf("device pool: write registry: %w", err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("device pool: write registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("device pool: write registry: %w", err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		os.Remove(name)
		return fmt.Errorf("device pool: write registry: %w", err)
	}
	if err := os.Rename(name, p.path); err != nil {
		os.Remove(name)
		return fmt.Errorf("device pool: replace registry: %w", err)
	}
	return nil
}

// sanitizePart makes a filesystem-safe path component for per-device work dirs. The
// result is never empty, "." or "..", so it can only name something inside the dir.
func sanitizePart(s string) string {
	var b []byte
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	if len(b) == 0 || string(b) == "." || string(b) == ".." {
		return "_"
	}
	return string(b)
}
