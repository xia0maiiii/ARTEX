package frida

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFridaTools writes a frida-tools package with a recognisable bridges/java.js
// into dir, which the test then puts on PYTHONPATH. It returns the bridge path.
func fakeFridaTools(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "frida_tools", "bridges"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "frida_tools", "__init__.py"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	bridge := filepath.Join(dir, "frida_tools", "bridges", "java.js")
	if err := os.WriteFile(bridge, []byte("var bridge=function(){return {}; }();\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return bridge
}

// The bridge bundle declares a top-level `bridge`, and the driver concatenates it
// and the agent into one script: the agent must leave that name alone.
func TestOracleLeavesTheBridgeNameAlone(t *testing.T) {
	src, err := fs.ReadFile(BuiltinAssets, "oracle.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, reserved := range []string{"bridge()", "function bridge", "var bridge", "let bridge", "const bridge"} {
		if strings.Contains(string(src), reserved) {
			t.Fatalf("oracle.js uses the name reserved for the bridge bundle: %q", reserved)
		}
	}
}

func hasLine(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

// Frida 17+ carries no Java bridge in the agent runtime: the status names the
// frida-tools bundle, and Attach feeds it to the driver ahead of the agent.
func TestJavaBridgeFromFridaTools(t *testing.T) {
	requirePython(t)
	stub := newStub(t, map[string]any{"pids": map[string]any{"com.demo": 4242}})
	bridge := fakeFridaTools(t, stub)
	m := New(&fakeHost{}, Options{Python: isolatedPython(t, "")})
	t.Cleanup(m.CloseAll)

	py, mod, detail := m.Status()
	if !py || !mod || detail != "frida 17.2.1" || m.bridgePath() != bridge {
		t.Fatalf("Status = %v %v %q bridge = %q", py, mod, detail, m.bridgePath())
	}
	s, err := m.Attach(t.Context(), "emu-1", "com.demo", false, "")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if !s.Info().JavaBridge {
		t.Fatal("session reports no Java bridge")
	}
	if lines := stubLog(t, stub); !hasLine(lines, "load:oracle+bridge") {
		t.Fatalf("the agent was not loaded behind the bridge: %q", lines)
	}
	// Every script has a runtime of its own: an extra script needs the bridge
	// in front of it too, or its `Java` is undefined under Frida 17+. (P1-3)
	m.CloseAll()
	extra := filepath.Join(t.TempDir(), "extra.js")
	if err := os.WriteFile(extra, []byte("// ARTEX_EXTRA_SCRIPT\nJava.available;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Attach(t.Context(), "emu-1", "com.demo", false, extra); err != nil {
		t.Fatalf("Attach with an extra script: %v", err)
	}
	if lines := stubLog(t, stub); !hasLine(lines, "load:extra+bridge") {
		t.Fatalf("the extra script was loaded without the bridge: %q", lines)
	}
}

// Without frida-tools the agent still loads, the session says so, and the status
// tells the user what to install.
func TestNoJavaBridgeWithoutFridaTools(t *testing.T) {
	requirePython(t)
	stub := newStub(t, map[string]any{"pids": map[string]any{"com.demo": 4242}})
	m := New(&fakeHost{}, Options{Python: isolatedPython(t, "")})
	t.Cleanup(m.CloseAll)

	py, mod, detail := m.Status()
	if !py || !mod || !strings.HasPrefix(detail, "frida 17.2.1") || !strings.Contains(detail, "frida-tools") || m.bridgePath() != "" {
		t.Fatalf("Status = %v %v %q bridge = %q", py, mod, detail, m.bridgePath())
	}
	s, err := m.Attach(t.Context(), "emu-1", "com.demo", false, "")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if s.Info().JavaBridge {
		t.Fatal("session claims a Java bridge")
	}
	if lines := stubLog(t, stub); !hasLine(lines, "load:oracle") {
		t.Fatalf("the agent was not loaded: %q", lines)
	}
}
