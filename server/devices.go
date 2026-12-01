package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/device"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) devicePool() *device.Pool {
	if s.m == nil {
		return nil
	}
	return s.m.Devices()
}

// deviceTools are the pool's agent tools. Unlike the traffic tools they are not gated
// on capture: a device is usable on its own, and each tool explains what is missing
// (no adb, no idle device) when it is called anyway.
func (s *Server) deviceTools() []actool.CoreTool {
	p := s.devicePool()
	if p == nil {
		return nil
	}
	return p.Tools()
}

// accountHolder derives the test-account lease holder of a run: a chat session, a
// worker intent, or a task-scoped agent turn. runBinder stamps it on ctx for
// account_pool(claim) and uses the same key to release, so every account a run
// leases goes back when the run ends.
func accountHolder(run agent.RunRef) string {
	switch {
	case run.SessionID != "":
		return "session:" + run.SessionID
	case run.IntentID != 0:
		return fmt.Sprintf("task:%d:intent:%d", run.TaskID, run.IntentID)
	default:
		return fmt.Sprintf("task:%d:%s", run.TaskID, run.AgentKey)
	}
}

// runBinder gives an agent run its lease scope on the device pool: the run may hold
// one device, the scope is on ctx for the device tools, and the run's system prompt
// says what the pool currently holds. scope.Close releases the lease when the run
// ends. It serves every agent the device tools are bound to — a worker intent, a
// main-agent turn, a pentest or auto chat turn — so none of them can strand a
// lease it has no way of releasing. The same release returns the test accounts the
// run leased through account_pool, pool or no pool.
func (s *Server) runBinder(ctx context.Context, run agent.RunRef) (context.Context, string, func()) {
	holder := accountHolder(run)
	release := func() { s.releaseTestAccounts(holder) }
	p := s.devicePool()
	if p == nil {
		return withAccountHolder(ctx, holder), "", release
	}
	h := device.Holder{IntentID: run.IntentID, Kind: device.HolderRun}
	if run.TaskID != 0 {
		h.TaskID = strconv.FormatInt(run.TaskID, 10)
		s.m.mu.RLock()
		if t := s.m.tasks[h.TaskID]; t != nil {
			h.TaskName = t.lifecycleSnapshot().Name // task lifecycle fields have their own lock
		}
		s.m.mu.RUnlock()
		if h.TaskName == "" {
			h.TaskName = "任务 " + h.TaskID
		}
	} else {
		h.TaskName = run.AgentKey + " 会话"
	}
	scope := p.NewScope(h)
	ctx = withAccountHolder(device.WithScope(ctx, scope), holder)
	return ctx, p.PromptBlock(scope), func() { scope.Close(); release() }
}

// releaseTestAccounts gives back every test account holder leased, on a fresh
// context so a cancelled or timed-out run still returns them. Best-effort: the
// lease would expire anyway, so a failure is logged, never surfaced to the run.
func (s *Server) releaseTestAccounts(holder string) {
	if s.m == nil || s.m.pg == nil || holder == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, err := s.m.pg.ReleaseTestAccountsByHolder(ctx, holder)
	switch {
	case err != nil:
		log.Printf("[accounts] 归还 run %s 的测试账号失败: %v", holder, err)
	case n > 0:
		log.Printf("[accounts] run %s 结束，已归还 %d 个测试账号", holder, n)
	}
}

func (s *Server) requireDevicePool(w http.ResponseWriter) *device.Pool {
	p := s.devicePool()
	if p == nil {
		writeErr(w, http.StatusServiceUnavailable, "device pool is not configured")
		return nil
	}
	return p
}

// deviceError maps a pool error to a status: an unknown device id is 404, everything
// else is a bad request carrying the pool's own message.
func (s *Server) deviceError(w http.ResponseWriter, err error, id string) {
	p := s.devicePool()
	if p != nil && id != "" {
		if _, ok := p.Get(id); !ok {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func decodeDeviceBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func (s *Server) listDevices(w http.ResponseWriter, _ *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	writeJSON(w, http.StatusOK, p.Snapshot())
}

func (s *Server) getDeviceSettings(w http.ResponseWriter, _ *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": p.Settings()})
}

func (s *Server) putDeviceSettings(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	var patch struct {
		ADBPath         *string `json:"adb_path"`
		FridaServerPath *string `json:"frida_server_path"`
		PythonPath      *string `json:"python_path"`
		MuMuScan        *bool   `json:"mumu_scan"`
	}
	if !decodeDeviceBody(w, r, &patch) {
		return
	}
	cur := p.Settings()
	if patch.ADBPath != nil {
		cur.ADBPath = *patch.ADBPath
	}
	if patch.FridaServerPath != nil {
		cur.FridaServerPath = *patch.FridaServerPath
	}
	if patch.PythonPath != nil {
		cur.PythonPath = *patch.PythonPath
	}
	if patch.MuMuScan != nil {
		cur.MuMuScan = *patch.MuMuScan
	}
	settings, adb, frida, err := p.SetSettings(cur)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings, "adb": adb, "frida": frida})
}

func (s *Server) scanDevices(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	probe := true
	var body struct {
		Probe *bool `json:"probe"`
	}
	if r.ContentLength > 0 {
		if !decodeDeviceBody(w, r, &body) {
			return
		}
		if body.Probe != nil {
			probe = *body.Probe
		}
	}
	res, err := p.Scan(r.Context(), probe)
	if err != nil {
		s.deviceError(w, err, "")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) registerIOSDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	var body device.IOSRegistration
	if !decodeDeviceBody(w, r, &body) {
		return
	}
	d, err := p.RegisterIOS(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d})
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	d, ok := p.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "设备 "+id+" 未登记")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d})
}

func (s *Server) probeDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	d, checks, err := p.Probe(r.Context(), id)
	if err != nil {
		s.deviceError(w, err, id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "checks": checks})
}

func (s *Server) initDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	var body struct {
		Steps []string `json:"steps"`
	}
	if r.ContentLength > 0 && !decodeDeviceBody(w, r, &body) {
		return
	}
	d, checks, err := p.Init(r.Context(), id, body.Steps)
	if err != nil {
		s.deviceError(w, err, id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "steps": checks})
}

func (s *Server) updateDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	var body struct {
		Name *string `json:"name"`
		Note *string `json:"note"`
	}
	if !decodeDeviceBody(w, r, &body) {
		return
	}
	if body.Name == nil && body.Note == nil {
		writeErr(w, http.StatusBadRequest, "没有要修改的字段")
		return
	}
	d, err := p.Rename(id, body.Name, body.Note)
	if err != nil {
		s.deviceError(w, err, id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d})
}

func (s *Server) forgetDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	n, err := p.Forget(id)
	if err != nil {
		s.deviceError(w, err, id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

func (s *Server) releaseDevice(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	d, err := p.Release(id)
	if err != nil {
		s.deviceError(w, err, id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d})
}

// deviceScreenshot serves the current screen of an android device as PNG. It leases
// the device for the call only, so a busy device answers 409 instead of waiting,
// and captures in memory: a page that keeps refreshing must not leave a file
// behind on every request.
func (s *Server) deviceScreenshot(w http.ResponseWriter, r *http.Request) {
	p := s.requireDevicePool(w)
	if p == nil {
		return
	}
	id := r.PathValue("id")
	if _, ok := p.Get(id); !ok {
		writeErr(w, http.StatusNotFound, "设备 "+id+" 未登记")
		return
	}
	lease, done, err := p.Resolve(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	defer done()
	d, _ := lease.Device()
	png, _, _, err := p.CapturePNG(r.Context(), d)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}
