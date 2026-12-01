package server

// 业务种子与测试账号状态池的 REST 接口（Milestone 3），全部挂在 /api 的 JWT 保护下：
//
//	GET    /api/tasks/{id}/seeds                       ?kind=&surface=&status=&account_ref=&limit=
//	POST   /api/tasks/{id}/seeds                       单条种子或 {seeds:[...]}
//	DELETE /api/tasks/{id}/seeds/{seedId}
//	GET    /api/tasks/{id}/seeds/diff                  ?kind=&limit=
//	GET    /api/tasks/{id}/accounts                    ?state=&surface=&region=
//	POST   /api/tasks/{id}/accounts                    按 (task_id, label) upsert
//	PATCH  /api/tasks/{id}/accounts/{accountId}
//	POST   /api/tasks/{id}/accounts/{accountId}/release
//	DELETE /api/tasks/{id}/accounts/{accountId}
//
// 任务不存在返回 404，非法枚举 / 参数返回 400，与现有 /api/tasks/{id}/… 一致。

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxSeedRequestBytes = 1 << 20

// seedTask resolves the path task the way every /api/tasks/{id} route does: the
// manager's in-memory registry (deleted tasks are gone from it).
func (s *Server) seedTask(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return 0, false
	}
	id, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return 0, false
	}
	return id, true
}

func writeSeedError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrBusinessSeedInvalid), errors.Is(err, db.ErrTestAccountInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTestAccountNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// seedQueryLimit parses a positive-integer query parameter with a default.
func seedQueryLimit(w http.ResponseWriter, r *http.Request, key string, def int) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		writeErr(w, http.StatusBadRequest, key+" 必须是非负整数")
		return 0, false
	}
	return n, true
}

func decodeSeedBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxSeedRequestBytes)
	if err := decode(r, v); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

// seedBody is one seed as the API receives it.
type seedBody struct {
	Kind       string          `json:"kind"`
	Value      string          `json:"value"`
	Surface    string          `json:"surface"`
	AppID      string          `json:"app_id"`
	AccountRef string          `json:"account_ref"`
	SourceRef  string          `json:"source_ref"`
	Attrs      json.RawMessage `json:"attrs"`
	Status     string          `json:"status"`
	Note       string          `json:"note"`
	CreatedBy  string          `json:"created_by"`
}

func (b seedBody) empty() bool {
	return b.Kind == "" && b.Value == "" && b.Surface == "" && b.AppID == "" && b.AccountRef == "" &&
		b.SourceRef == "" && len(b.Attrs) == 0 && b.Status == "" && b.Note == "" && b.CreatedBy == ""
}

func (b seedBody) input() db.BusinessSeedInput {
	return db.BusinessSeedInput{Kind: b.Kind, Value: b.Value, Surface: b.Surface, AppID: b.AppID, AccountRef: b.AccountRef, SourceRef: b.SourceRef, Attrs: b.Attrs, Status: b.Status, Note: b.Note, CreatedBy: b.CreatedBy}
}

func (s *Server) listSeeds(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.seedTask(w, r)
	if !ok {
		return
	}
	limit, ok := seedQueryLimit(w, r, "limit", db.DefaultSeedListLimit)
	if !ok {
		return
	}
	seeds, err := s.m.pg.ListBusinessSeeds(r.Context(), taskID, db.BusinessSeedFilter{
		Kind: r.URL.Query().Get("kind"), Surface: r.URL.Query().Get("surface"), Status: r.URL.Query().Get("status"),
		AccountRef: r.URL.Query().Get("account_ref"), Limit: limit,
	})
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"seeds": seeds})
}

func (s *Server) upsertSeeds(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.seedTask(w, r)
	if !ok {
		return
	}
	var body struct {
		Seeds []seedBody `json:"seeds"`
		seedBody
	}
	if !decodeSeedBody(w, r, &body) {
		return
	}
	seeds := body.Seeds
	if len(seeds) == 0 {
		if body.seedBody.empty() {
			writeErr(w, http.StatusBadRequest, "需要 seeds 数组或单条种子")
			return
		}
		seeds = []seedBody{body.seedBody}
	}
	inputs := make([]db.BusinessSeedInput, len(seeds))
	for i, b := range seeds {
		inputs[i] = b.input()
	}
	ids, err := s.m.pg.UpsertBusinessSeeds(r.Context(), taskID, inputs)
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"upserted": len(ids), "ids": ids})
}

func (s *Server) deleteSeed(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.seedTask(w, r)
	if !ok {
		return
	}
	seedID, ok := pathInt(r, "seedId")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid seed id")
		return
	}
	deleted, err := s.m.pg.DeleteBusinessSeed(r.Context(), taskID, seedID)
	if err != nil {
		writeSeedError(w, err)
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "seed not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": seedID})
}

func (s *Server) diffSeeds(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.seedTask(w, r)
	if !ok {
		return
	}
	limit, ok := seedQueryLimit(w, r, "limit", db.DefaultSeedDiffLimit)
	if !ok {
		return
	}
	diff, err := s.m.pg.DiffBusinessSeeds(r.Context(), taskID, db.SeedDiffOpts{Kind: r.URL.Query().Get("kind"), Surface: r.URL.Query().Get("surface"), Limit: limit})
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

// accountBody is an account as the API receives it: label keys the upsert, every
// other field is optional (nil = unchanged).
type accountBody struct {
	Label         string          `json:"label"`
	Surface       *string         `json:"surface"`
	Region        *string         `json:"region"`
	State         *string         `json:"state"`
	ProtectVirgin *bool           `json:"protect_virgin"`
	PaymentBound  *bool           `json:"payment_bound"`
	DeviceID      *string         `json:"device_id"`
	Entitlements  *[]string       `json:"entitlements"`
	Attrs         json.RawMessage `json:"attrs"`
}

func (b accountBody) patch() db.TestAccountPatch {
	return db.TestAccountPatch{Surface: b.Surface, Region: b.Region, State: b.State, ProtectVirgin: b.ProtectVirgin, PaymentBound: b.PaymentBound, DeviceID: b.DeviceID, Entitlements: b.Entitlements, Attrs: b.Attrs}
}

func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.seedTask(w, r)
	if !ok {
		return
	}
	accounts, err := s.m.pg.ListTestAccounts(r.Context(), taskID, db.TestAccountFilter{
		State: r.URL.Query().Get("state"), Surface: r.URL.Query().Get("surface"), Region: r.URL.Query().Get("region"),
	})
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

func (s *Server) upsertAccount(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.seedTask(w, r)
	if !ok {
		return
	}
	var body accountBody
	if !decodeSeedBody(w, r, &body) {
		return
	}
	account, err := s.m.pg.UpsertTestAccount(r.Context(), taskID, body.Label, body.patch())
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": account})
}

func (s *Server) accountPath(w http.ResponseWriter, r *http.Request) (taskID, accountID int64, ok bool) {
	taskID, ok = s.seedTask(w, r)
	if !ok {
		return 0, 0, false
	}
	accountID, ok = pathInt(r, "accountId")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return 0, 0, false
	}
	return taskID, accountID, true
}

func (s *Server) patchAccount(w http.ResponseWriter, r *http.Request) {
	taskID, accountID, ok := s.accountPath(w, r)
	if !ok {
		return
	}
	var body accountBody
	if !decodeSeedBody(w, r, &body) {
		return
	}
	account, err := s.m.pg.PatchTestAccount(r.Context(), taskID, accountID, body.patch())
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": account})
}

func (s *Server) releaseAccount(w http.ResponseWriter, r *http.Request) {
	taskID, accountID, ok := s.accountPath(w, r)
	if !ok {
		return
	}
	account, err := s.m.pg.ReleaseTestAccount(r.Context(), taskID, accountID)
	if err != nil {
		writeSeedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": account})
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	taskID, accountID, ok := s.accountPath(w, r)
	if !ok {
		return
	}
	deleted, err := s.m.pg.DeleteTestAccount(r.Context(), taskID, accountID)
	if err != nil {
		writeSeedError(w, err)
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": accountID})
}
