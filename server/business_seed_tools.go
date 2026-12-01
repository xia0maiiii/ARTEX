package server

// 跨端业务种子与测试账号状态池的三个宿主工具（Milestone 3）。它们需要 Manager 的
// PG 与任务表，所以住在 server 层；像流量 / 设备工具一样 seed 进 tools 表、按 agent
// 绑定（server/assembly.go wireTools）：
//
//   - seed_upsert   （写）worker / pentest / auto / mainagent
//   - seed_diff     （读）worker / planner / pentest / auto / mainagent
//   - account_pool       worker / planner / pentest / auto / mainagent
//
// run 内自动从 agent.RunInfoFromContext 取 task_id；没有任务上下文（pentest / auto
// 的对话）时必须显式传 task_id，且任务必须存在。planner 没有 RunBinder，拿不到租约
// 作用域：它能 list / diff，但 claim / release 会被拒绝。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// maxSeedToolJSONBytes bounds one tool answer. The SDK feeds at most 30000
// characters of a tool result to the model; bytes never exceed characters, so a
// result under this cap is never cut mid-JSON.
const maxSeedToolJSONBytes = 24 << 10

// accountHolderKey carries a run's test-account lease holder on ctx (accountHolder).
type accountHolderKey struct{}

func withAccountHolder(ctx context.Context, holder string) context.Context {
	return context.WithValue(ctx, accountHolderKey{}, holder)
}

// accountHolderFrom reads the holder the run's binder stamped; "" when the run has
// no binder (the planner) and can therefore neither lease nor modify accounts.
func accountHolderFrom(ctx context.Context) string {
	holder, _ := ctx.Value(accountHolderKey{}).(string)
	return holder
}

// readOnlyAccountPool refuses every account write from a run without a lease scope.
const readOnlyAccountPool = "当前 run 为只读规划上下文，不能修改账号池（可用 action=list 查看）"

// taskIDArg reads a task_id argument that may arrive as a JSON number or a string.
func taskIDArg(raw json.RawMessage) string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return s
	}
	return string(raw)
}

// seedTaskID resolves the task a seed / account tool call belongs to: the run's
// own task when the call rides inside one, else the explicit task_id, which must
// name a live task. An explicit id that contradicts the run's task is refused.
func (s *Server) seedTaskID(ctx context.Context, raw json.RawMessage) (int64, error) {
	explicit := strings.TrimSpace(taskIDArg(raw))
	if run := agent.RunInfoFrom(ctx).TaskID; run > 0 {
		if explicit != "" && explicit != strconv.FormatInt(run, 10) {
			return 0, fmt.Errorf("当前 run 属于任务 %d，不能操作任务 %s 的数据", run, explicit)
		}
		return run, nil
	}
	if explicit == "" {
		return 0, errors.New("当前会话没有任务上下文，请显式传入 task_id")
	}
	t, ok := s.lookupTask(explicit)
	if !ok {
		return 0, fmt.Errorf("task 不存在: %s", explicit)
	}
	return parseTaskID(t.ID)
}

// seedPG is the data source behind the seed / account tools.
func (s *Server) seedPG() (*db.DB, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("数据源(PostgreSQL)未连接")
	}
	return s.m.pg, nil
}

// boundedJSON marshals v and, while the result exceeds max bytes, calls trim to
// shrink it (false = nothing left to shrink) and marks the answer truncated.
func boundedJSON(v any, max int, trim func() bool, truncated *bool) (actool.Result, error) {
	for {
		b, err := json.Marshal(v)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if len(b) <= max || !trim() {
			return actool.Text(string(b)), nil
		}
		*truncated = true
	}
}

// seedToolMetas builds the three tools for seeding the tools table (name /
// description / schema only; they are never called without a Server).
func seedToolMetas() []actool.CoreTool { return (*Server)(nil).seedTools() }

// seedTools returns the seed / account host tools bound to this server.
func (s *Server) seedTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolSeedUpsert(), s.toolSeedDiff(), s.toolAccountPool()}
}

// seedToolAgents is the default per-agent binding of each tool, seeded into the
// tools table. seed_upsert writes, so it stays off the planner.
func seedToolAgents() map[string][]string {
	return map[string][]string{
		"seed_upsert":  {"worker", "pentest", "auto", "mainagent"},
		"seed_diff":    {"worker", "planner", "pentest", "auto", "mainagent"},
		"account_pool": {"worker", "planner", "pentest", "auto", "mainagent"},
	}
}

func enum(values []string, desc string) map[string]any {
	return map[string]any{"type": "string", "enum": values, "description": desc}
}

const taskIDParamDesc = "可选。run 内自动归属当前任务；没有任务上下文（对话页）时必须显式传入，且任务须存在"

func (s *Server) toolSeedUpsert() actool.CoreTool {
	seed := objSchema(map[string]any{
		"kind":        enum(db.BusinessSeedKinds(), "种子类型"),
		"value":       strParam("规范标识（必填，≤512 字符），如 tier.promo.1month_trial / ear[8][2]=5"),
		"surface":     enum(db.BusinessSeedSurfaces(), "发现该种子的端"),
		"app_id":      strParam("可选，应用包名 / 标识"),
		"account_ref": strParam("可选，关联测试账号 label；空=未区分账号态"),
		"source_ref":  strParam("可选，溯源：traffic:<id> | db:<file> | frida:<cls.method> | js:<url>"),
		"attrs":       map[string]any{"type": "object", "description": "结构化属性（JSON 对象，≤16 KB）：price_cents / amount_micros / recurring_cents / currency / trial_days / eligible / status 等；数值写数字，便于 seed_diff 精确比对。同键再次写入时覆盖，其余键保留"},
		"status":      enum(db.BusinessSeedStatuses(), "可选；省略时新种子为 observed，已有种子保持原状态"),
		"note":        strParam("可选备注"),
	}, "kind", "value", "surface")
	return wrTool("seed_upsert",
		"登记本任务各端发现的业务种子（SKU / offer_token / rpc_action / feature_flag / entitlement / enum_slot / price_point）。幂等：同 (kind, value, surface, app_id, account_ref) 已存在时合并 attrs、用非空字段更新。返回 {task_id, upserted, ids}。",
		objSchema(map[string]any{
			"task_id": strParam(taskIDParamDesc),
			"seeds": map[string]any{"type": "array", "minItems": 1, "maxItems": db.MaxSeedBatchSize, "items": seed,
				"description": "1–50 条种子"},
		}, "seeds"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
				Seeds  []struct {
					Kind       string          `json:"kind"`
					Value      string          `json:"value"`
					Surface    string          `json:"surface"`
					AppID      string          `json:"app_id"`
					AccountRef string          `json:"account_ref"`
					SourceRef  string          `json:"source_ref"`
					Attrs      json.RawMessage `json:"attrs"`
					Status     string          `json:"status"`
					Note       string          `json:"note"`
				} `json:"seeds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := s.seedTaskID(ctx, a.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(a.Seeds) == 0 || len(a.Seeds) > db.MaxSeedBatchSize {
				return actool.Errorf(fmt.Sprintf("seeds 需要 1–%d 条，收到 %d 条", db.MaxSeedBatchSize, len(a.Seeds))), nil
			}
			pg, err := s.seedPG()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			inputs := make([]db.BusinessSeedInput, len(a.Seeds))
			for i, sd := range a.Seeds {
				inputs[i] = db.BusinessSeedInput{Kind: sd.Kind, Value: sd.Value, Surface: sd.Surface, AppID: sd.AppID, AccountRef: sd.AccountRef, SourceRef: sd.SourceRef, Attrs: sd.Attrs, Status: sd.Status, Note: sd.Note}
			}
			ids, err := pg.UpsertBusinessSeeds(ctx, taskID, inputs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": taskID, "upserted": len(ids), "ids": ids})
		})
}

func (s *Server) toolSeedDiff() actool.CoreTool {
	return roTool("seed_diff",
		"查看本任务业务种子的跨端 / 跨账号态差分：active_surfaces（任务里出现过的端）、asymmetric（仅在部分端出现的标识，缺失端多的在前）、attr_mismatches（同一标识在不同端或账号下 price_cents / amount_micros / recurring_cents / currency / trial_days / eligible / status 不一致，数值按精确值比较）、summary 计数与最近更新的 seeds 明细。kind 缩小聚合范围；surface 只筛选 seeds 明细；limit 裁剪各列表条数。",
		objSchema(map[string]any{
			"task_id": strParam(taskIDParamDesc),
			"kind":    enum(db.BusinessSeedKinds(), "可选，只看某类种子"),
			"surface": enum(db.BusinessSeedSurfaces(), "可选，只看该端的 seeds 明细（不影响差分聚合）"),
			"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": db.MaxSeedDiffLimit, "default": db.DefaultSeedDiffLimit, "description": "seeds / asymmetric / attr_mismatches 各自的条数上限（默认 50，最大 200）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID  json.RawMessage `json:"task_id"`
				Kind    string          `json:"kind"`
				Surface string          `json:"surface"`
				Limit   int             `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := s.seedTaskID(ctx, a.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pg, err := s.seedPG()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			diff, err := pg.DiffBusinessSeeds(ctx, taskID, db.SeedDiffOpts{Kind: a.Kind, Surface: a.Surface, Limit: a.Limit})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := struct {
				*db.SeedDiff
				Truncated bool `json:"truncated,omitempty"`
			}{SeedDiff: diff}
			return boundedJSON(&out, maxSeedToolJSONBytes, func() bool {
				switch {
				case len(out.Seeds) > 0:
					out.Seeds = out.Seeds[:len(out.Seeds)/2]
				case len(out.Asymmetric) > 0 || len(out.AttrMismatches) > 0:
					out.Asymmetric = out.Asymmetric[:len(out.Asymmetric)/2]
					out.AttrMismatches = out.AttrMismatches[:len(out.AttrMismatches)/2]
				default:
					return false
				}
				return true
			}, &out.Truncated)
		})
}

// accountPoolArgs is the input of account_pool; which fields matter depends on action.
type accountPoolArgs struct {
	Action           string          `json:"action"`
	TaskID           json.RawMessage `json:"task_id"`
	Label            string          `json:"label"`
	AccountID        int64           `json:"account_id"`
	State            *string         `json:"state"`
	Region           *string         `json:"region"`
	Surface          *string         `json:"surface"`
	PaymentBound     *bool           `json:"payment_bound"`
	ProtectVirgin    *bool           `json:"protect_virgin"`
	DeviceID         *string         `json:"device_id"`
	Entitlements     *[]string       `json:"entitlements"`
	EntitlementsMode string          `json:"entitlements_mode"`
	Attrs            json.RawMessage `json:"attrs"`
	TTLMinutes       int             `json:"ttl_minutes"`
}

func (a accountPoolArgs) filter() db.TestAccountFilter {
	return db.TestAccountFilter{Label: strings.TrimSpace(a.Label), State: deref(a.State), Region: deref(a.Region), Surface: deref(a.Surface), PaymentBound: a.PaymentBound}
}

func (a accountPoolArgs) patch() db.TestAccountPatch {
	return db.TestAccountPatch{Surface: a.Surface, Region: a.Region, State: a.State, ProtectVirgin: a.ProtectVirgin, PaymentBound: a.PaymentBound, DeviceID: a.DeviceID, Entitlements: a.Entitlements, Attrs: a.Attrs}
}

// targetAccount resolves the account release / transition applies to: account_id
// when given, else the task's account with that label.
func targetAccount(ctx context.Context, pg *db.DB, taskID int64, a accountPoolArgs) (*db.TestAccount, error) {
	label := strings.TrimSpace(a.Label)
	if a.AccountID == 0 && label == "" {
		return nil, errors.New("需要提供 label 或 account_id")
	}
	rows, err := pg.ListTestAccounts(ctx, taskID, db.TestAccountFilter{Label: label})
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if (a.AccountID > 0 && r.ID == a.AccountID) || (a.AccountID == 0 && r.Label == label) {
			return r, nil
		}
	}
	if a.AccountID > 0 {
		return nil, fmt.Errorf("账号不存在: account_id=%d", a.AccountID)
	}
	return nil, fmt.Errorf("账号不存在: label=%s", label)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}

func (s *Server) toolAccountPool() actool.CoreTool {
	return wrTool("account_pool",
		"本任务的测试账号状态池。list：按 state / surface / region 查看账号状态、权益与占用（leased_by / lease_until）。upsert：按 label 新建或更新账号（新建默认 virgin、protect_virgin=true、surface=multi）。claim：领用一个空闲账号，可按 label / state / region / surface / payment_bound 筛选；未指定 virgin 时优先分配非受保护账号；同一 run 重复 claim 幂等续租，run 结束自动归还。release：归还本次 run 领用的账号（不传 label / account_id 则全部归还）。transition：更新账号状态（必填 state）与权益，不阻断；受保护白板号迁出 virgin 时返回 note 提醒。除 list 外都需要 run 持有租约作用域（worker / mainagent / pentest / auto 的 run）；planner 只能 list。",
		objSchema(map[string]any{
			"action":            enum([]string{"list", "upsert", "claim", "release", "transition"}, "list | upsert | claim | release | transition"),
			"task_id":           strParam(taskIDParamDesc),
			"label":             strParam("账号标签：upsert 的新建 / 更新键；list / claim 的筛选；release / transition 的目标（与 account_id 二选一）"),
			"account_id":        intParam("release / transition 的目标账号 id（与 label 二选一）"),
			"state":             enum(db.TestAccountStates(), "state 筛选；transition 的新状态（必填）；upsert 的初始状态"),
			"region":            strParam("region 筛选；upsert 的地区"),
			"surface":           enum(db.TestAccountSurfaces(), "surface 筛选（含 multi 通用账号）；upsert 的适用端"),
			"payment_bound":     map[string]any{"type": "boolean", "description": "payment_bound 筛选；upsert / transition 是否已绑卡"},
			"protect_virgin":    map[string]any{"type": "boolean", "description": "upsert：是否保护白板号（默认 true）"},
			"device_id":         strParam("upsert：绑定的设备"),
			"entitlements":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "upsert：替换权益列表；transition：按 entitlements_mode 追加或替换"},
			"entitlements_mode": enum([]string{"append", "replace"}, "transition 时 entitlements 的写入方式，默认 append"),
			"attrs":             map[string]any{"type": "object", "description": "非敏感元数据（JSON 对象），合并写入"},
			"ttl_minutes":       map[string]any{"type": "integer", "minimum": 1, "maximum": int(db.MaxTestAccountLease / time.Minute), "default": int(db.DefaultTestAccountLease / time.Minute), "description": "claim 的租约时长（分钟），默认 30"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a accountPoolArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := s.seedTaskID(ctx, a.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pg, err := s.seedPG()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			switch a.Action {
			case "list":
				accounts, err := pg.ListTestAccounts(ctx, taskID, a.filter())
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out := struct {
					TaskID    int64             `json:"task_id"`
					Accounts  []*db.TestAccount `json:"accounts"`
					Truncated bool              `json:"truncated,omitempty"`
				}{TaskID: taskID, Accounts: accounts}
				return boundedJSON(&out, maxSeedToolJSONBytes, func() bool {
					// Drop the bulkier attrs first, then halve the list.
					if len(out.Accounts) > 1 {
						out.Accounts = out.Accounts[:len(out.Accounts)/2]
						return true
					}
					if len(out.Accounts) == 1 && len(out.Accounts[0].Attrs) > 2 {
						out.Accounts[0].Attrs = json.RawMessage(`{}`)
						return true
					}
					return false
				}, &out.Truncated)

			case "upsert":
				if accountHolderFrom(ctx) == "" {
					return actool.Errorf(readOnlyAccountPool), nil
				}
				label := strings.TrimSpace(a.Label)
				if label == "" {
					return actool.Errorf("upsert 需要提供 label"), nil
				}
				acct, err := pg.UpsertTestAccount(ctx, taskID, label, a.patch())
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"task_id": taskID, "account": acct})

			case "claim":
				holder := accountHolderFrom(ctx)
				if holder == "" {
					return actool.Errorf("当前 run 没有租约作用域，不能领用账号（可用 action=list 查看）"), nil
				}
				ttl := db.DefaultTestAccountLease
				if a.TTLMinutes > 0 {
					ttl = time.Duration(a.TTLMinutes) * time.Minute
				}
				acct, claimed, err := pg.ClaimTestAccount(ctx, taskID, a.filter(), holder, ttl)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if !claimed {
					return jsonResult(map[string]any{"task_id": taskID, "claimed": false, "message": "没有符合条件的空闲账号；用 action=list 查看账号状态与占用"})
				}
				return jsonResult(map[string]any{"task_id": taskID, "claimed": true, "holder": holder, "account": acct})

			case "release":
				holder := accountHolderFrom(ctx)
				if holder == "" {
					return actool.Errorf("当前 run 没有租约作用域，没有可归还的账号"), nil
				}
				if strings.TrimSpace(a.Label) == "" && a.AccountID == 0 {
					n, err := pg.ReleaseTestAccountsByHolder(ctx, holder)
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
					return jsonResult(map[string]any{"task_id": taskID, "released": n})
				}
				acct, err := targetAccount(ctx, pg, taskID, a)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				// The release is bound to the holder in the same statement, so a
				// lease that expired and changed hands since targetAccount is not freed.
				if _, err := pg.ReleaseTestAccountByHolder(ctx, taskID, acct.ID, holder); err != nil {
					if errors.Is(err, db.ErrTestAccountNotHeld) {
						return actool.Errorf(fmt.Sprintf("账号 %s 已不由本次 run 持有（租约可能已过期并被接管），不能归还", acct.Label)), nil
					}
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"task_id": taskID, "released": 1})

			case "transition":
				if accountHolderFrom(ctx) == "" {
					return actool.Errorf(readOnlyAccountPool), nil
				}
				acct, err := targetAccount(ctx, pg, taskID, a)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				p := a.patch()
				if a.Entitlements != nil && a.EntitlementsMode != "replace" {
					p.Entitlements = nil
					p.AppendEntitlements = *a.Entitlements
				}
				moved, note, err := pg.TransitionTestAccount(ctx, taskID, acct.ID, p)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"task_id": taskID, "account": moved, "note": note})

			default:
				return actool.Errorf("action 必须是 list | upsert | claim | release | transition"), nil
			}
		})
}
