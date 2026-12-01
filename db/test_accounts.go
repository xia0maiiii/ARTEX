package db

// 测试账号状态池（task_test_accounts）：管理任务内测试账号的状态（virgin / trial /
// subscribed / expired / burned / unknown）、地区、绑卡、权益与并发租用锁，让多个
// worker 不撞号，并让 agent 按前置状态精准领用。protect_virgin 只是软标记：影响
// 选号排序、迁出 virgin 时给一句提醒，不阻断、不弹审批。

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrTestAccountInvalid marks caller-input problems (bad enum, empty label,
	// oversized attrs, unknown task) so handlers answer 400 instead of 500.
	ErrTestAccountInvalid = errors.New("invalid test account")
	// ErrTestAccountNotFound is returned when the account id is not in the task.
	ErrTestAccountNotFound = errors.New("test account not found")
	// ErrTestAccountNotHeld is returned when an account is not leased by the holder
	// a release names (free, or leased by someone else).
	ErrTestAccountNotHeld = errors.New("test account lease not held")
)

const (
	// DefaultTestAccountLease is how long a claim holds an account when the
	// caller gives no ttl.
	DefaultTestAccountLease = 30 * time.Minute
	// MaxTestAccountLease caps one lease.
	MaxTestAccountLease = 24 * time.Hour
	// MaxTestAccountAttrsBytes caps the serialized attrs object.
	MaxTestAccountAttrsBytes = 16 << 10

	maxTestAccountLabelLen       = 128
	maxTestAccountRegionLen      = 64
	maxTestAccountDeviceLen      = 256
	maxTestAccountEntitlements   = 200
	maxTestAccountEntitlementLen = 256
)

var testAccountSurfaces = []string{"web", "android", "ios", "multi"}
var testAccountStates = []string{"virgin", "trial", "subscribed", "expired", "burned", "unknown"}

// TestAccountSurfaces returns the allowed `surface` values (multi = any client).
func TestAccountSurfaces() []string { return append([]string(nil), testAccountSurfaces...) }

// TestAccountStates returns the allowed `state` values.
func TestAccountStates() []string { return append([]string(nil), testAccountStates...) }

// TestAccount is one row of task_test_accounts.
type TestAccount struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	Label         string          `json:"label"`
	Surface       string          `json:"surface"`
	Region        string          `json:"region"`
	State         string          `json:"state"`
	ProtectVirgin bool            `json:"protect_virgin"`
	PaymentBound  bool            `json:"payment_bound"`
	DeviceID      string          `json:"device_id"`
	Entitlements  []string        `json:"entitlements"`
	Attrs         json.RawMessage `json:"attrs"`
	LeasedBy      string          `json:"leased_by"`
	LeaseUntil    *time.Time      `json:"lease_until"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

const accountCols = `id, task_id, label, surface, region, state, protect_virgin, payment_bound, device_id, entitlements, attrs, leased_by, lease_until, created_at, updated_at`

func scanTestAccount(row interface{ Scan(...any) error }) (*TestAccount, error) {
	var a TestAccount
	var ents, attrs []byte
	if err := row.Scan(&a.ID, &a.TaskID, &a.Label, &a.Surface, &a.Region, &a.State, &a.ProtectVirgin, &a.PaymentBound, &a.DeviceID, &ents, &attrs, &a.LeasedBy, &a.LeaseUntil, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.Entitlements = []string{}
	_ = json.Unmarshal(ents, &a.Entitlements)
	if a.Entitlements == nil {
		a.Entitlements = []string{}
	}
	a.Attrs = jsonObjectOrEmpty(attrs)
	return &a, nil
}

// TestAccountPatch carries the optional fields of an account write. A nil field
// leaves the stored value unchanged. Attrs is a JSON object merged into the stored
// one (incoming keys win). Entitlements replaces the whole list and
// AppendEntitlements adds to it — both given means replace, then add; the stored
// result is always deduplicated and sorted.
type TestAccountPatch struct {
	Surface            *string
	Region             *string
	State              *string
	ProtectVirgin      *bool
	PaymentBound       *bool
	DeviceID           *string
	Entitlements       *[]string
	AppendEntitlements []string
	Attrs              json.RawMessage
}

// normalizeEntitlements trims the entries, drops empty ones and duplicates (first
// occurrence wins), and enforces the count / length caps.
func normalizeEntitlements(list []string) ([]string, error) {
	if len(list) > maxTestAccountEntitlements {
		return nil, fmt.Errorf("entitlements 最多 %d 项", maxTestAccountEntitlements)
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, e := range list {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		if _, err := capRunes(e, "entitlement", maxTestAccountEntitlementLen); err != nil {
			return nil, err
		}
		seen[e] = true
		out = append(out, e)
	}
	return out, nil
}

// normalize validates and trims the given fields; Attrs stays nil when none was given.
func (p *TestAccountPatch) normalize() error {
	for _, f := range []struct {
		field string
		v     *string
		max   int
	}{{"region", p.Region, maxTestAccountRegionLen}, {"device_id", p.DeviceID, maxTestAccountDeviceLen}} {
		if f.v != nil {
			v := strings.TrimSpace(*f.v)
			if _, err := capRunes(v, f.field, f.max); err != nil {
				return err
			}
			*f.v = v
		}
	}
	if p.Surface != nil {
		v := strings.TrimSpace(*p.Surface)
		if !oneOf(testAccountSurfaces, v) {
			return fmt.Errorf("surface %q 不在白名单 %v 内", v, testAccountSurfaces)
		}
		p.Surface = &v
	}
	if p.State != nil {
		v := strings.TrimSpace(*p.State)
		if !oneOf(testAccountStates, v) {
			return fmt.Errorf("state %q 不在白名单 %v 内", v, testAccountStates)
		}
		p.State = &v
	}
	if p.Entitlements != nil {
		list, err := normalizeEntitlements(*p.Entitlements)
		if err != nil {
			return err
		}
		p.Entitlements = &list
	}
	list, err := normalizeEntitlements(p.AppendEntitlements)
	if err != nil {
		return err
	}
	p.AppendEntitlements = list
	if len(bytes.TrimSpace(p.Attrs)) > 0 {
		p.Attrs, err = normalizeJSONObject(p.Attrs, MaxTestAccountAttrsBytes)
	}
	return err
}

// empty reports whether the patch carries no field at all.
func (p TestAccountPatch) empty() bool {
	return p.Surface == nil && p.Region == nil && p.State == nil && p.ProtectVirgin == nil &&
		p.PaymentBound == nil && p.DeviceID == nil && p.Entitlements == nil &&
		len(p.AppendEntitlements) == 0 && len(p.Attrs) == 0
}

// args flattens a normalized patch into the fixed parameter layout shared by every
// account write statement: surface, region, state, protect_virgin, payment_bound,
// device_id, entitlements (replace), attrs, append_entitlements. Omitted fields are
// NULL so the SQL can COALESCE them away.
func (p TestAccountPatch) args() []any {
	orNil := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	boolOrNil := func(b *bool) any {
		if b == nil {
			return nil
		}
		return *b
	}
	jsonOrNil := func(raw json.RawMessage) any {
		if len(raw) == 0 {
			return nil
		}
		return []byte(raw)
	}
	listJSON := func(list []string) any {
		if len(list) == 0 {
			return nil
		}
		b, _ := json.Marshal(list)
		return b
	}
	var replace any
	if p.Entitlements != nil {
		b, _ := json.Marshal(*p.Entitlements)
		replace = b
	}
	return []any{orNil(p.Surface), orNil(p.Region), orNil(p.State), boolOrNil(p.ProtectVirgin), boolOrNil(p.PaymentBound), orNil(p.DeviceID), replace, jsonOrNil(p.Attrs), listJSON(p.AppendEntitlements)}
}

// testAccountEntitlementsSQL merges the replace list (SQL expression replace) and
// the append list (expression append) onto base — the stored column or a literal —
// and returns the deduplicated, sorted JSON array.
func testAccountEntitlementsSQL(replace, base, appendExpr string) string {
	return `COALESCE((SELECT jsonb_agg(e ORDER BY e) FROM (SELECT DISTINCT jsonb_array_elements_text(COALESCE(` + replace + `, ` + base +
		`) || COALESCE(` + appendExpr + `, '[]'::jsonb)) AS e) AS t), '[]'::jsonb)`
}

// testAccountPatchArgs is the fixed order of TestAccountPatch.args: surface, region,
// state, protect_virgin, payment_bound, device_id, entitlements (replace), attrs,
// append_entitlements.
var testAccountPatchCols = []string{"surface", "region", "state", "protect_virgin", "payment_bound", "device_id", "entitlements", "attrs", "append_entitlements"}

// testAccountSetClauses builds the SET list that applies only the given fields of
// p onto the stored row. incoming names the expression holding a patch value —
// by its offset in testAccountPatchArgs and with its SQL type — so the same list
// serves INSERT … ON CONFLICT DO UPDATE (`$n::type`) and UPDATE … FROM (`v.col`).
// Stored columns are table-qualified: unqualified names are ambiguous there.
func testAccountSetClauses(p TestAccountPatch, incoming func(off int, typ string) string) []string {
	const stored = "task_test_accounts."
	var sets []string
	text := func(col string, off int) string {
		return fmt.Sprintf(`%s = COALESCE(%s, %s%s)`, col, incoming(off, "text"), stored, col)
	}
	boolean := func(col string, off int) string {
		return fmt.Sprintf(`%s = COALESCE(%s, %s%s)`, col, incoming(off, "boolean"), stored, col)
	}
	if p.Surface != nil {
		sets = append(sets, text("surface", 0))
	}
	if p.Region != nil {
		sets = append(sets, text("region", 1))
	}
	if p.State != nil {
		sets = append(sets, text("state", 2))
	}
	if p.ProtectVirgin != nil {
		sets = append(sets, boolean("protect_virgin", 3))
	}
	if p.PaymentBound != nil {
		sets = append(sets, boolean("payment_bound", 4))
	}
	if p.DeviceID != nil {
		sets = append(sets, text("device_id", 5))
	}
	if p.Entitlements != nil || len(p.AppendEntitlements) > 0 {
		sets = append(sets, "entitlements = "+testAccountEntitlementsSQL(incoming(6, "jsonb"), stored+"entitlements", incoming(8, "jsonb")))
	}
	if len(p.Attrs) > 0 {
		sets = append(sets, fmt.Sprintf(`attrs = %sattrs || %s`, stored, incoming(7, "jsonb")))
	}
	return append(sets, "updated_at = NOW()")
}

// testAccountPatchValues is the FROM row of the patch / transition UPDATE: every
// patch parameter gets exactly one typed reference, whether or not the SET list
// uses it (an unreferenced parameter has no type PostgreSQL could infer).
const testAccountPatchValues = ` FROM (SELECT $3::text AS surface, $4::text AS region, $5::text AS state, $6::boolean AS protect_virgin,
$7::boolean AS payment_bound, $8::text AS device_id, $9::jsonb AS entitlements, $10::jsonb AS attrs, $11::jsonb AS append_entitlements) v`

// qualifiedAccountCols is accountCols with every column bound to the target table,
// for RETURNING in a statement whose FROM row shares the column names.
var qualifiedAccountCols = "task_test_accounts." + strings.ReplaceAll(accountCols, ", ", ", task_test_accounts.")

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// updateTestAccount applies a normalized patch to one account of the task.
func updateTestAccount(ctx context.Context, q rowQuerier, taskID, id int64, p TestAccountPatch) (*TestAccount, error) {
	stmt := `UPDATE task_test_accounts SET ` + strings.Join(testAccountSetClauses(p, func(off int, _ string) string { return "v." + testAccountPatchCols[off] }), ", ") +
		testAccountPatchValues + ` WHERE task_test_accounts.task_id=$1 AND task_test_accounts.id=$2 RETURNING ` + qualifiedAccountCols
	a, err := scanTestAccount(q.QueryRowContext(ctx, stmt, append([]any{taskID, id}, p.args()...)...))
	if err == sql.ErrNoRows {
		return nil, ErrTestAccountNotFound
	}
	return a, err
}

func normalizeTestAccountLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return "", errors.New("label 不能为空")
	}
	if _, err := capRunes(label, "label", maxTestAccountLabelLen); err != nil {
		return "", err
	}
	return label, nil
}

// UpsertTestAccount creates the task's account `label` or, when it exists, applies
// only the given fields; the lease is never touched. A new account starts as a
// protected, unbound virgin on surface multi.
func (d *DB) UpsertTestAccount(ctx context.Context, taskID int64, label string, p TestAccountPatch) (*TestAccount, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task id must be positive", ErrTestAccountInvalid)
	}
	label, err := normalizeTestAccountLabel(label)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTestAccountInvalid, err)
	}
	if err := p.normalize(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTestAccountInvalid, err)
	}
	q := `INSERT INTO task_test_accounts (task_id, label, surface, region, state, protect_virgin, payment_bound, device_id, entitlements, attrs)
VALUES ($1, $2, COALESCE($3::text, 'multi'), COALESCE($4::text, ''), COALESCE($5::text, 'virgin'), COALESCE($6::boolean, true), COALESCE($7::boolean, false), COALESCE($8::text, ''), ` +
		testAccountEntitlementsSQL("$9::jsonb", "'[]'::jsonb", "$11::jsonb") + `, COALESCE($10::jsonb, '{}'::jsonb))
ON CONFLICT (task_id, label) DO UPDATE SET ` +
		strings.Join(testAccountSetClauses(p, func(off int, typ string) string { return fmt.Sprintf("$%d::%s", 3+off, typ) }), ", ") + `
RETURNING ` + accountCols
	a, err := scanTestAccount(d.QueryRowContext(ctx, q, append([]any{taskID, label}, p.args()...)...))
	if err != nil {
		if isFKViolation(err) {
			return nil, fmt.Errorf("%w: 任务不存在或已删除", ErrTestAccountInvalid)
		}
		return nil, err
	}
	return a, nil
}

// TestAccountFilter narrows listing and claiming; empty fields are ignored. A
// surface filter also matches `multi` accounts, which work on any client.
type TestAccountFilter struct {
	Label        string
	State        string
	Region       string
	Surface      string
	PaymentBound *bool
}

// clauses validates the filter and returns its ` AND …` fragments with their
// arguments; the first parameter is numbered start.
func (f TestAccountFilter) clauses(start int) (string, []any, error) {
	f.Label, f.Region = strings.TrimSpace(f.Label), strings.TrimSpace(f.Region)
	if f.State != "" && !oneOf(testAccountStates, f.State) {
		return "", nil, fmt.Errorf("%w: state %q 不在白名单 %v 内", ErrTestAccountInvalid, f.State, testAccountStates)
	}
	if f.Surface != "" && !oneOf(testAccountSurfaces, f.Surface) {
		return "", nil, fmt.Errorf("%w: surface %q 不在白名单 %v 内", ErrTestAccountInvalid, f.Surface, testAccountSurfaces)
	}
	var q string
	var args []any
	add := func(fragment string, v any) {
		args = append(args, v)
		q += " AND " + strings.Replace(fragment, "$?", fmt.Sprintf("$%d", start+len(args)-1), 1)
	}
	if f.Label != "" {
		add(`label = $?`, f.Label)
	}
	if f.State != "" {
		add(`state = $?`, f.State)
	}
	if f.Region != "" {
		add(`region = $?`, f.Region)
	}
	if f.Surface != "" {
		add(`surface IN ($?, 'multi')`, f.Surface)
	}
	if f.PaymentBound != nil {
		add(`payment_bound = $?`, *f.PaymentBound)
	}
	return q, args, nil
}

// ListTestAccounts returns the task's accounts matching the filter, by id.
func (d *DB) ListTestAccounts(ctx context.Context, taskID int64, f TestAccountFilter) ([]*TestAccount, error) {
	where, args, err := f.clauses(2)
	if err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `SELECT `+accountCols+` FROM task_test_accounts WHERE task_id=$1`+where+` ORDER BY id`, append([]any{taskID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TestAccount{}
	for rows.Next() {
		a, err := scanTestAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// PatchTestAccount applies only the given fields to one account of the task.
func (d *DB) PatchTestAccount(ctx context.Context, taskID, id int64, p TestAccountPatch) (*TestAccount, error) {
	if p.empty() {
		return nil, fmt.Errorf("%w: 没有可更新的字段", ErrTestAccountInvalid)
	}
	if err := p.normalize(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTestAccountInvalid, err)
	}
	return updateTestAccount(ctx, d, taskID, id, p)
}

// TransitionTestAccount moves an account to a new state (required) and applies the
// other given fields — entitlements, payment_bound, attrs — in one step. It never
// blocks: moving a protected virgin account out of virgin only yields a note for
// the caller ("已将受保护白板号 … 状态从 virgin 更新为 …"); the note is empty
// otherwise.
func (d *DB) TransitionTestAccount(ctx context.Context, taskID, id int64, p TestAccountPatch) (*TestAccount, string, error) {
	if p.State == nil {
		return nil, "", fmt.Errorf("%w: transition 需要提供 state", ErrTestAccountInvalid)
	}
	if err := p.normalize(); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrTestAccountInvalid, err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	cur, err := scanTestAccount(tx.QueryRowContext(ctx, `SELECT `+accountCols+` FROM task_test_accounts WHERE task_id=$1 AND id=$2 FOR UPDATE`, taskID, id))
	if err == sql.ErrNoRows {
		return nil, "", ErrTestAccountNotFound
	}
	if err != nil {
		return nil, "", err
	}
	var note string
	if cur.ProtectVirgin && cur.State == "virgin" && *p.State != "virgin" {
		note = fmt.Sprintf("已将受保护白板号 %s 状态从 virgin 更新为 %s（protect_virgin 仍为 true；若它已不必留给首购/新号态验证，可将其改为 false）", cur.Label, *p.State)
	}
	a, err := updateTestAccount(ctx, tx, taskID, id, p)
	if err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	return a, note, nil
}

// leaseSQL computes a lease deadline from the statement's NOW() plus the `secs`
// (double precision) parameter it names — the DB clock owns every lease comparison.
const leaseSQL = `NOW() + make_interval(0, 0, 0, 0, 0, 0, $%d)`

// ClaimTestAccount leases one free account of the task to holder for ttl and
// returns it; claimed is false when no account matches. A holder that already
// holds a matching account gets that lease renewed instead (idempotent). Free
// means unleased or leased with an expired lease; a candidate is taken with FOR
// UPDATE SKIP LOCKED so concurrent claimers neither block nor collide. Unless the
// caller names a label or asks for virgin accounts, unprotected accounts are
// picked first so the protected white-label ones stay for first-purchase tests.
func (d *DB) ClaimTestAccount(ctx context.Context, taskID int64, f TestAccountFilter, holder string, ttl time.Duration) (acct *TestAccount, claimed bool, err error) {
	holder = strings.TrimSpace(holder)
	if holder == "" {
		return nil, false, fmt.Errorf("%w: holder 不能为空", ErrTestAccountInvalid)
	}
	if taskID <= 0 {
		return nil, false, fmt.Errorf("%w: task id must be positive", ErrTestAccountInvalid)
	}
	if ttl <= 0 {
		ttl = DefaultTestAccountLease
	}
	if ttl > MaxTestAccountLease {
		ttl = MaxTestAccountLease
	}
	// The two selects share the filter but lead with different parameters.
	whereHeld, heldArgs, err := f.clauses(3) // after $1 task, $2 holder
	if err != nil {
		return nil, false, err
	}
	whereFree, freeArgs, err := f.clauses(2) // after $1 task
	if err != nil {
		return nil, false, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	// 1) Renew what this holder already holds. Waiting (not skipping) on its own
	//    concurrent claim keeps the same account instead of leasing a second one.
	cur, err := scanTestAccount(tx.QueryRowContext(ctx, `SELECT `+accountCols+` FROM task_test_accounts WHERE task_id=$1 AND leased_by=$2`+whereHeld+` ORDER BY id LIMIT 1 FOR UPDATE`,
		append([]any{taskID, holder}, heldArgs...)...))
	if err != nil && err != sql.ErrNoRows {
		return nil, false, err
	}
	if err == nil {
		renewed, err := scanTestAccount(tx.QueryRowContext(ctx, `UPDATE task_test_accounts SET lease_until = `+fmt.Sprintf(leaseSQL, 3)+
			`, updated_at = NOW() WHERE task_id=$1 AND id=$2 RETURNING `+accountCols, taskID, cur.ID, ttl.Seconds()))
		if err != nil {
			return nil, false, err
		}
		return renewed, true, tx.Commit()
	}

	// 2) Take the first free candidate nobody else is locking right now.
	preferUnprotected := f.Label == "" && f.State != "virgin"
	args := append(append([]any{taskID}, freeArgs...), preferUnprotected)
	cand, err := scanTestAccount(tx.QueryRowContext(ctx, `SELECT `+accountCols+` FROM task_test_accounts
WHERE task_id=$1 AND (leased_by='' OR lease_until IS NULL OR lease_until <= NOW())`+whereFree+
		fmt.Sprintf(` ORDER BY CASE WHEN $%d THEN protect_virgin ELSE false END, id LIMIT 1 FOR UPDATE SKIP LOCKED`, len(args)), args...))
	if err == sql.ErrNoRows {
		return nil, false, tx.Commit()
	}
	if err != nil {
		return nil, false, err
	}

	// 3) Lease it: an expired lease held by someone else is simply taken over.
	leased, err := scanTestAccount(tx.QueryRowContext(ctx, `UPDATE task_test_accounts SET leased_by=$2, lease_until = `+fmt.Sprintf(leaseSQL, 4)+
		`, updated_at = NOW() WHERE task_id=$1 AND id=$3 RETURNING `+accountCols, taskID, holder, cand.ID, ttl.Seconds()))
	if err != nil {
		return nil, false, err
	}
	return leased, true, tx.Commit()
}

// ReleaseTestAccountsByHolder frees every lease holder owns, whatever the task,
// and returns how many; other holders' leases are untouched. It is the run-end
// counterpart of ClaimTestAccount.
func (d *DB) ReleaseTestAccountsByHolder(ctx context.Context, holder string) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE task_test_accounts SET leased_by='', lease_until=NULL, updated_at=NOW() WHERE leased_by=$1`, holder)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReleaseTestAccount force-frees one account's lease whoever holds it and returns
// the account; ErrTestAccountNotFound when the id is not in the task.
func (d *DB) ReleaseTestAccount(ctx context.Context, taskID, id int64) (*TestAccount, error) {
	a, err := scanTestAccount(d.QueryRowContext(ctx, `UPDATE task_test_accounts SET leased_by='', lease_until=NULL, updated_at=NOW()
WHERE task_id=$1 AND id=$2 RETURNING `+accountCols, taskID, id))
	if err == sql.ErrNoRows {
		return nil, ErrTestAccountNotFound
	}
	return a, err
}

// ReleaseTestAccountByHolder frees one account's lease only while holder still owns
// it, in a single statement: a read-then-release could free a lease that expired
// in between and was taken over by another run. ErrTestAccountNotFound when the id
// is not in the task, ErrTestAccountNotHeld when holder does not own the lease.
func (d *DB) ReleaseTestAccountByHolder(ctx context.Context, taskID, id int64, holder string) (*TestAccount, error) {
	a, err := scanTestAccount(d.QueryRowContext(ctx, `UPDATE task_test_accounts SET leased_by='', lease_until=NULL, updated_at=NOW()
WHERE task_id=$1 AND id=$2 AND leased_by=$3 RETURNING `+accountCols, taskID, id, holder))
	if err != sql.ErrNoRows {
		return a, err
	}
	var exists bool
	if err := d.QueryRowContext(ctx, `SELECT true FROM task_test_accounts WHERE task_id=$1 AND id=$2`, taskID, id).Scan(&exists); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if !exists {
		return nil, ErrTestAccountNotFound
	}
	return nil, fmt.Errorf("%w: 账号已不由 %s 持有", ErrTestAccountNotHeld, holder)
}

// DeleteTestAccount removes one account of the task; false when it does not exist.
func (d *DB) DeleteTestAccount(ctx context.Context, taskID, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM task_test_accounts WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
