package db

// 业务种子（task_business_seeds）：按任务登记各端（web / android / ios / api /
// apk_static / local_db / frida_runtime / other）发现的业务标识——SKU、Offer Token、
// RPC Action、Feature Flag、Entitlement、黑盒枚举槽位、价格点——并计算跨端 / 跨账号态
// 差分。它们面向业务逻辑而非网络资产，所以独立于 assets 表，随任务硬删除级联清空。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrBusinessSeedInvalid marks caller-input problems (bad enum, empty value,
// oversized attrs, unknown task) so handlers answer 400 instead of 500.
var ErrBusinessSeedInvalid = errors.New("invalid business seed")

const (
	// MaxSeedValueLen caps the canonical identifier (runes).
	MaxSeedValueLen = 512
	// MaxSeedAttrsBytes caps the serialized attrs object.
	MaxSeedAttrsBytes = 16 << 10
	// MaxSeedBatchSize caps one upsert (one statement per row, one transaction).
	MaxSeedBatchSize = 50

	// Seed list (REST) paging bound.
	DefaultSeedListLimit = 200
	MaxSeedListLimit     = 1000
	// Seed diff output bound: caps seeds / asymmetric / attr_mismatches.
	DefaultSeedDiffLimit = 50
	MaxSeedDiffLimit     = 200
	// maxSeedDiffObservations caps the observations listed per asymmetric entry.
	maxSeedDiffObservations = 20
)

// seedDiffKeys are the attrs fields compared across surfaces / account states, in
// report order. Numbers are compared by exact decimal value, never as strings.
var seedDiffKeys = []string{"price_cents", "amount_micros", "recurring_cents", "currency", "trial_days", "eligible", "status"}

var seedKinds = []string{"sku", "offer_token", "rpc_action", "feature_flag", "entitlement", "enum_slot", "price_point"}
var seedSurfaces = []string{"web", "android", "ios", "api", "apk_static", "local_db", "frida_runtime", "other"}
var seedStatuses = []string{"observed", "oracle_probed", "eligible", "ineligible", "verified_finding", "rejected"}

// BusinessSeedKinds returns the allowed `kind` values.
func BusinessSeedKinds() []string { return append([]string(nil), seedKinds...) }

// BusinessSeedSurfaces returns the allowed `surface` values.
func BusinessSeedSurfaces() []string { return append([]string(nil), seedSurfaces...) }

// BusinessSeedStatuses returns the allowed `status` values.
func BusinessSeedStatuses() []string { return append([]string(nil), seedStatuses...) }

func oneOf(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// BusinessSeed is one row of task_business_seeds.
type BusinessSeed struct {
	ID         int64           `json:"id"`
	TaskID     int64           `json:"task_id"`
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
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// BusinessSeedInput is one seed to upsert. The empty Status means "not given": a
// new row starts as observed and an existing row keeps its status.
type BusinessSeedInput struct {
	Kind       string
	Value      string
	Surface    string
	AppID      string
	AccountRef string
	SourceRef  string
	Attrs      json.RawMessage
	Status     string
	Note       string
	CreatedBy  string
}

const seedCols = `id, task_id, kind, value, surface, app_id, account_ref, source_ref, attrs, status, note, created_by, created_at, updated_at`

// isFKViolation reports PostgreSQL's foreign_key_violation, which the seed and
// account writes hit when the task row was deleted underneath the caller.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

func scanBusinessSeed(row interface{ Scan(...any) error }) (*BusinessSeed, error) {
	var s BusinessSeed
	var attrs []byte
	if err := row.Scan(&s.ID, &s.TaskID, &s.Kind, &s.Value, &s.Surface, &s.AppID, &s.AccountRef, &s.SourceRef, &attrs, &s.Status, &s.Note, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	s.Attrs = jsonObjectOrEmpty(attrs)
	return &s, nil
}

// jsonObjectOrEmpty turns a scanned jsonb value into non-nil JSON ({} for NULL).
func jsonObjectOrEmpty(b []byte) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(b)
}

// normalizeJSONObject validates that raw is a JSON object (not an array or a
// scalar) within maxBytes and returns it NUL-cleaned for a jsonb column.
func normalizeJSONObject(raw json.RawMessage, maxBytes int) (json.RawMessage, error) {
	raw = json.RawMessage(bytes.TrimSpace(raw))
	if len(raw) == 0 {
		return json.RawMessage(`{}`), nil
	}
	if !json.Valid(raw) || raw[0] != '{' {
		return nil, errors.New("必须是 JSON 对象")
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("超过大小上限 %d 字节", maxBytes)
	}
	return jsonbClean(raw), nil
}

func capRunes(s, field string, max int) (string, error) {
	if utf8.RuneCountInString(s) > max {
		return "", fmt.Errorf("%s 超过 %d 字符", field, max)
	}
	return s, nil
}

// normalize validates and trims one seed for storage.
func (s *BusinessSeedInput) normalize() error {
	s.Kind, s.Surface, s.Value = strings.TrimSpace(s.Kind), strings.TrimSpace(s.Surface), strings.TrimSpace(s.Value)
	s.AppID, s.AccountRef, s.SourceRef = strings.TrimSpace(s.AppID), strings.TrimSpace(s.AccountRef), strings.TrimSpace(s.SourceRef)
	s.Status, s.Note, s.CreatedBy = strings.TrimSpace(s.Status), strings.TrimSpace(s.Note), strings.TrimSpace(s.CreatedBy)
	if !oneOf(seedKinds, s.Kind) {
		return fmt.Errorf("kind %q 不在白名单 %v 内", s.Kind, seedKinds)
	}
	if !oneOf(seedSurfaces, s.Surface) {
		return fmt.Errorf("surface %q 不在白名单 %v 内", s.Surface, seedSurfaces)
	}
	if s.Value == "" {
		return errors.New("value 不能为空")
	}
	if s.Status != "" && !oneOf(seedStatuses, s.Status) {
		return fmt.Errorf("status %q 不在白名单 %v 内", s.Status, seedStatuses)
	}
	var err error
	for _, f := range []struct {
		name, v string
		max     int
	}{
		{"value", s.Value, MaxSeedValueLen}, {"app_id", s.AppID, 256}, {"account_ref", s.AccountRef, 128},
		{"source_ref", s.SourceRef, 512}, {"note", s.Note, 4096}, {"created_by", s.CreatedBy, 128},
	} {
		if _, err = capRunes(f.v, f.name, f.max); err != nil {
			return err
		}
	}
	s.Attrs, err = normalizeJSONObject(s.Attrs, MaxSeedAttrsBytes)
	return err
}

// UpsertBusinessSeeds inserts or merges a batch of seeds atomically and returns
// the row ids in input order. On a unique-key conflict the stored attrs are merged
// with the incoming object (incoming keys win, existing keys are kept) and every
// non-empty incoming source_ref / status / note / created_by replaces the stored
// value. A seed that carries no status leaves the stored one untouched.
func (d *DB) UpsertBusinessSeeds(ctx context.Context, taskID int64, seeds []BusinessSeedInput) ([]int64, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task id must be positive", ErrBusinessSeedInvalid)
	}
	if len(seeds) == 0 {
		return nil, fmt.Errorf("%w: 至少需要 1 条种子", ErrBusinessSeedInvalid)
	}
	if len(seeds) > MaxSeedBatchSize {
		return nil, fmt.Errorf("%w: 单次最多 %d 条种子", ErrBusinessSeedInvalid, MaxSeedBatchSize)
	}
	for i := range seeds {
		if err := seeds[i].normalize(); err != nil {
			return nil, fmt.Errorf("%w: 第 %d 条: %v", ErrBusinessSeedInvalid, i+1, err)
		}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	const upsert = `INSERT INTO task_business_seeds
	(task_id, kind, value, surface, app_id, account_ref, source_ref, attrs, status, note, created_by)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE(NULLIF($9, ''), 'observed'), $10, $11)
	ON CONFLICT (task_id, kind, value, surface, app_id, account_ref) DO UPDATE SET
	       attrs      = task_business_seeds.attrs || EXCLUDED.attrs,
	       source_ref = COALESCE(NULLIF(EXCLUDED.source_ref, ''), task_business_seeds.source_ref),
	       status     = CASE WHEN $9 = '' THEN task_business_seeds.status ELSE EXCLUDED.status END,
	       note       = COALESCE(NULLIF(EXCLUDED.note, ''), task_business_seeds.note),
	       created_by = COALESCE(NULLIF(EXCLUDED.created_by, ''), task_business_seeds.created_by),
	       updated_at = NOW()
	RETURNING id`
	ids := make([]int64, len(seeds))
	for i, s := range seeds {
		err := tx.QueryRowContext(ctx, upsert, taskID, s.Kind, s.Value, s.Surface, s.AppID, s.AccountRef, s.SourceRef, s.Attrs, s.Status, s.Note, s.CreatedBy).Scan(&ids[i])
		if err != nil {
			if isFKViolation(err) {
				return nil, fmt.Errorf("%w: 任务不存在或已删除", ErrBusinessSeedInvalid)
			}
			return nil, fmt.Errorf("upsert business seed %d: %w", i+1, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// BusinessSeedFilter narrows ListBusinessSeeds; empty fields are ignored.
type BusinessSeedFilter struct {
	Kind       string
	Surface    string
	Status     string
	AccountRef string
	Limit      int // 0 → DefaultSeedListLimit; above MaxSeedListLimit is capped
}

func (d *DB) listBusinessSeeds(ctx context.Context, taskID int64, f BusinessSeedFilter, limit int, order string) ([]*BusinessSeed, error) {
	for _, e := range []struct {
		field, v string
		allowed  []string
	}{
		{"kind", f.Kind, seedKinds}, {"surface", f.Surface, seedSurfaces}, {"status", f.Status, seedStatuses},
	} {
		if e.v != "" && !oneOf(e.allowed, e.v) {
			return nil, fmt.Errorf("%w: %s %q 不在白名单内", ErrBusinessSeedInvalid, e.field, e.v)
		}
	}
	q := `SELECT ` + seedCols + ` FROM task_business_seeds WHERE task_id=$1`
	args := []any{taskID}
	if f.Kind != "" {
		args = append(args, f.Kind)
		q += fmt.Sprintf(` AND kind=$%d`, len(args))
	}
	if f.Surface != "" {
		args = append(args, f.Surface)
		q += fmt.Sprintf(` AND surface=$%d`, len(args))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		q += fmt.Sprintf(` AND status=$%d`, len(args))
	}
	if f.AccountRef != "" {
		args = append(args, f.AccountRef)
		q += fmt.Sprintf(` AND account_ref=$%d`, len(args))
	}
	q += ` ORDER BY ` + order
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(args))
	}
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*BusinessSeed{}
	for rows.Next() {
		s, err := scanBusinessSeed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListBusinessSeeds returns the task's seeds matching the filter, grouped by
// (kind, value, surface, account_ref).
func (d *DB) ListBusinessSeeds(ctx context.Context, taskID int64, f BusinessSeedFilter) ([]*BusinessSeed, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultSeedListLimit
	}
	if limit > MaxSeedListLimit {
		limit = MaxSeedListLimit
	}
	return d.listBusinessSeeds(ctx, taskID, f, limit, `kind, value, surface, account_ref, id`)
}

// DeleteBusinessSeed removes one seed of the task; false when it does not exist.
func (d *DB) DeleteBusinessSeed(ctx context.Context, taskID, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM task_business_seeds WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SeedDiffOpts narrows DiffBusinessSeeds. Kind filters the aggregated rows (and so
// the whole diff); Surface only narrows the raw `seeds` list — the diff itself must
// see every surface to compare them. Limit caps seeds / asymmetric / attr_mismatches.
type SeedDiffOpts struct {
	Kind    string
	Surface string
	Limit   int // 0 → DefaultSeedDiffLimit; above MaxSeedDiffLimit is capped
}

// SeedDiff is the cross-surface / cross-account comparison of a task's seeds,
// aggregated by (kind, value).
type SeedDiff struct {
	TaskID         int64              `json:"task_id"`
	ActiveSurfaces []string           `json:"active_surfaces"`
	Asymmetric     []SeedAsymmetry    `json:"asymmetric"`
	AttrMismatches []SeedAttrMismatch `json:"attr_mismatches"`
	Summary        SeedDiffSummary    `json:"summary"`
	Seeds          []*BusinessSeed    `json:"seeds"`
}

// SeedDiffSummary counts the aggregated rows. *_total are the pre-truncation sizes
// of the lists above, so a caller can tell when the limit cut something.
type SeedDiffSummary struct {
	TotalRows         int            `json:"total_rows"`
	UniqueKeys        int            `json:"unique_keys"`
	ByKind            map[string]int `json:"by_kind"`
	BySurface         map[string]int `json:"by_surface"`
	AsymmetricTotal   int            `json:"asymmetric_total"`
	AttrMismatchTotal int            `json:"attr_mismatch_total"`
}

// SeedObservation is one row of a (kind, value) group as the diff reports it:
// where it was seen and the diff-relevant attrs it carries.
type SeedObservation struct {
	Surface    string         `json:"surface"`
	AccountRef string         `json:"account_ref"`
	AppID      string         `json:"app_id"`
	Status     string         `json:"status"`
	Attrs      map[string]any `json:"attrs,omitempty"`
}

// SeedAsymmetry is a (kind, value) seen on some of the task's surfaces but not all.
type SeedAsymmetry struct {
	Kind            string            `json:"kind"`
	Value           string            `json:"value"`
	Surfaces        []string          `json:"surfaces"`
	MissingSurfaces []string          `json:"missing_surfaces"`
	Observations    []SeedObservation `json:"observations"`
}

// SeedAttrMismatch is a (kind, value) whose structured attrs disagree between
// observations; each observation carries the disagreeing keys' values.
type SeedAttrMismatch struct {
	Kind         string            `json:"kind"`
	Value        string            `json:"value"`
	DiffKeys     []string          `json:"diff_keys"`
	Observations []SeedObservation `json:"observations"`
}

// DiffBusinessSeeds aggregates a task's seeds by (kind, value) and reports:
// active_surfaces (every surface the task has seeds on), asymmetric entries
// (present on some surfaces but missing on others, most missing first),
// attr_mismatches (seedDiffKeys that differ between observations of one key) and a
// summary. Output lists are capped at opts.Limit.
func (d *DB) DiffBusinessSeeds(ctx context.Context, taskID int64, opts SeedDiffOpts) (*SeedDiff, error) {
	if opts.Kind != "" && !oneOf(seedKinds, opts.Kind) {
		return nil, fmt.Errorf("%w: kind %q 不在白名单内", ErrBusinessSeedInvalid, opts.Kind)
	}
	if opts.Surface != "" && !oneOf(seedSurfaces, opts.Surface) {
		return nil, fmt.Errorf("%w: surface %q 不在白名单内", ErrBusinessSeedInvalid, opts.Surface)
	}
	if opts.Limit < 0 {
		return nil, fmt.Errorf("%w: limit 不能为负数", ErrBusinessSeedInvalid)
	}
	limit := opts.Limit
	if limit == 0 {
		limit = DefaultSeedDiffLimit
	}
	if limit > MaxSeedDiffLimit {
		limit = MaxSeedDiffLimit
	}
	rows, err := d.listBusinessSeeds(ctx, taskID, BusinessSeedFilter{Kind: opts.Kind}, 0, `kind, value, surface, account_ref, app_id, id`)
	if err != nil {
		return nil, err
	}
	return computeSeedDiff(taskID, rows, opts.Surface, limit), nil
}

func computeSeedDiff(taskID int64, rows []*BusinessSeed, surface string, limit int) *SeedDiff {
	diff := &SeedDiff{
		TaskID:         taskID,
		ActiveSurfaces: []string{},
		Asymmetric:     []SeedAsymmetry{},
		AttrMismatches: []SeedAttrMismatch{},
		Summary: SeedDiffSummary{
			TotalRows: len(rows),
			ByKind:    map[string]int{},
			BySurface: map[string]int{},
		},
		Seeds: []*BusinessSeed{},
	}
	groups := map[string][]*BusinessSeed{}
	surfaceSet := map[string]bool{}
	for _, r := range rows {
		diff.Summary.ByKind[r.Kind]++
		diff.Summary.BySurface[r.Surface]++
		surfaceSet[r.Surface] = true
		k := r.Kind + "\x00" + r.Value
		groups[k] = append(groups[k], r)
	}
	diff.ActiveSurfaces = sortedKeys(surfaceSet)
	diff.Summary.UniqueKeys = len(groups)

	for _, k := range sortedKeys(groups) {
		obs := groups[k]
		kind, value := obs[0].Kind, obs[0].Value
		seen := map[string]bool{}
		for _, r := range obs {
			seen[r.Surface] = true
		}
		surfaces := sortedKeys(seen)
		var missing []string
		for _, s := range diff.ActiveSurfaces {
			if !seen[s] {
				missing = append(missing, s)
			}
		}
		if len(diff.ActiveSurfaces) > 1 && len(missing) > 0 {
			diff.Asymmetric = append(diff.Asymmetric, SeedAsymmetry{
				Kind: kind, Value: value, Surfaces: surfaces, MissingSurfaces: missing,
				Observations: seedObservations(obs, seedDiffKeys, maxSeedDiffObservations),
			})
		}
		if m := seedAttrMismatch(kind, value, obs); m != nil {
			diff.AttrMismatches = append(diff.AttrMismatches, *m)
		}
	}
	// Most missing surfaces first; key breaks ties so the order is stable.
	sort.SliceStable(diff.Asymmetric, func(i, j int) bool {
		a, b := diff.Asymmetric[i], diff.Asymmetric[j]
		if len(a.MissingSurfaces) != len(b.MissingSurfaces) {
			return len(a.MissingSurfaces) > len(b.MissingSurfaces)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Value < b.Value
	})
	diff.Summary.AsymmetricTotal = len(diff.Asymmetric)
	diff.Summary.AttrMismatchTotal = len(diff.AttrMismatches)
	diff.Asymmetric = capSlice(diff.Asymmetric, limit)
	diff.AttrMismatches = capSlice(diff.AttrMismatches, limit)

	// Raw rows: most recently updated first.
	sorted := append([]*BusinessSeed(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if !sorted[i].UpdatedAt.Equal(sorted[j].UpdatedAt) {
			return sorted[i].UpdatedAt.After(sorted[j].UpdatedAt)
		}
		return sorted[i].ID > sorted[j].ID
	})
	for _, r := range sorted {
		if len(diff.Seeds) == limit {
			break
		}
		if surface == "" || r.Surface == surface {
			diff.Seeds = append(diff.Seeds, r)
		}
	}
	return diff
}

func sortedKeys[M ~map[string]V, V any](m M) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capSlice[T any](s []T, limit int) []T {
	if len(s) > limit {
		return s[:limit]
	}
	return s
}

func seedObservations(obs []*BusinessSeed, keys []string, max int) []SeedObservation {
	attrs := make([]map[string]any, len(obs))
	for i, r := range obs {
		attrs[i] = decodeSeedAttrs(r.Attrs)
	}
	out := make([]SeedObservation, 0, min(len(obs), max))
	for i, r := range obs {
		if i == max {
			break
		}
		vals := map[string]any{}
		for _, k := range keys {
			if v, ok := attrs[i][k]; ok {
				vals[k] = v
			}
		}
		out = append(out, SeedObservation{Surface: r.Surface, AccountRef: r.AccountRef, AppID: r.AppID, Status: r.Status, Attrs: vals})
	}
	return out
}

// seedAttrMismatch compares seedDiffKeys across the observations of one
// (kind, value); a key present on fewer than two observations is not comparable and
// never counts. `status` is checked twice over: as an attrs field and as the seed's
// own top-level status column (eligible vs ineligible, say), so either disagreeing
// reports `status` once. nil when nothing disagrees.
func seedAttrMismatch(kind, value string, obs []*BusinessSeed) *SeedAttrMismatch {
	attrs := make([]map[string]any, len(obs))
	topStatuses := map[string]bool{}
	for i, r := range obs {
		attrs[i] = decodeSeedAttrs(r.Attrs)
		topStatuses[r.Status] = true
	}
	topStatusDiffers := len(obs) >= 2 && len(topStatuses) > 1
	var diffKeys []string
	for _, k := range seedDiffKeys {
		seen := map[string]bool{}
		present := 0
		for _, m := range attrs {
			if v, ok := m[k]; ok {
				present++
				seen[seedAttrCanon(v)] = true
			}
		}
		if (present >= 2 && len(seen) > 1) || (k == "status" && topStatusDiffers) {
			diffKeys = append(diffKeys, k)
		}
	}
	if len(diffKeys) == 0 {
		return nil
	}
	out := &SeedAttrMismatch{Kind: kind, Value: value, DiffKeys: diffKeys, Observations: []SeedObservation{}}
	for i, r := range obs {
		vals := map[string]any{}
		for _, k := range diffKeys {
			if v, ok := attrs[i][k]; ok {
				vals[k] = v
			}
		}
		// A top-level status disagreement involves every observation, even the
		// ones whose attrs carry none of the differing keys.
		if len(vals) == 0 && !topStatusDiffers {
			continue
		}
		out.Observations = append(out.Observations, SeedObservation{Surface: r.Surface, AccountRef: r.AccountRef, AppID: r.AppID, Status: r.Status, Attrs: vals})
	}
	return out
}

// decodeSeedAttrs parses a stored attrs object, keeping numbers as json.Number so
// the report reproduces them exactly. Invalid JSON yields an empty map.
func decodeSeedAttrs(raw json.RawMessage) map[string]any {
	m := map[string]any{}
	if len(raw) == 0 {
		return m
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return map[string]any{}
	}
	return m
}

// seedDecimalRe matches plain decimal literals (optionally signed, with a
// fraction or exponent) — the strings seedAttrCanon reads as numbers.
var seedDecimalRe = regexp.MustCompile(`^[+-]?\d+(\.\d+)?([eE][+-]?\d+)?$`)

// seedAttrCanon reduces an attr value to a comparable token. JSON numbers and
// decimal strings compare by exact rational value (0 == 0.0, 0 != 9900, 9900 ==
// 9900.00) — never as text, where "0" would merely be a substring of "9900".
func seedAttrCanon(v any) string {
	switch x := v.(type) {
	case json.Number:
		if r, ok := new(big.Rat).SetString(x.String()); ok {
			return "n:" + r.RatString()
		}
		return "s:" + x.String()
	case string:
		if seedDecimalRe.MatchString(x) {
			if r, ok := new(big.Rat).SetString(x); ok {
				return "n:" + r.RatString()
			}
		}
		return "s:" + x
	case bool:
		return fmt.Sprintf("b:%t", x)
	case nil:
		return "null"
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}
