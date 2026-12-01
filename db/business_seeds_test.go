package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// openSeedTestDB opens the configured PostgreSQL (skips without one) with the
// schema applied.
func openSeedTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// seedTestTask creates a task row the seed / account rows can hang off; deleting
// it exercises the ON DELETE CASCADE.
func seedTestTask(t *testing.T, d *DB) *Task {
	t.Helper()
	task, err := d.CreateTask("seed pool", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

// assertAttrs fails unless raw is an object with exactly the given key/value
// pairs, each value compared as JSON text (jsonb orders keys its own way).
func assertAttrs(t *testing.T, raw json.RawMessage, want map[string]string) {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("attrs %s: %v", raw, err)
	}
	if len(m) != len(want) {
		t.Fatalf("attrs = %s, want exactly %v", raw, want)
	}
	for k, v := range want {
		if got := string(m[k]); got != v {
			t.Fatalf("attrs %s: %s = %s, want %s", raw, k, got, v)
		}
	}
}

func TestBusinessSeedUpsertMergesAttrsAndKeepsExistingFields(t *testing.T) {
	d := openSeedTestDB(t)
	task := seedTestTask(t, d)
	ctx := context.Background()
	const sku = "storefront.example.test/sku/premium"

	ids, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		{Kind: "sku", Value: " " + sku + " ", Surface: "web", Attrs: json.RawMessage(`{"price_cents":9900,"currency":"USD"}`), SourceRef: "traffic:12", Status: "observed", Note: "first", CreatedBy: "worker"},
		{Kind: "feature_flag", Value: "early_checkout", Surface: "android", AppID: "com.example.store"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] {
		t.Fatalf("ids = %v", ids)
	}

	// Re-upserting the same keys keeps the rows (same ids), merges attrs (the
	// stored keys survive), and replaces only the fields that were given.
	ids2, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		{Kind: "sku", Value: sku, Surface: "web", Attrs: json.RawMessage(`{"trial_days":30}`), Status: "eligible", Note: "second"},
		{Kind: "feature_flag", Value: "early_checkout", Surface: "android", AppID: "com.example.store"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids2) != 2 || ids2[0] != ids[0] || ids2[1] != ids[1] {
		t.Fatalf("second upsert ids = %v, want the stored rows %v", ids2, ids)
	}
	rows, err := d.ListBusinessSeeds(ctx, task.ID, BusinessSeedFilter{})
	if err != nil || len(rows) != 2 {
		t.Fatalf("list: %v %v", rows, err)
	}
	var got, flag *BusinessSeed
	for _, r := range rows {
		switch r.Kind {
		case "sku":
			got = r
		case "feature_flag":
			flag = r
		}
	}
	if got == nil || flag == nil {
		t.Fatalf("rows = %+v", rows)
	}
	if got.Value != sku || got.SourceRef != "traffic:12" || got.Status != "eligible" || got.Note != "second" || got.CreatedBy != "worker" {
		t.Fatalf("sku row after merge = %+v", got)
	}
	assertAttrs(t, got.Attrs, map[string]string{"price_cents": "9900", "currency": `"USD"`, "trial_days": "30"})
	if flag.Value != "early_checkout" || flag.Status != "observed" || string(flag.Attrs) != "{}" {
		t.Fatalf("feature_flag row = %+v attrs=%s", flag, flag.Attrs)
	}

	// An omitted status never regresses a stored one; incoming attrs win over
	// stored keys with the same name.
	if _, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		{Kind: "sku", Value: sku, Surface: "web", Attrs: json.RawMessage(`{"currency":"EUR"}`)},
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.ListBusinessSeeds(ctx, task.ID, BusinessSeedFilter{Kind: "sku", Status: "eligible"})
	if len(rows) != 1 || rows[0].Status != "eligible" {
		t.Fatalf("status regressed or filter ignored: %+v", rows)
	}
	assertAttrs(t, rows[0].Attrs, map[string]string{"price_cents": "9900", "currency": `"EUR"`, "trial_days": "30"})
	// The same identifier on another surface is a different row (unique key).
	more, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		{Kind: "sku", Value: sku, Surface: "android", AppID: "com.example.store", AccountRef: "us-virgin-01"},
	})
	if err != nil || len(more) != 1 || more[0] == ids[0] {
		t.Fatalf("android row ids = %v err=%v", more, err)
	}
}

func TestBusinessSeedUpsertRejectsInvalidInputAtomically(t *testing.T) {
	d := openSeedTestDB(t)
	task := seedTestTask(t, d)
	ctx := context.Background()
	valid := BusinessSeedInput{Kind: "sku", Value: "sku.ok", Surface: "web"}
	for name, seeds := range map[string][]BusinessSeedInput{
		"empty batch":      {},
		"blank value":      {{Kind: "sku", Value: "   ", Surface: "web"}},
		"unknown kind":     {{Kind: "coupon", Value: "x", Surface: "web"}},
		"unknown surface":  {{Kind: "sku", Value: "x", Surface: "tv"}},
		"unknown status":   {{Kind: "sku", Value: "x", Surface: "web", Status: "confirmed"}},
		"attrs array":      {{Kind: "sku", Value: "x", Surface: "web", Attrs: json.RawMessage(`[1]`)}},
		"attrs scalar":     {{Kind: "sku", Value: "x", Surface: "web", Attrs: json.RawMessage(`"9900"`)}},
		"attrs not json":   {{Kind: "sku", Value: "x", Surface: "web", Attrs: json.RawMessage(`{9900}`)}},
		"attrs oversized":  {{Kind: "sku", Value: "x", Surface: "web", Attrs: json.RawMessage(`{"note":"` + strings.Repeat("a", MaxSeedAttrsBytes) + `"}`)}},
		"value too long":   {{Kind: "sku", Value: strings.Repeat("v", MaxSeedValueLen+1), Surface: "web"}},
		"batch too large":  make([]BusinessSeedInput, MaxSeedBatchSize+1),
		"one bad in batch": {valid, {Kind: "sku", Value: "", Surface: "web"}},
	} {
		if name == "batch too large" {
			for i := range seeds {
				seeds[i] = valid
			}
		}
		_, err := d.UpsertBusinessSeeds(ctx, task.ID, seeds)
		if !errors.Is(err, ErrBusinessSeedInvalid) {
			t.Errorf("%s: err = %v, want ErrBusinessSeedInvalid", name, err)
		}
	}
	if _, err := d.UpsertBusinessSeeds(ctx, 0, []BusinessSeedInput{valid}); !errors.Is(err, ErrBusinessSeedInvalid) {
		t.Errorf("task id 0: err = %v", err)
	}
	// A task row that does not exist fails on the foreign key, not with a 500.
	if _, err := d.UpsertBusinessSeeds(ctx, 1<<40, []BusinessSeedInput{valid}); !errors.Is(err, ErrBusinessSeedInvalid) {
		t.Errorf("unknown task: err = %v, want ErrBusinessSeedInvalid", err)
	}
	// None of the rejected batches wrote anything — not even their valid rows.
	if rows, err := d.ListBusinessSeeds(ctx, task.ID, BusinessSeedFilter{}); err != nil || len(rows) != 0 {
		t.Fatalf("rejected batches left rows: %v %v", rows, err)
	}
	for name, f := range map[string]BusinessSeedFilter{
		"bad kind":    {Kind: "coupon"},
		"bad surface": {Surface: "tv"},
		"bad status":  {Status: "confirmed"},
	} {
		if _, err := d.ListBusinessSeeds(ctx, task.ID, f); !errors.Is(err, ErrBusinessSeedInvalid) {
			t.Errorf("list %s: err = %v", name, err)
		}
	}
}

func TestBusinessSeedDiffSurfacesAndAttrs(t *testing.T) {
	d := openSeedTestDB(t)
	task := seedTestTask(t, d)
	ctx := context.Background()
	const premium = "storefront.example.test/sku/premium"
	_, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		// Same SKU: web and api agree (9900 == 9900.0), android is free and ineligible.
		{Kind: "sku", Value: premium, Surface: "web", Attrs: json.RawMessage(`{"price_cents":9900,"currency":"USD","eligible":true}`)},
		{Kind: "sku", Value: premium, Surface: "api", Attrs: json.RawMessage(`{"price_cents":9900.0,"currency":"USD","eligible":true}`)},
		{Kind: "sku", Value: premium, Surface: "android", AppID: "com.example.store", AccountRef: "us-virgin-01", Attrs: json.RawMessage(`{"price_cents":0,"currency":"USD","eligible":false}`)},
		// Web-only offer: asymmetric.
		{Kind: "offer_token", Value: "tier.promo.1month_trial", Surface: "web", Attrs: json.RawMessage(`{"trial_days":30}`)},
		// Everywhere: symmetric, no attr differences (0 == 0.0).
		{Kind: "rpc_action", Value: "GetCoupons", Surface: "web"},
		{Kind: "rpc_action", Value: "GetCoupons", Surface: "android"},
		{Kind: "rpc_action", Value: "GetCoupons", Surface: "api"},
		{Kind: "price_point", Value: "tier.gold", Surface: "web", Attrs: json.RawMessage(`{"price_cents":0}`)},
		{Kind: "price_point", Value: "tier.gold", Surface: "api", Attrs: json.RawMessage(`{"price_cents":0.0}`)},
		// Same account, two surfaces, structured status differs.
		{Kind: "feature_flag", Value: "dark_mode", Surface: "web", AccountRef: "us-virgin-02", Attrs: json.RawMessage(`{"status":"on","region":"us"}`)},
		{Kind: "feature_flag", Value: "dark_mode", Surface: "android", AccountRef: "us-virgin-02", Attrs: json.RawMessage(`{"status":"off"}`)},
		// Same value on two accounts differs by price (cross-account).
		{Kind: "sku", Value: "storefront.example.test/sku/gift", Surface: "web", AccountRef: "us-virgin-01", Attrs: json.RawMessage(`{"price_cents":500}`)},
		{Kind: "sku", Value: "storefront.example.test/sku/gift", Surface: "web", AccountRef: "us-virgin-02", Attrs: json.RawMessage(`{"price_cents":250}`)},
	})
	if err != nil {
		t.Fatal(err)
	}

	diff, err := d.DiffBusinessSeeds(ctx, task.ID, SeedDiffOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(diff.ActiveSurfaces, ","), "android,api,web"; got != want {
		t.Fatalf("active_surfaces = %q, want %q", got, want)
	}
	if diff.Summary.TotalRows != 13 || diff.Summary.UniqueKeys != 6 {
		t.Fatalf("summary = %+v", diff.Summary)
	}
	if diff.Summary.ByKind["sku"] != 5 || diff.Summary.ByKind["rpc_action"] != 3 || diff.Summary.BySurface["web"] != 7 || diff.Summary.BySurface["android"] != 3 || diff.Summary.BySurface["api"] != 3 {
		t.Fatalf("summary counts = %+v", diff.Summary)
	}

	// Asymmetric: most missing surfaces first.
	if len(diff.Asymmetric) != 4 || diff.Summary.AsymmetricTotal != 4 {
		t.Fatalf("asymmetric = %+v (total %d)", diff.Asymmetric, diff.Summary.AsymmetricTotal)
	}
	offer := diff.Asymmetric[0]
	if offer.Kind != "offer_token" || strings.Join(offer.MissingSurfaces, ",") != "android,api" || strings.Join(offer.Surfaces, ",") != "web" {
		t.Fatalf("first asymmetric = %+v, want the web-only offer", offer)
	}
	if len(offer.Observations) != 1 || offer.Observations[0].Surface != "web" || string(offer.Observations[0].Attrs["trial_days"].(json.Number)) != "30" {
		t.Fatalf("offer observations = %+v", offer.Observations)
	}
	// gift is web-only even with two account rows: still missing android and api.
	// premium and rpc_action are on all three surfaces: never asymmetric.
	var values []string
	for _, a := range diff.Asymmetric {
		if a.Value == premium || a.Kind == "rpc_action" {
			t.Fatalf("%s must not be asymmetric: %+v", a.Value, a)
		}
		values = append(values, a.Value)
	}
	if want := []string{"tier.promo.1month_trial", "storefront.example.test/sku/gift", "dark_mode", "tier.gold"}; strings.Join(values, "|") != strings.Join(want, "|") {
		t.Fatalf("asymmetric order = %v, want %v", values, want)
	}

	// Attr mismatches: premium (price + eligibility), dark_mode (status attr), gift (price).
	keys := map[string][]string{}
	obs := map[string][]SeedObservation{}
	for _, m := range diff.AttrMismatches {
		keys[m.Value] = m.DiffKeys
		obs[m.Value] = m.Observations
	}
	if diff.Summary.AttrMismatchTotal != 3 || len(keys) != 3 {
		t.Fatalf("attr_mismatches = %+v", diff.AttrMismatches)
	}
	if strings.Join(keys[premium], ",") != "price_cents,eligible" {
		t.Fatalf("premium diff_keys = %v", keys[premium])
	}
	// 9900 (web) and 9900.0 (api) agree, so only the android observation is off;
	// the values are reported exactly as stored.
	if len(obs[premium]) != 3 {
		t.Fatalf("premium observations = %+v", obs[premium])
	}
	for _, o := range obs[premium] {
		switch o.Surface {
		case "web":
			if string(o.Attrs["price_cents"].(json.Number)) != "9900" || o.Attrs["eligible"] != true {
				t.Fatalf("web observation = %+v", o)
			}
		case "api":
			if string(o.Attrs["price_cents"].(json.Number)) != "9900.0" {
				t.Fatalf("api observation = %+v", o)
			}
		case "android":
			if string(o.Attrs["price_cents"].(json.Number)) != "0" || o.Attrs["eligible"] != false || o.AccountRef != "us-virgin-01" {
				t.Fatalf("android observation = %+v", o)
			}
		}
		if _, ok := o.Attrs["currency"]; ok {
			t.Fatalf("agreeing key currency reported: %+v", o)
		}
	}
	if strings.Join(keys["dark_mode"], ",") != "status" {
		t.Fatalf("dark_mode diff_keys = %v", keys["dark_mode"])
	}
	if keys["tier.gold"] != nil {
		t.Fatalf("0 vs 0.0 reported as a mismatch: %v", keys["tier.gold"])
	}
	if len(obs["storefront.example.test/sku/gift"]) != 2 || obs["storefront.example.test/sku/gift"][0].AccountRef != "us-virgin-01" {
		t.Fatalf("gift observations = %+v", obs["storefront.example.test/sku/gift"])
	}

	// The raw list is capped, newest first, and can be narrowed by surface.
	diff, err = d.DiffBusinessSeeds(ctx, task.ID, SeedDiffOpts{Surface: "android", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Seeds) != 2 || diff.Summary.TotalRows != 13 {
		t.Fatalf("surface/limit diff = %d seeds, summary %+v", len(diff.Seeds), diff.Summary)
	}
	for _, s := range diff.Seeds {
		if s.Surface != "android" {
			t.Fatalf("surface filter leaked %s", s.Surface)
		}
	}
	// Kind filter aggregates only that kind, so the web-only offer is alone.
	diff, err = d.DiffBusinessSeeds(ctx, task.ID, SeedDiffOpts{Kind: "offer_token"})
	if err != nil || len(diff.Asymmetric) != 0 || strings.Join(diff.ActiveSurfaces, ",") != "web" || diff.Summary.TotalRows != 1 {
		t.Fatalf("kind diff = %+v err=%v", diff, err)
	}
	for name, opts := range map[string]SeedDiffOpts{"bad kind": {Kind: "coupon"}, "bad surface": {Surface: "tv"}, "negative limit": {Limit: -1}} {
		if _, err := d.DiffBusinessSeeds(ctx, task.ID, opts); !errors.Is(err, ErrBusinessSeedInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestBusinessSeedListDeleteAndTaskCascade(t *testing.T) {
	d := openSeedTestDB(t)
	task := seedTestTask(t, d)
	ctx := context.Background()
	ids, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		{Kind: "sku", Value: "storefront.example.test/sku/a", Surface: "web", Status: "verified_finding", AccountRef: "us-virgin-01"},
		{Kind: "sku", Value: "storefront.example.test/sku/b", Surface: "api"},
		{Kind: "enum_slot", Value: "ear[8][2]=5", Surface: "frida_runtime", SourceRef: "frida:com.example.store.PriceOracle.m"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListBusinessSeeds(ctx, task.ID, BusinessSeedFilter{AccountRef: "us-virgin-01"})
	if err != nil || len(rows) != 1 || rows[0].ID != ids[0] || rows[0].Status != "verified_finding" {
		t.Fatalf("account_ref filter: %+v %v", rows, err)
	}
	if rows, err = d.ListBusinessSeeds(ctx, task.ID, BusinessSeedFilter{Surface: "frida_runtime"}); err != nil || len(rows) != 1 || rows[0].SourceRef != "frida:com.example.store.PriceOracle.m" {
		t.Fatalf("surface filter: %+v %v", rows, err)
	}
	if ok, err := d.DeleteBusinessSeed(ctx, task.ID, ids[1]); err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if ok, err := d.DeleteBusinessSeed(ctx, task.ID, ids[1]); err != nil || ok {
		t.Fatalf("delete twice: %v %v", ok, err)
	}
	// Another task's id cannot delete this task's seed.
	other := seedTestTask(t, d)
	if ok, _ := d.DeleteBusinessSeed(ctx, other.ID, ids[0]); ok {
		t.Fatal("deleted a seed through another task id")
	}
	if rows, _ = d.ListBusinessSeeds(ctx, task.ID, BusinessSeedFilter{}); len(rows) != 2 {
		t.Fatalf("rows after delete = %d", len(rows))
	}
	// Hard-deleting the task cascades to its seeds.
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_business_seeds WHERE task_id=$1`, task.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("seeds survived task deletion: n=%d err=%v", n, err)
	}
}

// The seed's own status column counts as a `status` difference even when attrs
// carry nothing: one worker marked an offer eligible on android, another found it
// ineligible on web.
func TestBusinessSeedDiffTopLevelStatusMismatch(t *testing.T) {
	d := openSeedTestDB(t)
	task := seedTestTask(t, d)
	ctx := context.Background()
	_, err := d.UpsertBusinessSeeds(ctx, task.ID, []BusinessSeedInput{
		{Kind: "offer_token", Value: "tier.promo.1month_trial", Surface: "web", Status: "ineligible"},
		{Kind: "offer_token", Value: "tier.promo.1month_trial", Surface: "android", AppID: "com.example.store", Status: "eligible"},
		// attrs.status disagrees while the top-level status agrees.
		{Kind: "sku", Value: "storefront.example.test/sku/gift", Surface: "web", Attrs: json.RawMessage(`{"status":"active"}`), Status: "verified_finding"},
		{Kind: "sku", Value: "storefront.example.test/sku/gift", Surface: "api", Attrs: json.RawMessage(`{"status":"cancelled"}`), Status: "verified_finding"},
		// attrs.status agrees while the top-level status disagrees: still one entry.
		{Kind: "entitlement", Value: "ent.plus", Surface: "web", Attrs: json.RawMessage(`{"status":"active"}`), Status: "eligible"},
		{Kind: "entitlement", Value: "ent.plus", Surface: "api", Attrs: json.RawMessage(`{"status":"active"}`), Status: "ineligible"},
		// Everything agrees (100 == 100.0): never reported.
		{Kind: "price_point", Value: "tier.gold", Surface: "web", Attrs: json.RawMessage(`{"price_cents":100}`)},
		{Kind: "price_point", Value: "tier.gold", Surface: "api", Attrs: json.RawMessage(`{"price_cents":100.0}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	diff, err := d.DiffBusinessSeeds(ctx, task.ID, SeedDiffOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if diff.Summary.AttrMismatchTotal != 3 || len(diff.AttrMismatches) != 3 {
		t.Fatalf("attr_mismatches = %+v", diff.AttrMismatches)
	}
	for _, m := range diff.AttrMismatches {
		if len(m.DiffKeys) != 1 || m.DiffKeys[0] != "status" || len(m.Observations) != 2 {
			t.Fatalf("%s: diff_keys %v, %d observations", m.Value, m.DiffKeys, len(m.Observations))
		}
		web, api := m.Observations[0], m.Observations[1]
		if web.Surface != "web" || api.Surface == "web" {
			web, api = m.Observations[1], m.Observations[0]
		}
		if api.Surface != "api" && api.Surface != "android" {
			t.Fatalf("%s: observations = %+v", m.Value, m.Observations)
		}
		switch m.Value {
		case "tier.promo.1month_trial":
			// Top-level only: both observations listed, with their statuses.
			if web.Status != "ineligible" || api.Status != "eligible" || len(web.Attrs) != 0 || len(api.Attrs) != 0 {
				t.Fatalf("offer observations = %+v", m.Observations)
			}
		case "storefront.example.test/sku/gift":
			if web.Status != "verified_finding" || web.Attrs["status"] != "active" || api.Attrs["status"] != "cancelled" {
				t.Fatalf("gift observations = %+v", m.Observations)
			}
		case "ent.plus":
			if web.Status != "eligible" || api.Status != "ineligible" || web.Attrs["status"] != "active" || api.Attrs["status"] != "active" {
				t.Fatalf("entitlement observations = %+v", m.Observations)
			}
		default:
			t.Fatalf("%s must not be reported: %+v", m.Value, m)
		}
	}
}
