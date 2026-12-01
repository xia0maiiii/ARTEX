package db

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func accountTask(t *testing.T) (*DB, *Task) {
	t.Helper()
	d := openSeedTestDB(t)
	return d, seedTestTask(t, d)
}

func mustUpsertAccount(t *testing.T, d *DB, taskID int64, label string, p TestAccountPatch) *TestAccount {
	t.Helper()
	a, err := d.UpsertTestAccount(context.Background(), taskID, label, p)
	if err != nil {
		t.Fatalf("upsert account %s: %v", label, err)
	}
	return a
}

func TestTestAccountClaimNeverDoublesAnAccount(t *testing.T) {
	d, task := accountTask(t)
	ctx := context.Background()
	const n = 6
	for i := range n {
		mustUpsertAccount(t, d, task.ID, "acct-"+string(rune('a'+i)), TestAccountPatch{
			State: new("trial"), ProtectVirgin: new(false), Entitlements: &[]string{"sku.basic"},
		})
	}
	// Twice as many concurrent holders as accounts: every account goes to exactly
	// one holder, and the rest are told nothing is free.
	var mu sync.Mutex
	var wg sync.WaitGroup
	claimed := map[string]string{} // label → holder
	empty := 0
	for i := range 2 * n {
		wg.Go(func() {
			a, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, "holder-"+string(rune('A'+i)), 0)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				empty++
				return
			}
			if prev, dup := claimed[a.Label]; dup {
				t.Errorf("%s leased to %s and %s at once", a.Label, prev, a.LeasedBy)
			}
			claimed[a.Label] = a.LeasedBy
		})
	}
	wg.Wait()
	if len(claimed) != n || empty != n {
		t.Fatalf("claimed %d accounts, %d holders got nothing", len(claimed), empty)
	}
	for label, holder := range claimed {
		if holder == "" {
			t.Fatalf("%s leased without a holder", label)
		}
	}
	// Releasing one holder frees exactly that holder's account and no other.
	var released, freed string
	for label, holder := range claimed {
		released, freed = holder, label
		break
	}
	if n, err := d.ReleaseTestAccountsByHolder(ctx, released); err != nil || n != 1 {
		t.Fatalf("release %s: %d %v", released, n, err)
	}
	rows, _ := d.ListTestAccounts(ctx, task.ID, TestAccountFilter{Label: freed})
	if len(rows) != 1 || rows[0].LeasedBy != "" || rows[0].LeaseUntil != nil {
		t.Fatalf("%s still leased after release: %+v", freed, rows)
	}
	if busy := len(leasedLabels(t, d, task.ID)); busy != n-1 {
		t.Fatalf("after one release %d accounts still leased, want %d", busy, n-1)
	}
}

// leasedLabels returns the labels of the task's currently leased accounts.
func leasedLabels(t *testing.T, d *DB, taskID int64) []string {
	t.Helper()
	rows, err := d.ListTestAccounts(context.Background(), taskID, TestAccountFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var busy []string
	for _, a := range rows {
		if a.LeasedBy != "" {
			busy = append(busy, a.Label)
		}
	}
	return busy
}

func TestTestAccountClaimRenewsExpiresAndFilters(t *testing.T) {
	d, task := accountTask(t)
	ctx := context.Background()
	a := mustUpsertAccount(t, d, task.ID, "us-virgin-01", TestAccountPatch{Surface: new("android"), Region: new("us")})
	if a.State != "virgin" || !a.ProtectVirgin || a.PaymentBound || a.Surface != "android" || len(a.Entitlements) != 0 || a.LeasedBy != "" || a.LeaseUntil != nil {
		t.Fatalf("defaults = %+v", a)
	}

	first, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, "w1", 30*time.Minute)
	if err != nil || !ok || first.ID != a.ID || first.LeasedBy != "w1" || first.LeaseUntil == nil {
		t.Fatalf("claim: %+v %v %v", first, ok, err)
	}
	// Another holder cannot have it while the lease lives, by filter or not.
	if got, ok, _ := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, "w2", 0); ok || got != nil {
		t.Fatalf("w2 got %s while w1 holds it", got.Label)
	}
	if got, ok, _ := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{Label: "us-virgin-01"}, "w2", 0); ok || got != nil {
		t.Fatalf("w2 got %s by label while w1 holds it", got.Label)
	}
	// The same holder claiming again renews its own lease instead of failing.
	again, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, "w1", time.Hour)
	if err != nil || !ok || again.ID != a.ID || again.LeasedBy != "w1" || !again.LeaseUntil.After(*first.LeaseUntil) {
		t.Fatalf("renewal: %+v %v %v (first until %v)", again, ok, err, first.LeaseUntil)
	}
	if rows, _ := d.ListTestAccounts(ctx, task.ID, TestAccountFilter{}); len(rows) != 1 {
		t.Fatalf("renewal created a second account: %+v", rows)
	}

	// An expired lease is free for the next holder, who takes the account over.
	if _, err := d.Exec(`UPDATE task_test_accounts SET lease_until = NOW() - INTERVAL '1 minute' WHERE id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	taken, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{Surface: "android", Region: "us"}, "w2", 0)
	if err != nil || !ok || taken.ID != a.ID || taken.LeasedBy != "w2" {
		t.Fatalf("expired lease not reclaimed: %+v %v %v", taken, ok, err)
	}
	if until := time.Until(*taken.LeaseUntil); until < 25*time.Minute || until > 35*time.Minute {
		t.Fatalf("default lease = %s, want ~30m", until)
	}
	// An over-long ttl is capped.
	capped, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, "w2", 100*time.Hour)
	if err != nil || !ok || time.Until(*capped.LeaseUntil) > MaxTestAccountLease {
		t.Fatalf("lease cap: %+v %v %v", capped, ok, err)
	}
	// Filters that match nothing report no account rather than an error.
	if got, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{State: "burned"}, "w3", 0); err != nil || ok || got != nil {
		t.Fatalf("unmatched filter: %+v %v %v", got, ok, err)
	}
	// Invalid input is a caller error.
	for name, f := range map[string]TestAccountFilter{"bad state": {State: "fresh"}, "bad surface": {Surface: "tv"}} {
		if _, _, err := d.ClaimTestAccount(ctx, task.ID, f, "w3", 0); !errors.Is(err, ErrTestAccountInvalid) {
			t.Errorf("%s filter: err = %v", name, err)
		}
	}
	if _, _, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, "  ", 0); !errors.Is(err, ErrTestAccountInvalid) {
		t.Errorf("blank holder: %v", err)
	}
}

func TestTestAccountClaimPrefersUnprotectedAccounts(t *testing.T) {
	d, task := accountTask(t)
	ctx := context.Background()
	protected := mustUpsertAccount(t, d, task.ID, "white-01", TestAccountPatch{}) // virgin, protected, lowest id
	free1 := mustUpsertAccount(t, d, task.ID, "used-01", TestAccountPatch{ProtectVirgin: new(false), State: new("trial")})
	free2 := mustUpsertAccount(t, d, task.ID, "multi-01", TestAccountPatch{ProtectVirgin: new(false), State: new("unknown"), Surface: new("multi")})

	// No filter: unprotected accounts first although the protected one has the
	// lowest id; the protected one is only handed out once nothing else is left.
	var got []int64
	for _, holder := range []string{"h1", "h2", "h3"} {
		a, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{}, holder, 0)
		if err != nil || !ok {
			t.Fatalf("%s: %v %v", holder, ok, err)
		}
		got = append(got, a.ID)
	}
	if want := []int64{free1.ID, free2.ID, protected.ID}; !slices.Equal(got, want) {
		t.Fatalf("claim order = %v, want %v", got, want)
	}
	for _, h := range []string{"h1", "h2", "h3"} {
		if _, err := d.ReleaseTestAccountsByHolder(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	// Asking for virgin accounts names the protected one's state: plain id order.
	a, ok, err := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{State: "virgin"}, "h4", 0)
	if err != nil || !ok || a.ID != protected.ID {
		t.Fatalf("virgin claim = %+v %v %v", a, ok, err)
	}
	// Naming a label ignores the preference; a surface filter also matches multi.
	if a, ok, _ := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{Label: "multi-01"}, "h5", 0); !ok || a.ID != free2.ID {
		t.Fatalf("label claim = %+v %v", a, ok)
	}
	if a, ok, _ := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{Surface: "android"}, "h6", 0); !ok || a.ID != free1.ID {
		t.Fatalf("surface claim = %+v %v (free1 surface %q, multi leased)", a, ok, free1.Surface)
	}
	// A payment_bound filter only matches accounts flagged that way.
	if a, ok, _ := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{PaymentBound: new(true)}, "h7", 0); ok || a != nil {
		t.Fatalf("payment_bound=true matched %+v", a)
	}
}

func TestTestAccountReleaseByHolderIsExact(t *testing.T) {
	d, task := accountTask(t)
	ctx := context.Background()
	mustUpsertAccount(t, d, task.ID, "a", TestAccountPatch{})
	mustUpsertAccount(t, d, task.ID, "b", TestAccountPatch{})
	other := seedTestTask(t, d)
	mustUpsertAccount(t, d, other.ID, "a", TestAccountPatch{})
	for _, c := range []struct {
		taskID int64
		label  string
		holder string
	}{{task.ID, "a", "run-1"}, {task.ID, "b", "run-1"}, {other.ID, "a", "run-2"}} {
		if _, ok, err := d.ClaimTestAccount(ctx, c.taskID, TestAccountFilter{Label: c.label}, c.holder, 0); err != nil || !ok {
			t.Fatalf("claim %s for %s: %v %v", c.label, c.holder, ok, err)
		}
	}
	// A release bound to one holder frees only a lease that holder still owns.
	taskRows, _ := d.ListTestAccounts(ctx, task.ID, TestAccountFilter{})
	a, b := taskRows[0], taskRows[1]
	if a.Label != "a" || b.Label != "b" {
		t.Fatalf("accounts = %+v", taskRows)
	}
	if _, err := d.ReleaseTestAccountByHolder(ctx, task.ID, a.ID, "run-2"); !errors.Is(err, ErrTestAccountNotHeld) {
		t.Fatalf("run-2 releasing run-1's account: %v", err)
	}
	if busy := leasedLabels(t, d, task.ID); len(busy) != 2 {
		t.Fatalf("a foreign release freed a lease: %v", busy)
	}
	if got, err := d.ReleaseTestAccountByHolder(ctx, task.ID, a.ID, "run-1"); err != nil || got.LeasedBy != "" {
		t.Fatalf("own release = %+v %v", got, err)
	}
	if _, err := d.ReleaseTestAccountByHolder(ctx, task.ID, a.ID, "run-1"); !errors.Is(err, ErrTestAccountNotHeld) {
		t.Fatalf("releasing a free account: %v", err)
	}
	if _, err := d.ReleaseTestAccountByHolder(ctx, task.ID, 1<<40, "run-1"); !errors.Is(err, ErrTestAccountNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
	// One holder may hold several accounts; its release frees all of them (whatever
	// the task) and nothing else.
	if n, err := d.ReleaseTestAccountsByHolder(ctx, "run-1"); err != nil || n != 1 {
		t.Fatalf("release run-1 = %d %v", n, err)
	}
	rows, _ := d.ListTestAccounts(ctx, task.ID, TestAccountFilter{})
	if len(rows) != 2 || rows[0].LeasedBy != "" || rows[0].LeaseUntil != nil || rows[1].LeasedBy != "" {
		t.Fatalf("task accounts after release = %+v", rows)
	}
	if rows, _ = d.ListTestAccounts(ctx, other.ID, TestAccountFilter{}); len(rows) != 1 || rows[0].LeasedBy != "run-2" {
		t.Fatalf("other holder's lease disturbed: %+v", rows)
	}
	if n, err := d.ReleaseTestAccountsByHolder(ctx, "run-1"); err != nil || n != 0 {
		t.Fatalf("second release = %d %v", n, err)
	}
	// Force release of a single account.
	if a, err := d.ReleaseTestAccount(ctx, other.ID, rows[0].ID); err != nil || a.LeasedBy != "" {
		t.Fatalf("force release = %+v %v", a, err)
	}
	// A surface filter matches that surface plus the multi accounts.
	taskRows, _ = d.ListTestAccounts(ctx, task.ID, TestAccountFilter{})
	if _, err := d.PatchTestAccount(ctx, task.ID, taskRows[1].ID, TestAccountPatch{Surface: new("android")}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := d.ListTestAccounts(ctx, task.ID, TestAccountFilter{Surface: "android"}); len(rows) != 2 {
		t.Fatalf("android should match the android account and the multi one: %+v", rows)
	}
	if rows, _ := d.ListTestAccounts(ctx, task.ID, TestAccountFilter{Surface: "web"}); len(rows) != 1 || rows[0].Surface != "multi" {
		t.Fatalf("web should match only the multi account: %+v", rows)
	}
}

func TestTestAccountTransitionPatchAndValidation(t *testing.T) {
	d, task := accountTask(t)
	ctx := context.Background()
	a := mustUpsertAccount(t, d, task.ID, "white-01", TestAccountPatch{
		Entitlements: &[]string{"sku.basic", "sku.basic", " "}, Attrs: []byte(`{"region":"us"}`),
	})
	if !slices.Equal(a.Entitlements, []string{"sku.basic"}) {
		t.Fatalf("entitlements = %v", a.Entitlements)
	}
	// Leaving virgin on a protected account goes through, with a soft note only.
	moved, note, err := d.TransitionTestAccount(ctx, task.ID, a.ID, TestAccountPatch{
		State: new("trial"), AppendEntitlements: []string{"sku.pro"}, PaymentBound: new(true), Attrs: []byte(`{"plan":"promo"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if moved.State != "trial" || !moved.ProtectVirgin || !moved.PaymentBound || !slices.Equal(moved.Entitlements, []string{"sku.basic", "sku.pro"}) {
		t.Fatalf("after transition = %+v", moved)
	}
	assertAttrs(t, moved.Attrs, map[string]string{"region": `"us"`, "plan": `"promo"`})
	if !strings.Contains(note, "virgin") || !strings.Contains(note, "trial") || !strings.Contains(note, "white-01") {
		t.Fatalf("protected transition note = %q", note)
	}
	// No note once the account is no longer a protected virgin; replace mode swaps
	// the list wholesale.
	moved, note, err = d.TransitionTestAccount(ctx, task.ID, a.ID, TestAccountPatch{State: new("expired"), Entitlements: &[]string{}})
	if err != nil || note != "" || moved.State != "expired" || len(moved.Entitlements) != 0 || !moved.PaymentBound {
		t.Fatalf("second transition = %+v note=%q err=%v", moved, note, err)
	}
	b := mustUpsertAccount(t, d, task.ID, "plain-01", TestAccountPatch{ProtectVirgin: new(false)})
	if _, note, err = d.TransitionTestAccount(ctx, task.ID, b.ID, TestAccountPatch{State: new("burned")}); err != nil || note != "" {
		t.Fatalf("unprotected transition note = %q err=%v", note, err)
	}
	// Partial update touches only the named fields; upsert keeps a lease in place.
	if _, ok, _ := d.ClaimTestAccount(ctx, task.ID, TestAccountFilter{Label: "plain-01"}, "run-9", 0); !ok {
		t.Fatal("claim plain-01")
	}
	patched, err := d.PatchTestAccount(ctx, task.ID, b.ID, TestAccountPatch{Region: new("eu"), DeviceID: new("emu-1"), ProtectVirgin: new(true)})
	if err != nil || patched.Region != "eu" || patched.DeviceID != "emu-1" || !patched.ProtectVirgin || patched.State != "burned" || patched.LeasedBy != "run-9" {
		t.Fatalf("patch = %+v %v", patched, err)
	}
	upserted := mustUpsertAccount(t, d, task.ID, "plain-01", TestAccountPatch{State: new("subscribed"), Surface: new("ios")})
	if upserted.ID != b.ID || upserted.State != "subscribed" || upserted.Surface != "ios" || upserted.LeasedBy != "run-9" || upserted.Region != "eu" {
		t.Fatalf("upsert existing = %+v", upserted)
	}

	// Unknown ids are a not-found, every other bad input a validation error.
	if _, _, err := d.TransitionTestAccount(ctx, task.ID, 1<<40, TestAccountPatch{State: new("trial")}); !errors.Is(err, ErrTestAccountNotFound) {
		t.Errorf("transition unknown id: %v", err)
	}
	if _, err := d.PatchTestAccount(ctx, task.ID, 1<<40, TestAccountPatch{Region: new("eu")}); !errors.Is(err, ErrTestAccountNotFound) {
		t.Errorf("patch unknown id: %v", err)
	}
	if _, err := d.ReleaseTestAccount(ctx, task.ID, 1<<40); !errors.Is(err, ErrTestAccountNotFound) {
		t.Errorf("release unknown id: %v", err)
	}
	long := strings.Repeat("x", maxTestAccountEntitlementLen+1)
	for name, fn := range map[string]func() error{
		"transition without state": func() error {
			_, _, err := d.TransitionTestAccount(ctx, task.ID, a.ID, TestAccountPatch{PaymentBound: new(false)})
			return err
		},
		"transition bad state": func() error {
			_, _, err := d.TransitionTestAccount(ctx, task.ID, a.ID, TestAccountPatch{State: new("fresh")})
			return err
		},
		"patch empty":        func() error { _, err := d.PatchTestAccount(ctx, task.ID, a.ID, TestAccountPatch{}); return err },
		"upsert blank label": func() error { _, err := d.UpsertTestAccount(ctx, task.ID, "  ", TestAccountPatch{}); return err },
		"upsert bad surface": func() error {
			_, err := d.UpsertTestAccount(ctx, task.ID, "x", TestAccountPatch{Surface: new("tv")})
			return err
		},
		"upsert bad state": func() error {
			_, err := d.UpsertTestAccount(ctx, task.ID, "x", TestAccountPatch{State: new("fresh")})
			return err
		},
		"upsert attrs array": func() error {
			_, err := d.UpsertTestAccount(ctx, task.ID, "x", TestAccountPatch{Attrs: []byte(`[]`)})
			return err
		},
		"upsert long entitlement": func() error {
			_, err := d.UpsertTestAccount(ctx, task.ID, "x", TestAccountPatch{AppendEntitlements: []string{long}})
			return err
		},
		"upsert unknown task": func() error { _, err := d.UpsertTestAccount(ctx, 1<<40, "x", TestAccountPatch{}); return err },
		"upsert task id 0":    func() error { _, err := d.UpsertTestAccount(ctx, 0, "x", TestAccountPatch{}); return err },
	} {
		if err := fn(); !errors.Is(err, ErrTestAccountInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	// Deleting the task cascades to its accounts.
	if ok, err := d.DeleteTestAccount(ctx, task.ID, a.ID); err != nil || !ok {
		t.Fatalf("delete account: %v %v", ok, err)
	}
	if ok, _ := d.DeleteTestAccount(ctx, task.ID, a.ID); ok {
		t.Fatal("deleted the same account twice")
	}
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_test_accounts WHERE task_id=$1`, task.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("accounts survived task deletion: n=%d err=%v", n, err)
	}
}
