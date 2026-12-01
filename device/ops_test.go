package device

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUIDumpFiltersAndSavesFile(t *testing.T) {
	w := newWorld()
	w.uiFails = 1 // the first dump hits "could not get idle state" and is retried
	p := w.open(t, nil)
	mustScan(t, p, true)
	d, _ := p.Get(mumuSerial)
	dir := t.TempDir()

	dump, err := p.UIDump(context.Background(), d, dir, true, "")
	if err != nil {
		t.Fatalf("ui dump: %v", err)
	}
	if dump.Count != 4 || dump.Total != 5 || dump.Device != mumuSerial || len(dump.Nodes) != 4 {
		t.Fatalf("dump = count %d total %d nodes %d", dump.Count, dump.Total, len(dump.Nodes))
	}
	if dump.Nodes[0].ResourceID != "com.example:id/upgrade_btn" {
		t.Fatalf("first interactive node = %+v", dump.Nodes[0])
	}
	raw, err := os.ReadFile(dump.File)
	if err != nil || !bytes.Contains(raw, []byte("<node")) || filepath.Dir(dump.File) != dir {
		t.Fatalf("saved xml = %s err=%v", dump.File, err)
	}
	if got := w.adb.count("uiautomator dump"); got != 2 {
		t.Fatalf("dump attempts = %d, want 2", got)
	}

	filtered, err := p.UIDump(context.Background(), d, dir, true, "PRICE")
	if err != nil || filtered.Count != 1 || filtered.Nodes[0].Desc != "Price $9.99" {
		t.Fatalf("filtered = %+v err=%v", filtered, err)
	}
	all, err := p.UIDump(context.Background(), d, dir, false, "")
	if err != nil || all.Count != 5 {
		t.Fatalf("unfiltered = %+v err=%v", all, err)
	}
	if got := w.adb.count("rm -f /sdcard/artex_ui_"); got != 3 {
		t.Fatalf("remote dumps left on the device: cleaned %d times", got)
	}
}

func TestTapByCoordinatesTextAndID(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	d, _ := p.Get(mumuSerial)
	ctx := context.Background()
	dir := t.TempDir()

	res, err := p.Tap(ctx, d, dir, 10, 20, "", "", 0)
	if err != nil || res.X != 10 || res.Y != 20 || res.By != "coordinates" || res.Matched != nil {
		t.Fatalf("coordinate tap = %+v err=%v", res, err)
	}
	if w.adb.count("input tap 10 20") != 1 {
		t.Fatal("coordinate tap was not sent")
	}

	res, err = p.Tap(ctx, d, dir, -1, -1, "Upgrade", "", 0)
	if err != nil || res.X != 250 || res.Y != 250 || res.By != "lookup" || res.Matched == nil || res.Matched.ResourceID != "com.example:id/upgrade_btn" {
		t.Fatalf("text tap = %+v err=%v", res, err)
	}
	if len(res.Candidates) != 2 { // every match, the tapped one first
		t.Fatalf("candidates = %+v", res.Candidates)
	}
	if w.adb.count("input tap 250 250") != 1 {
		t.Fatal("text tap was not sent to the control's centre")
	}

	res, err = p.Tap(ctx, d, dir, -1, -1, "", "upgrade_now", 0)
	if err != nil || res.X != 250 || res.Y != 650 {
		t.Fatalf("id tap = %+v err=%v", res, err)
	}

	res, err = p.Tap(ctx, d, dir, -1, -1, "Upgrade", "", 5)
	if err == nil || res == nil || len(res.Candidates) != 2 {
		t.Fatalf("out-of-range index = %+v err=%v", res, err)
	}
	if w.adb.count("input tap") != 3 {
		t.Fatal("a failed lookup must not tap")
	}
	if _, err = p.Tap(ctx, d, dir, -1, -1, "missing control", "", 0); err == nil || !strings.Contains(err.Error(), "未找到匹配控件") {
		t.Fatalf("missing control error = %v", err)
	}
	if _, err = p.Tap(ctx, d, dir, -1, -1, "", "", 0); err == nil {
		t.Fatal("neither coordinates nor a lookup key must fail")
	}
}

func TestInputCommands(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	d, _ := p.Get(mumuSerial)
	ctx := context.Background()

	if _, err := p.Input(ctx, d, InputArgs{Text: "hello world"}); err != nil {
		t.Fatal(err)
	}
	if w.adb.count("input text 'hello%sworld'") != 1 {
		t.Fatal("text command quoting is wrong")
	}
	if _, err := p.Input(ctx, d, InputArgs{Text: "it's"}); err != nil {
		t.Fatal(err)
	}
	if w.adb.count(`input text 'it'\''s'`) != 1 {
		t.Fatal("single quote escaping is wrong")
	}
	for key, want := range map[string]string{"back": "4", "KEYCODE_HOME": "3", "App_Switch": "187", "187": "187"} {
		if detail, err := p.Input(ctx, d, InputArgs{Key: key}); err != nil || !strings.Contains(detail, "keyevent") || w.adb.count("input keyevent "+want) == 0 {
			t.Fatalf("key %q = %q err=%v", key, detail, err)
		}
	}
	if _, err := p.Input(ctx, d, InputArgs{Key: "TURBO"}); err == nil {
		t.Fatal("unknown key must fail")
	}
	if detail, err := p.Input(ctx, d, InputArgs{Swipe: &SwipeArgs{From: [2]int{1, 2}, To: [2]int{3, 4}}}); err != nil || w.adb.count("input swipe 1 2 3 4 300") != 1 || !strings.Contains(detail, "swipe") {
		t.Fatalf("swipe = %q err=%v", detail, err)
	}
	if _, err := p.Input(ctx, d, InputArgs{LongPress: &Point{X: 5, Y: 6}}); err != nil || w.adb.count("input swipe 5 6 5 6 800") != 1 {
		t.Fatalf("long press err=%v", err)
	}
	for _, in := range []InputArgs{{Text: "你好"}, {Text: "a", Key: "BACK"}, {}} {
		if _, err := p.Input(ctx, d, in); err == nil {
			t.Fatalf("input %+v must fail", in)
		}
	}
}

func TestScreenshotSavesPNG(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	d, _ := p.Get(mumuSerial)
	dir := t.TempDir()

	file, _, width, height, err := p.Screenshot(context.Background(), d, dir, "shot ../../etc/passwd")
	if err != nil || width != 1080 || height != 2400 || filepath.Base(file) != "passwd.png" || filepath.Dir(file) != dir {
		t.Fatalf("screenshot = %s %dx%d err=%v", file, width, height, err)
	}
	if data, err := os.ReadFile(file); err != nil || !bytes.Equal(data, w.png) {
		t.Fatalf("saved png differs: err=%v", err)
	}
	if file, _, _, _, err := p.Screenshot(context.Background(), d, dir, ""); err != nil || !strings.HasPrefix(filepath.Base(file), "screenshot_") {
		t.Fatalf("default name = %s err=%v", file, err)
	}
	w.png = []byte("not a png")
	if _, _, _, _, err := p.Screenshot(context.Background(), d, dir, "x"); err == nil {
		t.Fatal("non-PNG screencap output must fail")
	}
}

// sqliteBytes creates a small WAL-mode database and returns its main and WAL files.
func sqliteBytes(t *testing.T, rows int) (main, wal []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cache.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// AUTOINCREMENT makes SQLite maintain an internal sqlite_sequence table, which
	// the inspection must not report.
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, sku TEXT);`); err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		if _, err := db.Exec(`INSERT INTO items(sku) VALUES (?)`, "tier."+strings.Repeat("x", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	main, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wal, _ = os.ReadFile(path + "-wal")
	return main, wal
}

func TestPullAppDataReadsDatabasesAndPrefs(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	mumu, _ := p.Get(mumuSerial)
	const pkg = "com.example.app"
	base := "/data/data/" + pkg
	dbBytes, walBytes := sqliteBytes(t, 3)
	w.files[base+"/databases/cache.db"] = dbBytes
	if len(walBytes) > 0 {
		w.files[base+"/databases/cache.db-wal"] = walBytes
	}
	w.files[base+"/databases/notes.db"] = []byte("SQLite format 3\x00 not really a database, just junk padding to look like one")
	w.files[base+"/shared_prefs/user.xml"] = []byte(`<map><string name="sku">tier.promo.1month_trial</string></map>`)

	dir := t.TempDir()
	outDir, files, err := p.PullAppData(context.Background(), mumu, dir, pkg, []string{"sqlite", "prefs"}, 20, 64)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if outDir != filepath.Join(dir, "device", pkg) || len(files) != 4 {
		t.Fatalf("outDir=%s files=%+v", outDir, files)
	}
	byName := map[string]PulledFile{}
	for _, f := range files {
		if !strings.HasPrefix(f.File, outDir+string(filepath.Separator)) {
			t.Fatalf("file escaped the output directory: %s", f.File)
		}
		if _, err := os.Stat(f.File); err != nil {
			t.Fatalf("saved file missing: %v", err)
		}
		byName[filepath.Base(f.File)] = f
	}
	cache := byName["cache.db"]
	if cache.Kind != "sqlite" || len(cache.Tables) != 1 || cache.Tables[0] != (TableInfo{Name: "items", Rows: 3}) || cache.Note != "" {
		t.Fatalf("cache.db = %+v, want the items table with its 3 rows and no internal sqlite tables", cache)
	}
	if byName["cache.db-wal"].Kind != "sqlite-wal" || byName["notes.db"].Kind != "sqlite" || byName["user.xml"].Kind != "prefs" {
		t.Fatalf("kinds = %+v", byName)
	}
	if junk := byName["notes.db"]; junk.Tables != nil || !strings.Contains(junk.Note, "SQLite") {
		t.Fatalf("a file that is not a database must carry a note: %+v", junk)
	}
	// The saved evidence is byte-identical to what the device holds (inspection runs
	// on a copy, so WAL checkpointing cannot touch it).
	if saved, _ := os.ReadFile(cache.File); !bytes.Equal(saved, dbBytes) {
		t.Fatal("saved database was modified by inspection")
	}
	for _, call := range []string{
		"shell su -c 'ls -1 " + base + "/databases'",
		"shell su -c 'stat -c %s -- '\\''" + base + "/databases/cache.db'\\'''",
		"exec-out su -c 'cat -- '\\''" + base + "/databases/cache.db'\\'''",
	} {
		if w.adb.count(call) != 1 {
			t.Fatalf("missing adb call %q", call)
		}
	}

	if _, files, err := p.PullAppData(context.Background(), mumu, t.TempDir(), pkg, []string{"sqlite"}, 1, 64); err == nil || len(files) != 1 || !strings.Contains(err.Error(), "max_files") {
		t.Fatalf("max_files: files=%d err=%v", len(files), err)
	}
	w.files[base+"/databases/huge.db"] = make([]byte, 2*1024*1024)
	if _, files, err := p.PullAppData(context.Background(), mumu, t.TempDir(), pkg, []string{"sqlite"}, 20, 1); err == nil || !strings.Contains(err.Error(), "max_mb") || len(files) != 3 {
		t.Fatalf("oversized database: files=%d err=%v", len(files), err)
	}
	for _, f := range files {
		if strings.HasSuffix(f.File, "huge.db") {
			t.Fatal("oversized database was pulled")
		}
	}

	pixel, _ := p.Get(pixelSerial)
	if _, _, err := p.PullAppData(context.Background(), pixel, t.TempDir(), pkg, nil, 0, 0); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("unrooted, non-debuggable app error = %v", err)
	}
	if _, _, err := p.PullAppData(context.Background(), mumu, t.TempDir(), pkg+".missing", nil, 0, 0); err == nil || !strings.Contains(err.Error(), "未安装") {
		t.Fatalf("uninstalled app error = %v", err)
	}
	if _, _, err := p.PullAppData(context.Background(), mumu, t.TempDir(), "rm -rf /", nil, 0, 0); err == nil {
		t.Fatal("invalid package name must fail")
	}
	if _, _, err := p.PullAppData(context.Background(), mumu, t.TempDir(), pkg, []string{"photos"}, 0, 0); err == nil {
		t.Fatal("unknown kind must fail")
	}
}

// Whatever an app keeps in its private directory reaches the pull as one literal
// word: a name with spaces, quotes or a command substitution must be read as that
// name, through su, run-as and a root adb shell alike. Unquoted, the same name
// would be split or run as root on the device.
func TestPullAppDataQuotesHostileFileNames(t *testing.T) {
	const (
		space = "Google Play.xml"
		quote = "it's (1).db"
		pwn   = "$(touch pwn)"
		bt    = "`touch pwn2`"
		dash  = "-rf.db"
	)
	const pkg, base = "com.example.app", "/data/data/com.example.app"
	for _, mode := range []string{"su", "runas", "adb"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld()
			serial := mumuSerial
			switch mode {
			case "runas":
				serial, w.runas[pkg] = pixelSerial, true
			case "adb":
				w.ids[mumuSerial] = "uid=0(root) gid=0(root)"
			}
			held := map[string][]byte{
				base + "/databases/" + space:                    []byte("spaces"),
				base + "/databases/" + quote:                    []byte("quote"),
				base + "/databases/" + pwn:                      []byte("substitution"),
				base + "/databases/" + bt:                       []byte("backticks"),
				base + "/databases/" + dash:                     []byte("dash"),
				base + "/shared_prefs/Google Play services.xml": []byte("<map/>"),
				base + "/files/cache (1)/" + pwn:                []byte("nested"),
				base + "/files/../../etc/passwd":                []byte("escape"),
			}
			for path, data := range held {
				w.files[path] = data
			}
			p := w.open(t, nil)
			mustScan(t, p, false)
			d, _ := p.Get(serial)
			dir := t.TempDir()
			_, pulled, err := p.PullAppData(context.Background(), d, dir, pkg, []string{"sqlite", "prefs", "files"}, 50, 64)
			if err != nil {
				t.Fatalf("pull: %v", err)
			}
			if len(w.expanded) > 0 {
				t.Fatalf("the device shell would have run %q", w.expanded)
			}
			if len(pulled) != len(held)-1 {
				t.Fatalf("pulled %d files, want the %d real ones and not the escaping path: %+v", len(pulled), len(held)-1, pulled)
			}
			outDir := filepath.Join(dir, "device", pkg)
			seen := map[string]PulledFile{}
			for _, f := range pulled {
				if !strings.HasPrefix(f.File, outDir+string(filepath.Separator)) {
					t.Fatalf("file escaped the output directory: %s", f.File)
				}
				data, err := os.ReadFile(f.File)
				if err != nil {
					t.Fatal(err)
				}
				seen[string(data)] = f
			}
			for _, want := range []string{"spaces", "quote", "substitution", "backticks", "dash", "<map/>", "nested"} {
				if _, ok := seen[want]; !ok {
					t.Fatalf("%s was not read as its literal name; got %v", want, seen)
				}
			}
			if _, ok := seen["escape"]; ok {
				t.Fatal("a path with .. segments was pulled")
			}
			// The nested file kept its subdirectory, inside outDir.
			if rel, err := filepath.Rel(outDir, seen["nested"].File); err != nil || rel != filepath.Join("files", "cache (1)", "touchpwn") {
				t.Fatalf("nested file landed at %s (%v), want files/cache (1)/touchpwn under %s", seen["nested"].File, err, outDir)
			}
		})
	}
}

// CapturePNG answers the screen in memory: nothing is written anywhere.
func TestCapturePNGWritesNothing(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	d, _ := p.Get(mumuSerial)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	png, width, height, err := p.CapturePNG(context.Background(), d)
	if err != nil || width != 1080 || height != 2400 || !bytes.Equal(png, w.png) {
		t.Fatalf("capture = %dx%d %d bytes err=%v", width, height, len(png), err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("capture left files behind: %v", entries)
	}
	w.png = []byte("not a png")
	if _, _, _, err := p.CapturePNG(context.Background(), d); err == nil {
		t.Fatal("non-PNG screencap output must fail")
	}
}

func TestSafeAppPathAndSanitizePart(t *testing.T) {
	for name, dirs := range map[string]bool{"cache.db": false, "files/a/b.db": true, "a..b.db": false, "-x.db": false, "a/b/c": true} {
		if !safeAppPath(name, dirs) {
			t.Errorf("safeAppPath(%q, %v) = false", name, dirs)
		}
	}
	for name, dirs := range map[string]bool{"": false, "/etc/passwd": true, "a/../b": true, "..": true, ".": true, "a//b": true, "a/./b": true, "a\nb": false, "a\x00b": true, "files/a/b": false, "a/..": true} {
		if safeAppPath(name, dirs) {
			t.Errorf("safeAppPath(%q, %v) = true", name, dirs)
		}
	}
	for in, want := range map[string]string{"": "_", ".": "_", "..": "_", "...": "...", "a/b": "a_b", "127.0.0.1:16384": "127.0.0.1_16384"} {
		if got := sanitizePart(in); got != want {
			t.Errorf("sanitizePart(%q) = %q, want %q", in, got, want)
		}
	}
}
