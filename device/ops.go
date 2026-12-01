package device

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// maxUIDumpNodes bounds the node list returned to the model; the full XML is kept on
// disk next to it.
const maxUIDumpNodes = 200

// UIDumpResult is a parsed `uiautomator dump`. Matching counts the nodes that passed
// the filters; Nodes may hold fewer of them when the answer was bounded.
type UIDumpResult struct {
	Device    string   `json:"device"`
	File      string   `json:"file"`
	Count     int      `json:"count"`
	Matching  int      `json:"matching"`
	Total     int      `json:"total"`
	Truncated bool     `json:"truncated,omitempty"`
	Nodes     []UINode `json:"nodes"`
}

// UIDump dumps the current screen's control tree with real coordinates. The raw XML
// is saved under dir for evidence; the returned nodes are filtered and bounded.
func (p *Pool) UIDump(ctx context.Context, d Device, dir string, interactiveOnly bool, filter string) (*UIDumpResult, error) {
	remote := fmt.Sprintf("/sdcard/artex_ui_%d.xml", time.Now().UnixNano())
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		out, err := p.Shell(ctx, d.Serial, "uiautomator dump "+remote)
		if err == nil && strings.Contains(out, remote) {
			lastErr = nil
			break
		}
		detail := strings.TrimSpace(out)
		if err != nil {
			detail = strings.TrimSpace(detail + " " + err.Error())
		}
		lastErr = fmt.Errorf("uiautomator dump 失败: %s", clipText(detail, 200))
		if attempt < 2 {
			time.Sleep(400 * time.Millisecond)
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	data, err := p.adbOutput(ctx, shellTimeout, "-s", d.Serial, "exec-out", "cat", remote)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", remote, err)
	}
	_, _ = p.Shell(context.WithoutCancel(ctx), d.Serial, "rm -f "+remote)

	nodes, err := ParseUIXML(data)
	if err != nil {
		return nil, err
	}
	res := &UIDumpResult{Device: d.ID, Total: len(nodes)}
	if res.File, err = saveArtifact(dir, fmt.Sprintf("ui_dump_%d.xml", time.Now().UnixNano()), data); err != nil {
		return nil, err
	}
	filtered := make([]UINode, 0, len(nodes))
	for _, n := range nodes {
		if interactiveOnly && !n.Interactive() {
			continue
		}
		if filter != "" && !n.matches(filter) {
			continue
		}
		filtered = append(filtered, n)
	}
	res.Matching = len(filtered)
	if len(filtered) > maxUIDumpNodes {
		filtered = filtered[:maxUIDumpNodes]
		res.Truncated = true
	}
	res.Nodes = filtered
	res.Count = len(filtered)
	return res, nil
}

// saveArtifact writes bytes into dir under a safe file name and returns the path.
func saveArtifact(dir, name string, data []byte) (string, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		if dir, err = os.MkdirTemp("", "artex-device-"); err != nil {
			return "", err
		}
	}
	name = safeFilename(name)
	if name == "" {
		return "", errors.New("非法的文件名")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// safeFilename keeps letters, digits, dot, dash and underscore and strips any path.
func safeFilename(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return ""
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// TapResult reports where a tap landed and, when it was aimed by text or id, the node
// it was resolved from.
type TapResult struct {
	Device     string   `json:"device"`
	X          int      `json:"x"`
	Y          int      `json:"y"`
	By         string   `json:"by"` // coordinates | lookup
	Matched    *UINode  `json:"matched,omitempty"`
	Candidates []UINode `json:"candidates,omitempty"`
}

// Tap touches the screen. With text or resource_id the control is looked up in a fresh
// dump first, so the coordinates are always the control's current centre.
func (p *Pool) Tap(ctx context.Context, d Device, dir string, x, y int, text, resourceID string, index int) (*TapResult, error) {
	res := &TapResult{Device: d.ID, X: x, Y: y, By: "coordinates"}
	text, resourceID = strings.TrimSpace(text), strings.TrimSpace(resourceID)
	if text != "" || resourceID != "" {
		dump, err := p.UIDump(ctx, d, dir, false, "")
		if err != nil {
			return nil, err
		}
		matches := FindNodes(dump.Nodes, text, resourceID)
		res.By = "lookup"
		if len(matches) == 0 {
			return res, fmt.Errorf("未找到匹配控件（text=%q resource_id=%q）；界面可能已变化，用 device_ui_dump 重新取坐标", text, resourceID)
		}
		if index < 0 || index >= len(matches) {
			res.Candidates = clipNodes(matches, 20)
			return res, fmt.Errorf("匹配到 %d 个控件，index=%d 超出范围（candidates 按匹配度排序）", len(matches), index)
		}
		n := matches[index]
		res.X, res.Y = n.Center[0], n.Center[1]
		res.Matched = &n
		if len(matches) > 1 {
			res.Candidates = clipNodes(matches, 20)
		}
	} else if x < 0 || y < 0 {
		return nil, errors.New("需要 x/y 坐标，或 text / resource_id")
	}
	if _, err := p.Shell(ctx, d.Serial, fmt.Sprintf("input tap %d %d", res.X, res.Y)); err != nil {
		return res, err
	}
	return res, nil
}

func clipNodes(nodes []UINode, max int) []UINode {
	if len(nodes) > max {
		return nodes[:max]
	}
	return nodes
}

// SwipeArgs is a drag from one point to another; Point is one pixel.
type SwipeArgs struct {
	From       [2]int `json:"from"`
	To         [2]int `json:"to"`
	DurationMS int    `json:"duration_ms"`
}

type Point struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// InputArgs carries exactly one action.
type InputArgs struct {
	Text      string     `json:"text"`
	Key       string     `json:"key"`
	Swipe     *SwipeArgs `json:"swipe"`
	LongPress *Point     `json:"long_press"`
}

// keycodes maps the key names device_input accepts to Android KEYCODE values.
var keycodes = map[string]int{
	"BACK": 4, "HOME": 3, "MENU": 82, "APP_SWITCH": 187, "RECENTS": 187,
	"ENTER": 66, "TAB": 61, "SPACE": 62, "DELETE": 67, "DEL": 67, "ESCAPE": 111, "ESC": 111,
	"DPAD_UP": 19, "DPAD_DOWN": 20, "DPAD_LEFT": 21, "DPAD_RIGHT": 22,
	"VOLUME_UP": 24, "VOLUME_DOWN": 25, "POWER": 26, "CAMERA": 27,
	"MOVE_HOME": 122, "MOVE_END": 123, "PAGE_UP": 92, "PAGE_DOWN": 93,
	"SEARCH": 84, "NOTIFICATION": 83,
}

var pkgNameRe = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$`)

// inputTextCommand turns text into the `input text` shell command. Android's `input`
// turns "%s" into a space and drops every other non-ASCII character, so only printable
// ASCII is accepted.
func inputTextCommand(text string) (string, error) {
	for _, r := range text {
		if r < 0x20 || r > 0x7e {
			return "", fmt.Errorf("input text 只接受可打印 ASCII 字符（不支持中文等非 ASCII 字符）")
		}
	}
	t := strings.ReplaceAll(text, " ", "%s")
	return "input text '" + strings.ReplaceAll(t, "'", `'\''`) + "'", nil
}

// Input types text, presses a key, swipes or long-presses.
func (p *Pool) Input(ctx context.Context, d Device, a InputArgs) (detail string, err error) {
	provided := 0
	for _, on := range []bool{a.Swipe != nil, a.LongPress != nil, strings.TrimSpace(a.Key) != "", a.Text != ""} {
		if on {
			provided++
		}
	}
	if provided != 1 {
		return "", errors.New("text、key、swipe、long_press 需要且只能提供一个")
	}
	var cmd string
	switch {
	case a.Swipe != nil:
		dur := a.Swipe.DurationMS
		if dur <= 0 {
			dur = 300
		}
		if dur > 60000 {
			dur = 60000
		}
		cmd = fmt.Sprintf("input swipe %d %d %d %d %d", a.Swipe.From[0], a.Swipe.From[1], a.Swipe.To[0], a.Swipe.To[1], dur)
		detail = fmt.Sprintf("swipe %d,%d → %d,%d in %dms", a.Swipe.From[0], a.Swipe.From[1], a.Swipe.To[0], a.Swipe.To[1], dur)
	case a.LongPress != nil:
		cmd = fmt.Sprintf("input swipe %d %d %d %d 800", a.LongPress.X, a.LongPress.Y, a.LongPress.X, a.LongPress.Y)
		detail = fmt.Sprintf("long press %d,%d", a.LongPress.X, a.LongPress.Y)
	case strings.TrimSpace(a.Key) != "":
		key := strings.ToUpper(strings.TrimSpace(a.Key))
		key = strings.TrimPrefix(key, "KEYCODE_")
		code, ok := keycodes[key]
		if !ok {
			if n, perr := strconv.Atoi(key); perr == nil && n > 0 && n < 1000 {
				code, ok = n, true
			}
		}
		if !ok {
			return "", fmt.Errorf("未知的按键 %q（可用：%s，或 KEYCODE 数值）", a.Key, strings.Join(keyNames(), " "))
		}
		cmd = fmt.Sprintf("input keyevent %d", code)
		detail = fmt.Sprintf("keyevent %s(%d)", key, code)
	case a.Text != "":
		if cmd, err = inputTextCommand(a.Text); err != nil {
			return "", err
		}
		detail = fmt.Sprintf("text %q", a.Text)
	default:
		return "", errors.New("text、key、swipe、long_press 需要且只能提供一个")
	}
	if _, err := p.Shell(ctx, d.Serial, cmd); err != nil {
		return detail, err
	}
	return detail, nil
}

func keyNames() []string {
	names := make([]string, 0, len(keycodes))
	for k := range keycodes {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// CapturePNG returns the current screen as PNG bytes with its dimensions, nothing
// written to disk.
func (p *Pool) CapturePNG(ctx context.Context, d Device) (png []byte, width, height int, err error) {
	png, err = p.adbOutput(ctx, shellTimeout, "-s", d.Serial, "exec-out", "screencap", "-p")
	if err != nil {
		return nil, 0, 0, fmt.Errorf("screencap 失败: %w", err)
	}
	if len(png) < 24 || !bytes.Equal(png[:8], []byte("\x89PNG\r\n\x1a\n")) {
		return nil, 0, 0, errors.New("screencap 返回的不是 PNG 数据")
	}
	width = int(binary.BigEndian.Uint32(png[16:20]))
	height = int(binary.BigEndian.Uint32(png[20:24]))
	return png, width, height, nil
}

// Screenshot captures the screen (CapturePNG) and saves it under dir.
func (p *Pool) Screenshot(ctx context.Context, d Device, dir, filename string) (file string, png []byte, width, height int, err error) {
	if png, width, height, err = p.CapturePNG(ctx, d); err != nil {
		return "", nil, 0, 0, err
	}
	if filename = strings.TrimSpace(filename); filename == "" {
		filename = fmt.Sprintf("screenshot_%d.png", time.Now().UnixNano())
	}
	if !strings.HasSuffix(strings.ToLower(filename), ".png") {
		filename += ".png"
	}
	if file, err = saveArtifact(dir, filename, png); err != nil {
		return "", nil, 0, 0, err
	}
	return file, png, width, height, nil
}

// TableInfo is one table of a pulled SQLite database.
type TableInfo struct {
	Name string `json:"name"`
	Rows int64  `json:"rows"`
}

// PulledFile is one file taken out of an app's private directory.
type PulledFile struct {
	File    string      `json:"file"`
	Kind    string      `json:"kind"` // sqlite | sqlite-wal | sqlite-shm | prefs | files
	Bytes   int64       `json:"bytes"`
	Storage string      `json:"storage,omitempty"` // ce | de: which of the app's two storages it came from
	Tables  []TableInfo `json:"tables,omitempty"`
	Note    string      `json:"note,omitempty"`
}

var (
	dbFileRe = regexp.MustCompile(`(?i)\.(db|sqlite|sqlite3)$`)
	dbTrioRe = regexp.MustCompile(`(?i)\.(db|sqlite|sqlite3)(-wal|-shm)$`)
)

// appStorage is one place an app's private files live.
type appStorage struct {
	dir   string // on the device
	label string // as reported with a pulled file
}

// The two storages of an app: credential-encrypted storage, then the
// device-encrypted one that exists since Android 7 and holds what an app needs
// before unlock, the preferences and databases of Settings among them. `run-as`
// lands in the app's own directory and only reaches the first.
var (
	storageCE = appStorage{dir: "/data/data", label: "ce"}
	storageDE = appStorage{dir: "/data/user_de/0", label: "de"}
)

func appStorages(mode string) []appStorage {
	if mode == "runas" {
		return []appStorage{storageCE}
	}
	return []appStorage{storageCE, storageDE}
}

// path is rel inside the app's directory on this storage.
func (s appStorage) path(pkg, rel string) string {
	return s.dir + "/" + pkg + "/" + rel
}

// PullAppData copies an app's databases (with WAL/SHM), SharedPreferences XML and
// regular files out of its private directory. Reading needs root, or a debuggable app
// that still honours `run-as`. SQLite files are inspected for table names and row
// counts on a temporary copy, so the saved evidence is never modified.
func (p *Pool) PullAppData(ctx context.Context, d Device, dir, pkg string, kinds []string, maxFiles int, maxMB int64) (string, []PulledFile, error) {
	if !pkgNameRe.MatchString(pkg) {
		return "", nil, fmt.Errorf("非法的包名 %q", pkg)
	}
	if len(kinds) == 0 {
		kinds = []string{"sqlite", "prefs"}
	}
	if maxFiles <= 0 {
		maxFiles = 20
	}
	if maxMB <= 0 {
		maxMB = 64
	}
	// Name the real cause before touching private directories: an app that is not
	// installed has nothing to pull, rooted or not.
	if out, err := p.Shell(ctx, d.Serial, "pm path "+pkg); err != nil || !strings.HasPrefix(strings.TrimSpace(out), "package:") {
		return "", nil, fmt.Errorf("应用 %s 未安装", pkg)
	}
	mode, _ := p.rootMode(ctx, d)
	if mode == "" {
		if _, err := p.Shell(ctx, d.Serial, "run-as "+pkg+" id"); err == nil {
			mode = "runas"
		} else {
			return "", nil, errors.New("无法读取应用私有目录：需要 root（su -c），或可调试应用（run-as）")
		}
	}
	outDir := filepath.Join(dir, "device", pkg)
	var files []PulledFile
	var problems []string
	for _, kind := range kinds {
		rel, err := appRel(kind)
		if err != nil {
			return "", nil, err
		}
		listed, capped := false, false
		seen := map[string]bool{}
		for _, storage := range appStorages(mode) {
			names, err := p.appList(ctx, d, mode, storage, pkg, rel)
			if err != nil {
				// A directory the storage lacks is no problem: the other one may hold it.
				if !isExitErr(err) {
					listed = true
					problems = append(problems, fmt.Sprintf("%s: %v", kind, trimErr(err)))
				}
				continue
			}
			listed = true
			for _, name := range names {
				if seen[name] {
					continue
				}
				seen[name] = true
				if len(files) >= maxFiles {
					if !capped {
						problems = append(problems, fmt.Sprintf("已达 max_files=%d，停止", maxFiles))
						capped = true
					}
					break
				}
				pulled, perr := p.pullOne(ctx, d, mode, storage, pkg, appFilePath(rel, name), outDir, maxMB)
				if perr != nil {
					problems = append(problems, perr.Error())
					continue
				}
				files = append(files, pulled)
			}
		}
		if !listed {
			problems = append(problems, fmt.Sprintf("%s: 应用没有 %s 目录", kind, rel))
		}
	}
	// Databases are inspected once every file is on disk: until then a WAL can hold
	// the whole schema.
	for i := range files {
		if files[i].Kind == "sqlite" {
			files[i].Tables, files[i].Note = inspectSQLite(files[i].File)
		}
	}
	return outDir, files, joinProblems(problems)
}

func appRel(kind string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sqlite", "databases":
		return "databases", nil
	case "prefs", "shared_prefs":
		return "shared_prefs", nil
	case "files":
		return "files", nil
	}
	return "", fmt.Errorf("未知的类型 %q（可选 sqlite、prefs、files）", kind)
}

func trimErr(err error) string {
	s := strings.TrimSpace(err.Error())
	return clipText(s, 160)
}

func joinProblems(problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

// appList lists file names under an app's private subdirectory (recursively for
// `files`). Only plain relative paths are returned; anything that could escape the
// directory, or that a line-based listing cannot tell apart, is dropped.
func (p *Pool) appList(ctx context.Context, d Device, mode string, storage appStorage, pkg, rel string) ([]string, error) {
	base := storage.dir + "/" + pkg
	var cmd string
	switch {
	case mode == "adb" && rel == "files":
		cmd = "cd " + base + " && find files -type f 2>/dev/null | head -n 200"
	case mode == "adb":
		cmd = "ls -1 " + base + "/" + rel
	case mode == "su" && rel == "files":
		cmd = suWrap("cd " + base + " && find files -type f 2>/dev/null | head -n 200")
	case mode == "su":
		cmd = suWrap("ls -1 " + base + "/" + rel)
	case mode == "runas" && rel == "files":
		cmd = "run-as " + pkg + " sh -c 'find files -type f 2>/dev/null | head -n 200'"
	case mode == "runas":
		cmd = "run-as " + pkg + " ls -1 " + rel
	default:
		return nil, errors.New("no access")
	}
	out, err := p.Shell(ctx, d.Serial, cmd)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		name := strings.TrimRight(line, "\r")
		if name == "" {
			continue
		}
		// The plain listings hold file names only; dot files there are left alone.
		if rel != "files" && strings.HasPrefix(name, ".") {
			continue
		}
		if !safeAppPath(name, rel == "files") {
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// safeAppPath reports whether a listed name is a relative path out of plain
// segments: no control character (a name with a newline or NUL shows up as broken
// listing lines), no leading slash, no empty, `.` or `..` segment. Without dirs
// only a single segment passes.
func safeAppPath(name string, dirs bool) bool {
	if name == "" || strings.HasPrefix(name, "/") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if !dirs {
		return !strings.Contains(name, "/")
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// appFilePath is the path of a listed file inside the app's directory on a storage.
// The `files` listing is already relative to it; the others name a directory.
func appFilePath(rel, name string) string {
	if rel == "files" {
		return name
	}
	return rel + "/" + name
}

// pullOne reads one file into outDir and inspects it when it is a SQLite database.
func (p *Pool) pullOne(ctx context.Context, d Device, mode string, storage appStorage, pkg, rel, outDir string, maxMB int64) (PulledFile, error) {
	var pf PulledFile
	if !safeAppPath(rel, true) {
		return pf, fmt.Errorf("%s: 非法路径", rel)
	}
	kind := "files"
	switch {
	case strings.HasPrefix(rel, "databases/"):
		kind = "sqlite"
		if m := dbTrioRe.FindStringSubmatch(rel); m != nil {
			kind = "sqlite" + strings.ToLower(m[2])
		} else if !dbFileRe.MatchString(rel) {
			kind = "files"
		}
	case strings.HasPrefix(rel, "shared_prefs/"):
		kind = "prefs"
	}
	size, err := p.appSize(ctx, d, mode, storage, pkg, rel)
	if err != nil {
		return pf, fmt.Errorf("%s: %v", rel, trimErr(err))
	}
	if size > maxMB*1024*1024 {
		return pf, fmt.Errorf("%s: %d 字节超过 max_mb=%d，已跳过", rel, size, maxMB)
	}
	data, err := p.appRead(ctx, d, mode, storage, pkg, rel)
	if err != nil {
		return pf, fmt.Errorf("%s: %v", rel, trimErr(err))
	}
	name := safeFilename(filepath.Base(rel))
	if name == "" {
		return pf, fmt.Errorf("%s: 非法文件名", rel)
	}
	// Files listed under `files` keep their subdirectories; the destination must
	// still be inside outDir whatever the listing said.
	dest := filepath.Join(outDir, filepath.FromSlash(filepath.Dir(rel)), name)
	if inside, err := filepath.Rel(outDir, dest); err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) {
		return pf, fmt.Errorf("%s: 路径超出输出目录", rel)
	}
	path, err := saveArtifact(filepath.Dir(dest), filepath.Base(dest), data)
	if err != nil {
		return pf, err
	}
	label := storage.label
	if mode == "runas" {
		label = ""
	}
	pf = PulledFile{File: path, Kind: kind, Bytes: int64(len(data)), Storage: label}
	return pf, nil
}

// appRead reads a file inside the app's directory on the given storage. The name
// comes from the app's own directory and is untrusted: it is quoted as one shell
// word (under `su -c` for the inner shell too) and `--` keeps a leading dash from
// being read as an option.
func (p *Pool) appRead(ctx context.Context, d Device, mode string, storage appStorage, pkg, rel string) ([]byte, error) {
	switch mode {
	case "adb":
		return p.adbOutput(ctx, pullTimeout, "-s", d.Serial, "exec-out", "cat -- "+shellQuote(storage.path(pkg, rel)))
	case "su":
		return p.adbOutput(ctx, pullTimeout, "-s", d.Serial, "exec-out", suWrap("cat -- "+shellQuote(storage.path(pkg, rel))))
	case "runas":
		return p.adbOutput(ctx, pullTimeout, "-s", d.Serial, "exec-out", "run-as "+pkg+" cat -- "+shellQuote(rel))
	}
	return nil, errors.New("no access")
}

// appSize reports a private file's size in bytes, read like appRead does.
func (p *Pool) appSize(ctx context.Context, d Device, mode string, storage appStorage, pkg, rel string) (int64, error) {
	var cmd string
	switch mode {
	case "adb":
		cmd = "stat -c %s -- " + shellQuote(storage.path(pkg, rel))
	case "su":
		cmd = suWrap("stat -c %s -- " + shellQuote(storage.path(pkg, rel)))
	case "runas":
		cmd = "run-as " + pkg + " stat -c %s -- " + shellQuote(rel)
	default:
		return 0, errors.New("no access")
	}
	out, err := p.Shell(ctx, d.Serial, cmd)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(firstLine(out), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("无法解析文件大小 %q", firstLine(out))
	}
	return n, nil
}

// inspectSQLite lists tables and row counts of a database together with its WAL and
// SHM sidecars. It works on a temporary copy: opening a WAL database can checkpoint
// it, and the saved file is evidence.
func inspectSQLite(path string) (tables []TableInfo, note string) {
	tmp, err := os.MkdirTemp("", "artex-db-*")
	if err != nil {
		return nil, err.Error()
	}
	defer os.RemoveAll(tmp)
	const base = "db.sqlite"
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(path + suffix)
		if err != nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(tmp, base+suffix), data, 0o600); err != nil {
			return nil, err.Error()
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(tmp, base))
	if err != nil {
		return nil, err.Error()
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, "无法读取（可能已加密或不是 SQLite 数据库）: " + trimErr(err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			break
		}
		names = append(names, name)
	}
	rows.Close()
	for _, name := range names {
		var n int64
		if err := db.QueryRow(`SELECT COUNT(*) FROM "` + strings.ReplaceAll(name, `"`, `""`) + `"`).Scan(&n); err != nil {
			continue
		}
		tables = append(tables, TableInfo{Name: name, Rows: n})
	}
	return tables, ""
}
