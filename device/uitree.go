package device

import (
	"encoding/json"
	"errors"
	"html"
	"regexp"
	"strconv"
	"strings"
)

// UINode is one element of a `uiautomator dump` tree, in document order. Center is the
// pixel to tap; Bounds are [x1, y1, x2, y2].
type UINode struct {
	I             int    `json:"i"`
	Depth         int    `json:"depth"`
	Text          string `json:"text,omitempty"`
	ResourceID    string `json:"resource_id,omitempty"`
	Class         string `json:"class,omitempty"`
	Desc          string `json:"desc,omitempty"`
	Pkg           string `json:"pkg,omitempty"`
	Bounds        [4]int `json:"bounds"`
	Center        [2]int `json:"center"`
	Clickable     bool   `json:"clickable,omitempty"`
	LongClickable bool   `json:"long_clickable,omitempty"`
	Enabled       bool   `json:"enabled"`
	Focusable     bool   `json:"focusable,omitempty"`
	Scrollable    bool   `json:"scrollable,omitempty"`
	Checkable     bool   `json:"checkable,omitempty"`
	Checked       bool   `json:"checked,omitempty"`
	Selected      bool   `json:"selected,omitempty"`
}

var (
	nodeTagRe = regexp.MustCompile(`<(/?)node\b([^>]*?)(/?)>`)
	attrRe    = regexp.MustCompile(`([\w:-]+)="([^"]*)"`)
	boundsRe  = regexp.MustCompile(`\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]`)
)

// ParseUIXML parses the XML that `uiautomator dump` writes. It reads only `<node>`
// tags, so a stray unescaped character inside an attribute cannot abort the whole tree.
func ParseUIXML(data []byte) ([]UINode, error) {
	s := string(data)
	if !strings.Contains(s, "<node") {
		if strings.Contains(s, "ERROR") || strings.TrimSpace(s) == "" {
			return nil, errors.New("uiautomator 未返回控件树: " + clipText(strings.TrimSpace(s), 200))
		}
		return nil, errors.New("响应中没有 <node> 元素")
	}
	var nodes []UINode
	depth := 0
	for _, m := range nodeTagRe.FindAllStringSubmatch(s, -1) {
		if m[1] == "/" { // closing tag
			if depth > 0 {
				depth--
			}
			continue
		}
		n := UINode{I: len(nodes), Depth: depth}
		for _, a := range attrRe.FindAllStringSubmatch(m[2], -1) {
			v := html.UnescapeString(a[2])
			switch a[1] {
			case "text":
				n.Text = v
			case "resource-id":
				n.ResourceID = v
			case "class":
				n.Class = v
			case "content-desc":
				n.Desc = v
			case "package":
				n.Pkg = v
			case "clickable":
				n.Clickable = v == "true"
			case "long-clickable":
				n.LongClickable = v == "true"
			case "enabled":
				n.Enabled = v == "true"
			case "focusable":
				n.Focusable = v == "true"
			case "scrollable":
				n.Scrollable = v == "true"
			case "checkable":
				n.Checkable = v == "true"
			case "checked":
				n.Checked = v == "true"
			case "selected":
				n.Selected = v == "true"
			case "bounds":
				if b := boundsRe.FindStringSubmatch(v); b != nil {
					for i := range 4 {
						n.Bounds[i], _ = strconv.Atoi(b[i+1])
					}
					n.Center = [2]int{(n.Bounds[0] + n.Bounds[2]) / 2, (n.Bounds[1] + n.Bounds[3]) / 2}
				}
			}
		}
		if m[3] != "/" { // self-closing tags do not open a level
			depth++
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, errors.New("控件树为空")
	}
	return nodes, nil
}

// Interactive says whether a node is something a user could act on or read: it has
// text or a description, or reacts to input.
func (n UINode) Interactive() bool {
	return n.Text != "" || n.Desc != "" || n.Clickable || n.LongClickable || n.Scrollable || n.Checkable
}

// matches reports whether the node carries the substring (case-insensitive) in any of
// its textual fields.
func (n UINode) matches(filter string) bool {
	f := strings.ToLower(filter)
	for _, v := range []string{n.Text, n.Desc, n.ResourceID, n.Class} {
		if strings.Contains(strings.ToLower(v), f) {
			return true
		}
	}
	return false
}

// idEntry is the part of a resource id after the last ':' or '/', so `title` finds
// `com.example:id/title`.
func idEntry(id string) string {
	if i := strings.LastIndexAny(id, ":/"); i >= 0 {
		return id[i+1:]
	}
	return id
}

// FindNodes matches nodes by text and/or resource id. Exact text matches come first,
// then case-insensitive substrings; resource ids match whole or by entry name.
func FindNodes(nodes []UINode, text, resourceID string) []UINode {
	text = strings.TrimSpace(text)
	resourceID = strings.TrimSpace(resourceID)
	var exact, partial []UINode
	lt := strings.ToLower(text)
	for _, n := range nodes {
		exactText, subText := text == "", false
		if text != "" {
			if n.Text == text || n.Desc == text {
				exactText = true
			} else {
				subText = strings.Contains(strings.ToLower(n.Text), lt) || strings.Contains(strings.ToLower(n.Desc), lt)
			}
		}
		idOK := resourceID == "" || n.ResourceID == resourceID || idEntry(n.ResourceID) == resourceID
		if !idOK || !(exactText || subText) {
			continue
		}
		if subText && !exactText {
			partial = append(partial, n)
		} else {
			exact = append(exact, n)
		}
	}
	return append(exact, partial...)
}

// boundNodes keeps the leading nodes whose JSON fits maxBytes, always at least
// the first, and reports whether any were left out.
func boundNodes(nodes []UINode, maxBytes int) ([]UINode, bool) {
	size := 0
	for i, n := range nodes {
		b, _ := json.Marshal(n)
		size += len(b) + 1
		if size > maxBytes {
			return nodes[:max(i, 1)], true
		}
	}
	return nodes, false
}
