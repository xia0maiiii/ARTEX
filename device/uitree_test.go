package device

import "testing"

func TestParseUIXML(t *testing.T) {
	nodes, err := ParseUIXML([]byte(sampleUIXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 5 {
		t.Fatalf("nodes = %d, want 5", len(nodes))
	}
	root := nodes[0]
	if root.Depth != 0 || root.ResourceID != "com.example:id/toolbar" || root.Interactive() || root.Bounds != [4]int{0, 0, 1080, 2400} {
		t.Fatalf("root = %+v", root)
	}
	upgrade := nodes[1]
	if upgrade.Text != "Upgrade" || upgrade.Center != [2]int{250, 250} || !upgrade.Clickable || !upgrade.Enabled ||
		upgrade.Depth != 1 || upgrade.Class != "android.widget.Button" || upgrade.Pkg != "com.example" || upgrade.I != 1 {
		t.Fatalf("upgrade = %+v", upgrade)
	}
	if plan := nodes[2]; plan.Text != "Pro plan & more" || !plan.Selected || !plan.Interactive() {
		t.Fatalf("plan = %+v", plan)
	}
	if price := nodes[3]; price.Desc != "Price $9.99" || price.Center != [2]int{540, 540} || !price.Interactive() {
		t.Fatalf("price = %+v", price)
	}
	if now := nodes[4]; now.ResourceID != "com.example:id/upgrade_now" || !now.LongClickable || now.Depth != 1 {
		t.Fatalf("upgrade_now = %+v", now)
	}
	if !nodes[2].matches("TEXTVIEW") || !nodes[2].matches("plan") || nodes[0].matches("nothing-here") {
		t.Fatal("matches() disagrees with the node's fields")
	}
}

func TestParseUIXMLErrors(t *testing.T) {
	for _, in := range []string{"", "ERROR: could not get idle state.", "<hierarchy rotation=\"0\" />"} {
		if _, err := ParseUIXML([]byte(in)); err == nil {
			t.Fatalf("ParseUIXML(%q) must fail", in)
		}
	}
}

func TestFindNodesOrdersExactBeforeSubstring(t *testing.T) {
	nodes, err := ParseUIXML([]byte(sampleUIXML))
	if err != nil {
		t.Fatal(err)
	}
	ids := func(ns []UINode) []string {
		out := make([]string, len(ns))
		for i, n := range ns {
			out[i] = idEntry(n.ResourceID)
		}
		return out
	}
	if got := ids(FindNodes(nodes, "Upgrade", "")); len(got) != 2 || got[0] != "upgrade_btn" || got[1] != "upgrade_now" {
		t.Fatalf("text matches = %v", got)
	}
	if got := ids(FindNodes(nodes, "UPGRADE", "")); len(got) != 2 {
		t.Fatalf("text match must be case-insensitive: %v", got)
	}
	if got := ids(FindNodes(nodes, "", "upgrade_now")); len(got) != 1 || got[0] != "upgrade_now" {
		t.Fatalf("id entry match = %v", got)
	}
	if got := ids(FindNodes(nodes, "", "com.example:id/plan")); len(got) != 1 || got[0] != "plan" {
		t.Fatalf("full id match = %v", got)
	}
	// Both criteria must hold: "upgrade" as a substring only on the upgrade_now node.
	if got := ids(FindNodes(nodes, "upgrade", "upgrade_now")); len(got) != 1 || got[0] != "upgrade_now" {
		t.Fatalf("combined match = %v", got)
	}
	if got := ids(FindNodes(nodes, "Upgrade", "plan")); len(got) != 0 {
		t.Fatalf("non-matching combination = %v", got)
	}
	if got := FindNodes(nodes, "missing", ""); len(got) != 0 {
		t.Fatalf("missing text matched: %v", got)
	}
}
