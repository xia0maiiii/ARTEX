package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// TestReseedWorkerAndPentestPromptsDropOperationBan: the worker / pentest defaults no
// longer forbid placing orders or charging on their own (the boundary is the user's
// explicit 【操作约束】), and an existing database still on the previous default gets
// the new one appended as a version while the old text stays in history. A database
// already on the current default is left alone, and the guarded reseed runs once.
func TestReseedWorkerAndPentestPromptsDropOperationBan(t *testing.T) {
	s, _, _ := m3Server(t)
	pg := s.m.pg
	cases := []struct {
		key, flag string
		reseed    func()
		// legacy rebuilds the previous default from the current one.
		legacy      func(tmpl string) string
		wantKept    []string
		wantDropped []string
	}{
		{
			key: "worker", flag: "worker_prompt_seed_tools_v7", reseed: s.reseedWorkerPrompt,
			legacy: func(tmpl string) string {
				return strings.Replace(tmpl,
					"4. **结构化核验**：判定业务状态时以解码后的结构化字段为准，不用全文子串匹配代替数值；",
					"4. **结构化核验与状态保护**：判定业务状态时以解码后的结构化字段为准，不用全文子串匹配代替数值；验证止于预览或确认前的无损步骤，凡不可逆或有副作用的操作（下单、扣款、删除、发送）不做；", 1)
			},
			wantKept:    []string{"以解码后的结构化字段为准", "优先在代理链路内验证", "临时代理规则用完即清", "【操作约束】"},
			wantDropped: []string{"下单、扣款、删除、发送", "验证止于预览"},
		},
		{
			key: "pentest", flag: "pentest_prompt_protocol_tools_v1", reseed: s.reseedPentestPrompt,
			legacy: func(tmpl string) string {
				return strings.Replace(tmpl,
					"（判定状态以结构化字段为准、临时规则用完以 mitm_rule_delete 清理）",
					"（判定状态以结构化字段为准、不做不可逆副作用操作、临时规则用完以 mitm_rule_delete 清理）", 1)
			},
			wantKept:    []string{"判定状态以结构化字段为准", "mitm_rule_delete"},
			wantDropped: []string{"不做不可逆副作用操作", "不可逆"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			a, err := pg.GetAgentByKey(tc.key)
			if err != nil || a == nil {
				t.Skipf("%s agent not seeded: %v", tc.key, err)
			}
			tmpl := agent.BuiltinPromptSeeds()[tc.key]
			if tmpl == "" {
				t.Fatalf("%s has no built-in prompt seed", tc.key)
			}
			for _, want := range tc.wantKept {
				if !strings.Contains(tmpl, want) {
					t.Fatalf("%s default lost %q", tc.key, want)
				}
			}
			for _, banned := range tc.wantDropped {
				if strings.Contains(tmpl, banned) {
					t.Fatalf("%s default still carries the operation ban %q", tc.key, banned)
				}
			}
			legacy := tc.legacy(tmpl)
			if legacy == tmpl {
				t.Fatalf("fixture: the legacy %s default was not derived from the current one", tc.key)
			}

			// An upgraded database: the previous default is current and the guard is unset.
			if _, err := pg.ResetPromptToDefault(a.ID, legacy); err != nil {
				t.Fatal(err)
			}
			if err := pg.SetSetting(tc.flag, "false"); err != nil {
				t.Fatal(err)
			}
			before, err := pg.ListPromptVersions(a.ID)
			if err != nil {
				t.Fatal(err)
			}
			tc.reseed()
			if cur, _ := pg.CurrentPrompt(a.ID); cur != tmpl {
				t.Fatalf("%s prompt after reseed is not the current default", tc.key)
			}
			after, err := pg.ListPromptVersions(a.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != len(before)+1 {
				t.Fatalf("%s prompt history: %d → %d versions, want exactly one appended", tc.key, len(before), len(after))
			}
			kept := false
			for _, v := range after {
				if v.Template == legacy {
					kept = true
				}
			}
			if !kept {
				t.Fatalf("%s: the previous default was dropped from the prompt history", tc.key)
			}
			if v, _, _ := pg.GetSetting(tc.flag); v != "true" {
				t.Fatalf("%s reseed flag = %q, want true", tc.key, v)
			}

			// Guarded: a second run changes nothing.
			tc.reseed()
			if again, _ := pg.ListPromptVersions(a.ID); len(again) != len(after) {
				t.Fatalf("%s: guarded reseed appended another version", tc.key)
			}
			// A fresh database is already on the default: even with the guard unset the
			// reseed must not add a duplicate version.
			if err := pg.SetSetting(tc.flag, "false"); err != nil {
				t.Fatal(err)
			}
			tc.reseed()
			if again, _ := pg.ListPromptVersions(a.ID); len(again) != len(after) {
				t.Fatalf("%s: reseed on the current default appended a duplicate version", tc.key)
			}
		})
	}
}
