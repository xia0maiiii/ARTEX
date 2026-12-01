package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

type binderKey struct{}

// binderProvider asks for one tool call and then finishes, recording every system
// prompt it is given.
type binderProvider struct {
	turn    int
	systems []string
	tool    string
	input   string
}

func (p *binderProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.turn++
	p.systems = append(p.systems, strings.Join(req.System, "\n"))
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if p.turn == 1 {
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "call-1", ToolName: p.tool},
			{Type: llm.SEToolInputJSON, Text: p.input},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *binderProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// Real PostgreSQL + SDK hooks: a worker run's tools see the ctx its binder returns,
// the binder's block is part of the system prompt, and release runs once when the
// run ends.
func TestWorkerRunBinderBindsToolsPromptAndRelease(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("验证 run 绑定", "验证 run 绑定")
	if err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(expID)
	taskID := fmt.Sprint(expID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})

	const probeName = "RunBinderProbe"
	provider := &binderProvider{tool: probeName, input: `{}`}
	var saw any
	probe := tool.Build(tool.Spec{Name: probeName, Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			saw = ctx.Value(binderKey{})
			return tool.Text("probe ran"), nil
		},
	})

	var gotTask, gotIntent int64
	released := 0
	worker := NewWorker(provider, "test-model", t.TempDir(), nil, 0, 3, probe)
	worker.SetRunBinder(func(ctx context.Context, run RunRef) (context.Context, string, func()) {
		gotTask, gotIntent = run.TaskID, run.IntentID
		return context.WithValue(ctx, binderKey{}, "bound"), "\n\n**设备池**：BOUND_BLOCK", func() { released++ }
	})
	intentPayload := map[string]any{"summary": "验证绑定"}
	intentID, err := ts.AddNode("intent", intentPayload, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	rawIntent, _ := json.Marshal(intentPayload)
	ctx := intercept.WithTaskContext(t.Context(), taskID, "test-agent", nil)
	ic := intercept.New(d)
	if _, _, err = worker.Execute(ctx, "test-agent", expID, nil, ts, &db.Node{ID: intentID, Payload: rawIntent}, guard.NewWithInterceptor(ic).Hooks(), nil, nil, nil); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if saw != "bound" {
		t.Fatalf("tool saw ctx value %v, want the binder's", saw)
	}
	if gotTask != expID || gotIntent != intentID {
		t.Fatalf("binder called with task %d intent %d, want %d %d", gotTask, gotIntent, expID, intentID)
	}
	if released != 1 {
		t.Fatalf("release ran %d times, want exactly once when the run ends", released)
	}
	if len(provider.systems) < 2 {
		t.Fatalf("provider turns = %d, want a tool call and a final answer", len(provider.systems))
	}
	for i, system := range provider.systems {
		if !strings.Contains(system, "BOUND_BLOCK") {
			t.Fatalf("turn %d system prompt lacks the binder block:\n%s", i, system)
		}
	}
}

// probeTool is a tool that records the ctx it is called with; installProbe makes
// it the agent's one extra tool.
func installProbe(t *testing.T) (tool.CoreTool, *any) {
	t.Helper()
	var saw any
	probe := tool.Build(tool.Spec{Name: "RunBinderProbe", Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			saw = ctx.Value(binderKey{})
			return tool.Text("probe ran"), nil
		},
	})
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment = func(context.Context, string) ([]tool.CoreTool, DeferredInfo, func()) {
		return []tool.CoreTool{probe}, DeferredInfo{}, nil
	}
	ToolResolve = nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	return probe, &saw
}

// checkBoundRun asserts that every turn saw the bound ctx and prompt and that
// release ran once per turn.
func checkBoundRun(t *testing.T, systems []string, saw any, released, turns int) {
	t.Helper()
	if saw != "bound" {
		t.Fatalf("tool saw ctx value %v, want the binder's", saw)
	}
	if released != turns {
		t.Fatalf("release ran %d times, want once per turn (%d)", released, turns)
	}
	if len(systems) < turns {
		t.Fatalf("provider turns = %d, want at least %d", len(systems), turns)
	}
	for i, system := range systems {
		if !strings.Contains(system, "BOUND_BLOCK") {
			t.Fatalf("turn %d system prompt lacks the binder block:\n%s", i, system)
		}
	}
}

// A chat turn of any agent served by the chat page — pentest and auto among
// them — runs with its binder's ctx and prompt, and the release runs when the
// turn ends: a device it leased is given back before the next turn, so the
// conversation can never lock itself out of the pool.
func TestChatRunBinderBindsToolsPromptAndRelease(t *testing.T) {
	probe, saw := installProbe(t)
	provider := &binderProvider{tool: probe.Name(), input: `{}`}
	var runs []RunRef
	released := 0
	chat := NewChatAgent(provider, "test-model", t.TempDir(), nil, 0)
	chat.SetRunBinder(func(ctx context.Context, run RunRef) (context.Context, string, func()) {
		runs = append(runs, run)
		return context.WithValue(ctx, binderKey{}, "bound"), "\n\n**设备池**：BOUND_BLOCK", func() { released++ }
	})
	for _, agentKey := range []string{"pentest", "auto"} {
		if _, err := chat.Chat(t.Context(), agentKey, "sess-1", "hello", 3, 0, false, nil); err != nil {
			t.Fatalf("chat %s: %v", agentKey, err)
		}
	}
	checkBoundRun(t, provider.systems, *saw, released, 2)
	if len(runs) != 2 || runs[0] != (RunRef{AgentKey: "pentest", SessionID: "sess-1"}) || runs[1] != (RunRef{AgentKey: "auto", SessionID: "sess-1"}) {
		t.Fatalf("binder runs = %+v", runs)
	}
}

// Real PostgreSQL + SDK hooks: a main-agent turn binds like a worker run — the
// tools see the binder's ctx, the block is in the prompt, release runs once.
func TestMainAgentRunBinderBindsToolsPromptAndRelease(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("验证主 agent 绑定", "验证主 agent 绑定")
	if err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(expID)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })

	probe, saw := installProbe(t)
	provider := &binderProvider{tool: probe.Name(), input: `{}`}
	var got RunRef
	released := 0
	main := NewMainAgent(provider, "test-model", t.TempDir(), nil, 0, 3)
	main.SetRunBinder(func(ctx context.Context, run RunRef) (context.Context, string, func()) {
		got = run
		return context.WithValue(ctx, binderKey{}, "bound"), "\n\n**设备池**：BOUND_BLOCK", func() { released++ }
	})
	if _, err := main.Chat(t.Context(), expID, 0, nil, ts, "目标", "看看设备", nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("chat: %v", err)
	}
	checkBoundRun(t, provider.systems, *saw, released, 1)
	if got != (RunRef{AgentKey: "mainagent", TaskID: expID}) {
		t.Fatalf("binder called with %+v, want the task of the turn", got)
	}
}
