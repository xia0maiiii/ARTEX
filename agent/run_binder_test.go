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
	worker.SetRunBinder(func(ctx context.Context, taskID, intentID int64) (context.Context, string, func()) {
		gotTask, gotIntent = taskID, intentID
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
