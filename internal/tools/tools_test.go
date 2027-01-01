package tools

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestGeneratedSpec(t *testing.T) {
	ops, err := loadOps()
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) < 40 {
		t.Fatalf("too few operations: %d", len(ops))
	}
	for _, op := range ops {
		if op.ID == "" || op.Path == "" || op.Method == "" {
			t.Fatalf("incomplete op: %+v", op)
		}
		schema := buildSchema(op)
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("missing properties for %s", op.ID)
		}
		if _, ok := props["orgId"]; !ok {
			t.Fatalf("missing orgId for %s", op.ID)
		}
		if _, ok := props["confirm"]; ok {
			t.Fatalf("legacy confirm parameter must not be exposed on %s; policy and approval are enforced by BFF", op.ID)
		}
	}
}

func TestRegisterAllTools(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "test"}, nil)
	if err := Register(s, nil); err != nil {
		t.Fatal(err)
	}
	ops, _ := loadOps()
	t1, t2 := mcp.NewInMemoryTransports()
	if _, err := s.Connect(context.Background(), t1, nil); err != nil {
		t.Fatal(err)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test-client"}, nil)
	cs, err := c.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	count := 0
	for range cs.Tools(context.Background(), nil) {
		count++
	}
	if count != len(ops) {
		t.Fatalf("registered %d tools, want %d", count, len(ops))
	}
}
