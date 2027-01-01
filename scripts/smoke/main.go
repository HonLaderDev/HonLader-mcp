// Command smoke verifies the MCP server over real stdio transport.
//
// smoke 通过真实 stdio 传输验证 MCP 服务器：列举工具并调用指定工具。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"list"}
	}
	cmd := exec.Command("./bin/honlader-mcp")
	cmd.Env = os.Environ()
	cmd.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "smoke", Version: "0.1.0"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer cs.Close()

	if args[0] == "list" {
		for t := range cs.Tools(context.Background(), nil) {
			fmt.Println(t.Name, "-", t.Description)
		}
		return
	}
	input := map[string]any{}
	if len(args) > 1 {
		if err := json.Unmarshal([]byte(args[1]), &input); err != nil {
			log.Fatal(err)
		}
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: args[0], Arguments: input})
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			fmt.Println(tc.Text)
		}
	}
}
