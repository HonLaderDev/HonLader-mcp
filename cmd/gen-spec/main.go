// Command gen-spec extracts MCP tool definitions from the Console BFF OpenAPI contract.
//
// gen-spec 从 Console BFF 的 OpenAPI 契约提取 MCP 工具定义，避免手写字段漂移。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Param describes one path or query parameter.
//
// Param 描述一个路径或查询参数。
type Param struct {
	Name     string         `json:"name"`
	In       string         `json:"in"`
	Required bool           `json:"required"`
	Schema   map[string]any `json:"schema"`
	Desc     string         `json:"description,omitempty"`
}

// Op describes one generated MCP tool.
//
// Op 描述一个生成的 MCP 工具。
type Op struct {
	ID       string         `json:"id"`
	Method   string         `json:"method"`
	Path     string         `json:"path"`
	Summary  string         `json:"summary"`
	Tag      string         `json:"tag"`
	Params   []Param        `json:"params,omitempty"`
	Body     map[string]any `json:"body,omitempty"`
	HighRisk bool           `json:"highRisk"`
}

func main() {
	in := flag.String("in", "../HonLader-console-bff/openapi/openapi.bundle.yaml", "OpenAPI source")
	out := flag.String("out", "internal/tools/spec.json", "generated tool spec")
	flag.Parse()

	raw, err := os.ReadFile(*in)
	if err != nil {
		fail(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		fail(err)
	}
	components := asMap(doc["components"])
	schemas := asMap(components["schemas"])
	parameters := asMap(components["parameters"])

	paths := asMap(doc["paths"])
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var ops []Op
	for _, p := range keys {
		item := asMap(paths[p])
		common := paramsOf(item["parameters"], parameters)
		for _, method := range []string{"get", "post", "put", "patch", "delete"} {
			opMap, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			id := str(opMap["operationId"])
			if id == "" {
				fail(fmt.Errorf("missing operationId for %s %s", method, p))
			}
			if strings.HasPrefix(p, "/auth/login/") || p == "/auth/logout" {
				continue
			}
			all := append([]Param{}, common...)
			all = append(all, paramsOf(opMap["parameters"], parameters)...)
			desc := strings.TrimSpace(str(opMap["description"]))
			op := Op{
				ID:       id,
				Method:   strings.ToUpper(method),
				Path:     p,
				Summary:  english(str(opMap["summary"]), desc),
				Tag:      firstTag(opMap["tags"]),
				Params:   all,
				HighRisk: method != "get" || strings.Contains(desc, "高风险"),
			}
			if body := asMap(opMap["requestBody"]); len(body) > 0 {
				content := asMap(body["content"])
				jsonBody := asMap(content["application/json"])
				if s := asMap(jsonBody["schema"]); len(s) > 0 {
					op.Body = resolve(s, schemas, 0)
				}
			}
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })

	data, err := json.MarshalIndent(ops, "", "  ")
	if err != nil {
		fail(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("generated %d tools into %s\n", len(ops), *out)
}

// resolve inlines local $ref schemas with cycle protection.
//
// resolve 展开本地 $ref，并带环检测。
func resolve(node map[string]any, schemas map[string]any, depth int) map[string]any {
	if depth > 16 {
		return map[string]any{"type": "object"}
	}
	if ref := str(node["$ref"]); ref != "" {
		name := strings.TrimPrefix(ref, "#/components/schemas/")
		if target, ok := schemas[name].(map[string]any); ok {
			out := resolve(target, schemas, depth+1)
			for k, v := range node {
				if k != "$ref" {
					out[k] = v
				}
			}
			return out
		}
	}
	out := map[string]any{}
	for k, v := range node {
		if k == "description" {
			if s, ok := v.(string); ok {
				out[k] = english(s, "")
				continue
			}
		}
		switch val := v.(type) {
		case map[string]any:
			if k == "properties" || k == "items" || k == "additionalProperties" {
				out[k] = resolve(val, schemas, depth+1)
			} else {
				out[k] = resolve(val, schemas, depth)
			}
		case []any:
			arr := make([]any, 0, len(val))
			for _, elem := range val {
				if m, ok := elem.(map[string]any); ok {
					arr = append(arr, resolve(m, schemas, depth+1))
				} else {
					arr = append(arr, elem)
				}
			}
			out[k] = arr
		default:
			out[k] = v
		}
	}
	return out
}

func paramsOf(raw any, components map[string]any) []Param {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []Param
	for _, item := range arr {
		m := asMap(item)
		if ref := str(m["$ref"]); ref != "" {
			name := strings.TrimPrefix(ref, "#/components/parameters/")
			merged := asMap(components[name])
			for k, v := range m {
				if k != "$ref" {
					merged[k] = v
				}
			}
			m = merged
		}
		if str(m["in"]) == "header" || str(m["name"]) == "" {
			continue
		}
		out = append(out, Param{
			Name:     str(m["name"]),
			In:       str(m["in"]),
			Required: b(m["required"]),
			Schema:   asMap(m["schema"]),
			Desc:     english(str(m["description"]), ""),
		})
	}
	return out
}

// english turns "ZH: ... / EN: ..." into the English half.
//
// english 把 "ZH: ... / EN: ..." 转成英文部分。
func english(s, fallback string) string {
	if i := strings.Index(s, " / EN: "); i >= 0 {
		return strings.TrimSpace(s[i+len(" / EN: "):])
	}
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return strings.TrimSpace(s)
}

func firstTag(raw any) string {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return "Console"
	}
	return str(arr[0])
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
func str(v any) string {
	s, _ := v.(string)
	return s
}
func b(v any) bool {
	x, _ := v.(bool)
	return x
}
func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
