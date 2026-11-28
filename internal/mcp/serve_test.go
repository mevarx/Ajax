package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testReport = `{"schema_version":1,"verdict":"blocked","scope":"staged","check":"secrets.github-token-format","findings":[{"rule":"secrets.github-token-format","path":"a.go","line":1,"remediation":"remove"}]}`
	oid40a     = "0123456789abcdef0123456789abcdef01234567"
	oid40b     = "89abcdef0123456789abcdef0123456789abcdef"
	oid64a     = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	oid64b     = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

type wireError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type wireResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *wireError      `json:"error"`
}

type toolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func frame(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return string(raw) + "\n"
}

func request(id any, method string, params any) map[string]any {
	m := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	return m
}

func notification(method string, params any) map[string]any {
	m := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		m["params"] = params
	}
	return m
}

func initializeFrame(version string) map[string]any {
	return request(1, "initialize", map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "fixture", "version": "1"},
	})
}

func decodeResponses(t *testing.T, output string) []wireResponse {
	t.Helper()
	var responses []wireResponse
	for _, line := range strings.Split(strings.TrimSuffix(output, "\n"), "\n") {
		if line == "" {
			continue
		}
		var response wireResponse
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("protocol line is not JSON: %q: %v", line, err)
		}
		if response.JSONRPC != "2.0" {
			t.Fatalf("response is not JSON-RPC 2.0: %q", line)
		}
		if response.Result == nil && response.Error == nil {
			t.Fatalf("response has neither result nor error: %q", line)
		}
		if response.Result != nil && response.Error != nil {
			t.Fatalf("response has both result and error: %q", line)
		}
		responses = append(responses, response)
	}
	return responses
}

func findResponse(t *testing.T, responses []wireResponse, id string) wireResponse {
	t.Helper()
	for _, response := range responses {
		if string(response.ID) == id {
			return response
		}
	}
	t.Fatalf("no response for id %s in %+v", id, responses)
	return wireResponse{}
}

func decodeToolResult(t *testing.T, response wireResponse) toolResult {
	t.Helper()
	if response.Error != nil {
		t.Fatalf("expected tool result, got error: %+v", response.Error)
	}
	var result toolResult
	if err := json.Unmarshal(response.Result, &result); err != nil {
		t.Fatalf("decode tool result: %v", err)
	}
	return result
}

func serveFixture(t *testing.T, input string, review func(context.Context, string, string) (json.RawMessage, error)) ([]wireResponse, error) {
	t.Helper()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := Serve(ctx, strings.NewReader(input), &out, review)
	return decodeResponses(t, out.String()), err
}

func TestServeProtocolFlow(t *testing.T) {
	var calls []string
	review := func(_ context.Context, base, head string) (json.RawMessage, error) {
		calls = append(calls, base+"|"+head)
		return json.RawMessage(testReport), nil
	}
	input := frame(t, initializeFrame("2025-06-18")) +
		frame(t, notification("notifications/initialized", nil)) +
		frame(t, request(2, "tools/list", nil)) +
		frame(t, request("call-1", "tools/call", map[string]any{"name": "review_staged", "arguments": map[string]any{}}))
	responses, err := serveFixture(t, input, review)
	if err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	if len(responses) != 3 {
		t.Fatalf("want 3 responses, got %d: %+v", len(responses), responses)
	}

	init := findResponse(t, responses, "1")
	var initResult struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Instructions string `json:"instructions"`
	}
	if init.Error != nil || json.Unmarshal(init.Result, &initResult) != nil {
		t.Fatalf("bad initialize result: %+v", init)
	}
	if initResult.ProtocolVersion != "2025-06-18" {
		t.Fatalf("protocol version not echoed: %q", initResult.ProtocolVersion)
	}
	if _, ok := initResult.Capabilities["tools"]; !ok {
		t.Fatalf("tools capability missing: %+v", initResult.Capabilities)
	}
	if initResult.ServerInfo.Name != "ajax" || initResult.ServerInfo.Version == "" {
		t.Fatalf("bad serverInfo: %+v", initResult.ServerInfo)
	}
	if !strings.Contains(initResult.Instructions, "working directory") {
		t.Fatalf("initialize instructions should name the fixed workspace: %q", initResult.Instructions)
	}

	list := findResponse(t, responses, "2")
	var listResult struct {
		Tools []struct {
			Name        string         `json:"name"`
			Title       string         `json:"title"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
			Annotations map[string]any `json:"annotations"`
		} `json:"tools"`
	}
	if list.Error != nil || json.Unmarshal(list.Result, &listResult) != nil {
		t.Fatalf("bad tools/list result: %+v", list)
	}
	if len(listResult.Tools) != 2 || listResult.Tools[0].Name != "review_staged" || listResult.Tools[1].Name != "review_range" {
		t.Fatalf("unexpected tools: %+v", listResult.Tools)
	}
	for _, tool := range listResult.Tools {
		if tool.Description == "" || tool.InputSchema["type"] != "object" || tool.InputSchema["additionalProperties"] != false {
			t.Fatalf("tool schema is not closed: %+v", tool)
		}
		if tool.Annotations["readOnlyHint"] != true {
			t.Fatalf("tool is not marked read-only: %+v", tool)
		}
	}

	call := findResponse(t, responses, `"call-1"`)
	result := decodeToolResult(t, call)
	if result.IsError || len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("bad tool result: %+v", result)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatalf("tool text is not the JSON report: %v", err)
	}
	if report["verdict"] != "blocked" {
		t.Fatalf("report not returned intact: %+v", report)
	}
	if len(calls) != 1 || calls[0] != "|" {
		t.Fatalf("staged review must receive empty base/head, got %q", calls)
	}
}

func TestVersionNegotiation(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"} {
		t.Run(version, func(t *testing.T) {
			responses, err := serveFixture(t, frame(t, initializeFrame(version)), func(context.Context, string, string) (json.RawMessage, error) {
				t.Fatal("review must not run during initialize")
				return nil, nil
			})
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
			var result struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if len(responses) != 1 || json.Unmarshal(responses[0].Result, &result) != nil || result.ProtocolVersion != version {
				t.Fatalf("supported version %q not echoed: %+v", version, responses)
			}
		})
	}
	for _, version := range []string{"2026-07-28", "1900-01-01", "not-a-version"} {
		t.Run("unsupported/"+version, func(t *testing.T) {
			responses, err := serveFixture(t, frame(t, initializeFrame(version)), func(context.Context, string, string) (json.RawMessage, error) {
				return nil, nil
			})
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
			var result struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if len(responses) != 1 || responses[0].Error != nil || json.Unmarshal(responses[0].Result, &result) != nil {
				t.Fatalf("unsupported version should still initialize: %+v", responses)
			}
			if result.ProtocolVersion != latestProtocolVersion {
				t.Fatalf("unsupported version selected %q, want %q", result.ProtocolVersion, latestProtocolVersion)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		responses, err := serveFixture(t, frame(t, request(1, "initialize", map[string]any{})), func(context.Context, string, string) (json.RawMessage, error) {
			return nil, nil
		})
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
		if len(responses) != 1 || responses[0].Error == nil || responses[0].Error.Code != codeInvalidParams {
			t.Fatalf("missing protocolVersion should be invalid params: %+v", responses)
		}
	})
}

func TestRequestBeforeInitializeIsRejected(t *testing.T) {
	input := frame(t, request(1, "tools/list", nil)) +
		frame(t, request(2, "ping", nil)) +
		frame(t, initializeFrame("2025-11-25"))
	responses, err := serveFixture(t, input, func(context.Context, string, string) (json.RawMessage, error) {
		return json.RawMessage(testReport), nil
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if len(responses) != 3 {
		t.Fatalf("want 3 responses, got %+v", responses)
	}
	if responses[0].Error == nil || responses[0].Error.Code != codeNotInitialized {
		t.Fatalf("tools/list before initialize should be rejected: %+v", responses[0])
	}
	if responses[1].Error != nil || string(responses[1].Result) != "{}" {
		t.Fatalf("ping should work before initialize: %+v", responses[1])
	}
	if responses[2].Error != nil {
		t.Fatalf("initialize should succeed: %+v", responses[2])
	}
}

func TestStagedRejectsArguments(t *testing.T) {
	cases := []struct {
		name    string
		params  map[string]any
		wantErr bool
	}{
		{"omitted", map[string]any{"name": "review_staged"}, false},
		{"empty", map[string]any{"name": "review_staged", "arguments": map[string]any{}}, false},
		{"null", map[string]any{"name": "review_staged", "arguments": nil}, false},
		{"base", map[string]any{"name": "review_staged", "arguments": map[string]any{"base": oid40a}}, true},
		{"path", map[string]any{"name": "review_staged", "arguments": map[string]any{"workspace": "C:/repo"}}, true},
		{"array", map[string]any{"name": "review_staged", "arguments": []any{}}, true},
		{"string", map[string]any{"name": "review_staged", "arguments": "x"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			input := frame(t, initializeFrame("2025-11-25")) + frame(t, request(2, "tools/call", tc.params))
			responses, err := serveFixture(t, input, func(context.Context, string, string) (json.RawMessage, error) {
				calls++
				return json.RawMessage(testReport), nil
			})
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
			if len(responses) != 2 {
				t.Fatalf("want 2 responses, got %+v", responses)
			}
			if tc.wantErr {
				if responses[1].Error == nil || responses[1].Error.Code != codeInvalidParams {
					t.Fatalf("arguments should be rejected: %+v", responses[1])
				}
				if calls != 0 {
					t.Fatalf("review ran despite invalid arguments")
				}
				return
			}
			if responses[1].Error != nil || calls != 1 {
				t.Fatalf("valid arguments rejected or review skipped: %+v calls=%d", responses[1], calls)
			}
		})
	}
}

func TestRangeValidation(t *testing.T) {
	valid := []struct{ base, head string }{
		{oid40a, oid40b},
		{oid64a, oid64b},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.base[:4], func(t *testing.T) {
			var got [2]string
			input := frame(t, initializeFrame("2025-11-25")) + frame(t, request(2, "tools/call", map[string]any{
				"name": "review_range",
				"arguments": map[string]any{
					"base": tc.base,
					"head": tc.head,
				},
			}))
			responses, err := serveFixture(t, input, func(_ context.Context, base, head string) (json.RawMessage, error) {
				got = [2]string{base, head}
				return json.RawMessage(testReport), nil
			})
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
			if len(responses) != 2 || responses[1].Error != nil {
				t.Fatalf("valid range rejected: %+v", responses)
			}
			if got != [2]string{tc.base, tc.head} {
				t.Fatalf("review got %q, want %q", got, [2]string{tc.base, tc.head})
			}
		})
	}

	invalid := []struct {
		name string
		args map[string]any
	}{
		{"missing-base", map[string]any{"head": oid40b}},
		{"missing-head", map[string]any{"base": oid40a}},
		{"abbreviated", map[string]any{"base": oid40a[:7], "head": oid40b}},
		{"uppercase", map[string]any{"base": strings.ToUpper(oid40a), "head": oid40b}},
		{"mixed-length", map[string]any{"base": oid40a, "head": oid64b}},
		{"short", map[string]any{"base": oid40a[:39], "head": oid40b}},
		{"long", map[string]any{"base": oid40a + "a", "head": oid40b}},
		{"non-hex", map[string]any{"base": strings.Repeat("g", 40), "head": oid40b}},
		{"prefix", map[string]any{"base": "HEAD", "head": oid40b}},
		{"path", map[string]any{"base": "../../etc/passwd", "head": oid40b}},
		{"shell", map[string]any{"base": "a; rm -rf /", "head": oid40b}},
		{"empty", map[string]any{"base": "", "head": ""}},
		{"null-base", map[string]any{"base": nil, "head": oid40b}},
		{"number-base", map[string]any{"base": 1, "head": oid40b}},
		{"extra", map[string]any{"base": oid40a, "head": oid40b, "path": "."}},
		{"repo", map[string]any{"base": oid40a, "head": oid40b, "repo": "C:/repo"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			input := frame(t, initializeFrame("2025-11-25")) + frame(t, request(2, "tools/call", map[string]any{
				"name": "review_range", "arguments": tc.args,
			}))
			responses, err := serveFixture(t, input, func(context.Context, string, string) (json.RawMessage, error) {
				calls++
				return json.RawMessage(testReport), nil
			})
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
			if len(responses) != 2 || responses[1].Error == nil || responses[1].Error.Code != codeInvalidParams {
				t.Fatalf("invalid range should be invalid params: %+v", responses)
			}
			if calls != 0 {
				t.Fatalf("review ran for invalid range")
			}
		})
	}
}

func TestUnknownToolRejected(t *testing.T) {
	input := frame(t, initializeFrame("2025-11-25")) + frame(t, request(2, "tools/call", map[string]any{
		"name": "read_file", "arguments": map[string]any{"path": "C:/repo/.git/config"},
	}))
	responses, err := serveFixture(t, input, func(context.Context, string, string) (json.RawMessage, error) {
		t.Fatal("review must not run for an unknown tool")
		return nil, nil
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if len(responses) != 2 || responses[1].Error == nil || responses[1].Error.Code != codeInvalidParams {
		t.Fatalf("unknown tool should be invalid params: %+v", responses)
	}
}

func TestMalformedRequestsAndIdentifiers(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"`, // invalid JSON
		`[]`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[],"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"1.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/unknown","params":{}}`,
		`{"jsonrpc":"2.0","id":"s","method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":12345678901234567890,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}`,
	}, "\n") + "\n"
	responses, err := serveFixture(t, input, func(context.Context, string, string) (json.RawMessage, error) {
		return nil, nil
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if len(responses) != 12 {
		t.Fatalf("want 12 responses (notifications silent), got %d: %+v", len(responses), responses)
	}
	codes := []int{codeParseError, codeInvalidRequest, codeInvalidRequest, codeInvalidRequest, codeInvalidRequest, codeInvalidRequest, codeInvalidRequest, codeInvalidRequest}
	for i, code := range codes {
		if responses[i].Error == nil || responses[i].Error.Code != code {
			t.Fatalf("response %d: want error %d, got %+v", i, code, responses[i])
		}
		if string(responses[i].ID) != "null" {
			t.Fatalf("response %d id: want null, got %s", i, responses[i].ID)
		}
	}
	if string(responses[8].ID) != `"s"` || responses[8].Error == nil || responses[8].Error.Code != codeMethodNotFound {
		t.Fatalf("unknown method did not preserve its id: %+v", responses[8])
	}
	if string(responses[9].ID) != "1.5" || responses[9].Error != nil {
		t.Fatalf("fractional numeric id not echoed: %+v", responses[9])
	}
	if string(responses[10].ID) != "12345678901234567890" || responses[10].Error != nil {
		t.Fatalf("large numeric id not echoed: %+v", responses[10])
	}
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if responses[11].Error != nil || json.Unmarshal(responses[11].Result, &initResult) != nil || initResult.ProtocolVersion != "2025-11-25" {
		t.Fatalf("initialize after errors failed: %+v", responses[11])
	}
}

func TestFrameCap(t *testing.T) {
	input := strings.Repeat("x", maxFrame+32) + "\n" +
		frame(t, request(7, "ping", nil))
	responses, err := serveFixture(t, input, func(context.Context, string, string) (json.RawMessage, error) {
		return nil, nil
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if len(responses) != 2 || responses[0].Error == nil || responses[0].Error.Code != codeParseError {
		t.Fatalf("oversized frame should be a parse error: %+v", responses)
	}
	if responses[1].Error != nil || string(responses[1].Result) != "{}" {
		t.Fatalf("server did not recover after oversized frame: %+v", responses[1])
	}
}

func TestOutputCap(t *testing.T) {
	huge := json.RawMessage(`"` + strings.Repeat("x", maxReport+1) + `"`)
	input := frame(t, initializeFrame("2025-11-25")) + frame(t, request(2, "tools/call", map[string]any{"name": "review_staged"}))
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Serve(ctx, strings.NewReader(input), &out, func(context.Context, string, string) (json.RawMessage, error) {
		return huge, nil
	}); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	responses := decodeResponses(t, out.String())
	if len(responses) != 2 {
		t.Fatalf("want 2 responses, got %+v", responses)
	}
	result := decodeToolResult(t, responses[1])
	if !result.IsError || !strings.Contains(result.Content[0].Text, "limit") {
		t.Fatalf("oversized report should produce a bounded error: %+v", result)
	}
	if out.Len() > maxOutput+1024 {
		t.Fatalf("output was not capped: %d bytes", out.Len())
	}
}

func TestOutputCapCountsEscaping(t *testing.T) {
	// Valid JSON just under the raw cap that expands past it once embedded
	// as a JSON string in the tool result.
	wide := json.RawMessage(`"` + strings.Repeat("<", maxReport/2) + `"`)
	input := frame(t, initializeFrame("2025-11-25")) + frame(t, request(2, "tools/call", map[string]any{"name": "review_staged"}))
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Serve(ctx, strings.NewReader(input), &out, func(context.Context, string, string) (json.RawMessage, error) {
		return wide, nil
	}); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	result := decodeToolResult(t, findResponse(t, decodeResponses(t, out.String()), "2"))
	if !result.IsError || !strings.Contains(result.Content[0].Text, "limit") {
		t.Fatalf("encoded report must be capped: %+v", result)
	}
	if out.Len() > maxOutput+1024 {
		t.Fatalf("output was not capped: %d bytes", out.Len())
	}
}

func TestServeConfigurationAndWriteErrors(t *testing.T) {
	review := func(context.Context, string, string) (json.RawMessage, error) {
		return json.RawMessage(testReport), nil
	}
	var out bytes.Buffer
	if err := Serve(context.Background(), nil, &out, review); err == nil {
		t.Fatal("nil input should fail")
	}
	if err := Serve(context.Background(), strings.NewReader(""), nil, review); err == nil {
		t.Fatal("nil output should fail")
	}
	if err := Serve(context.Background(), strings.NewReader(""), &out, nil); err == nil {
		t.Fatal("nil review should fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Serve(ctx, strings.NewReader(""), &out, review); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context before start: %v", err)
	}

	input := frame(t, request(1, "ping", nil))
	if err := Serve(context.Background(), strings.NewReader(input), shortWriter{}, review); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write should fail: %v", err)
	}
	writeErr := errors.New("output closed")
	if err := Serve(context.Background(), strings.NewReader(input), failingWriter{err: writeErr}, review); !errors.Is(err, writeErr) {
		t.Fatalf("writer error should propagate: %v", err)
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return 0, nil }

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestReviewFailuresAreToolErrors(t *testing.T) {
	cases := []struct {
		name   string
		review func(context.Context, string, string) (json.RawMessage, error)
	}{
		{"error", func(context.Context, string, string) (json.RawMessage, error) {
			return nil, errors.New("git unavailable")
		}},
		{"invalid-json", func(context.Context, string, string) (json.RawMessage, error) {
			return json.RawMessage("not json"), nil
		}},
		{"nil", func(context.Context, string, string) (json.RawMessage, error) {
			return nil, nil
		}},
		{"panic", func(context.Context, string, string) (json.RawMessage, error) {
			panic("boom")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := frame(t, initializeFrame("2025-11-25")) +
				frame(t, request(2, "tools/call", map[string]any{"name": "review_staged"})) +
				frame(t, request(3, "ping", nil))
			responses, err := serveFixture(t, input, tc.review)
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
			if len(responses) != 3 {
				t.Fatalf("want 3 responses, got %+v", responses)
			}
			result := decodeToolResult(t, findResponse(t, responses, "2"))
			if !result.IsError || len(result.Content) != 1 || !strings.Contains(result.Content[0].Text, "review failed") {
				t.Fatalf("review failure should be a tool error: %+v", result)
			}
			ping := findResponse(t, responses, "3")
			if ping.Error != nil {
				t.Fatalf("server did not survive review failure: %+v", ping)
			}
		})
	}
}

func TestEOFDoesNotHangOnMisbehavingReview(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	input := frame(t, initializeFrame("2025-11-25")) +
		frame(t, request(2, "tools/call", map[string]any{"name": "review_staged"}))
	var out bytes.Buffer
	start := time.Now()
	err := Serve(context.Background(), strings.NewReader(input), &out, func(context.Context, string, string) (json.RawMessage, error) {
		<-block
		return nil, errors.New("late")
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*shutdownGrace+2*time.Second {
		t.Fatalf("EOF shutdown took %v despite a non-cooperative review", elapsed)
	}
	responses := decodeResponses(t, out.String())
	if len(responses) != 1 || string(responses[0].ID) != "1" {
		t.Fatalf("only the initialize response should be emitted: %+v", responses)
	}
}

func TestCancellationSuppressesResponse(t *testing.T) {
	inR, inW := io.Pipe()
	var out bytes.Buffer
	started := make(chan struct{})
	release := make(chan struct{})
	review := func(ctx context.Context, _, _ string) (json.RawMessage, error) {
		close(started)
		<-ctx.Done()
		close(release)
		return nil, ctx.Err()
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { done <- Serve(ctx, inR, &out, review) }()

	write := func(v any) {
		if _, err := io.WriteString(inW, frame(t, v)); err != nil {
			t.Errorf("write fixture: %v", err)
		}
	}
	write(initializeFrame("2025-11-25"))
	write(notification("notifications/initialized", nil))
	write(request(42, "tools/call", map[string]any{"name": "review_staged"}))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("review did not start")
	}
	write(notification("notifications/cancelled", map[string]any{"requestId": 42, "reason": "test"}))
	select {
	case <-release:
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not reach review")
	}
	if err := inW.Close(); err != nil {
		t.Fatalf("close input: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not shut down")
	}
	responses := decodeResponses(t, out.String())
	if len(responses) != 1 || string(responses[0].ID) != "1" {
		t.Fatalf("cancelled request must not get a response: %+v", responses)
	}
}

func TestEOFAndContextShutdown(t *testing.T) {
	var out bytes.Buffer
	if err := Serve(context.Background(), strings.NewReader(""), &out, func(context.Context, string, string) (json.RawMessage, error) {
		return nil, nil
	}); err != nil {
		t.Fatalf("empty input should be a clean shutdown: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("empty input produced output: %q", out.String())
	}

	inR, inW := io.Pipe()
	defer inW.Close()
	out.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, inR, &out, func(context.Context, string, string) (json.RawMessage, error) {
			return nil, nil
		})
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve ignored context cancellation")
	}
	inR.Close()
}

func TestConcurrentResponsesRemainFramed(t *testing.T) {
	var mu sync.Mutex
	var order []string
	review := func(_ context.Context, base, _ string) (json.RawMessage, error) {
		mu.Lock()
		order = append(order, base)
		mu.Unlock()
		return json.RawMessage(testReport), nil
	}
	input := frame(t, initializeFrame("2025-11-25"))
	for i := 0; i < 4; i++ {
		input += frame(t, request(i+10, "tools/call", map[string]any{"name": "review_staged"}))
	}
	responses, err := serveFixture(t, input, review)
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if len(responses) != 5 {
		t.Fatalf("want 5 responses, got %+v", responses)
	}
	for i := 10; i < 14; i++ {
		response := findResponse(t, responses, strconv.Itoa(i))
		if result := decodeToolResult(t, response); result.IsError {
			t.Fatalf("call %d failed: %+v", i, result)
		}
	}
}
