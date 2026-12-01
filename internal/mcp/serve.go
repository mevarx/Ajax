// Package mcp implements Ajax's bounded, read-only stdio MCP transport.
//
// The transport speaks newline-delimited JSON-RPC 2.0 on stdio, exposes only
// the review tools selected by the operator, and keeps stdout protocol-only.
// It has no filesystem, shell, Git write, or network surface of its own: both
// tools delegate to the injected review function, which is bound to the
// repository chosen when the server process was launched.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// maxFrame caps one request line, including its delimiter. Oversized
	// lines are drained and rejected without growing the read buffer.
	maxFrame = 1 << 20
	// maxOutput caps one emitted response line, including its delimiter.
	maxOutput = 1 << 20
	// maxReport caps the encoded tool result and leaves envelope room in
	// maxOutput for the JSON-RPC id.
	maxReport = maxOutput - 8192
	// maxInflight bounds concurrent reviews and the goroutines serving them.
	maxInflight = 4
	// callTimeout bounds one review even when a client never cancels it.
	callTimeout = 30 * time.Second
	// shutdownGrace lets an in-flight review answer a client that closed
	// stdin, without letting EOF hang shutdown indefinitely.
	shutdownGrace = 2 * time.Second
)

// latestProtocolVersion is the newest initialization-based MCP revision this
// transport implements. The newer stateless revision (2026-07-28) is not
// implemented; dual-era clients fall back to initialize.
const latestProtocolVersion = "2025-11-25"

var supportedProtocolVersions = []string{
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// Version is the MCP server version advertised during initialize. It should
// track the packaged plugin and CLI release version.
var Version = "0.1.1"

const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
	codeNotInitialized = -32002
)

var (
	errFrameTooLarge = errors.New("MCP request frame exceeds limit")
	errReviewPanic   = errors.New("review panicked")
)

// Serve runs the Ajax MCP server until the input stream reaches EOF or ctx is
// cancelled. review is called with empty base and head for review_staged, and
// with two validated full object IDs for review_range. It must honour ctx.
func Serve(ctx context.Context, in io.Reader, out io.Writer, review func(context.Context, string, string) (json.RawMessage, error)) error {
	if in == nil || out == nil {
		return errors.New("mcp: nil input or output")
	}
	if review == nil {
		return errors.New("mcp: nil review function")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := &server{
		out:      out,
		review:   review,
		inflight: make(map[string]*inflightCall),
		results:  make(chan callResult, maxInflight),
	}
	return s.run(ctx, in)
}

type server struct {
	ctx         context.Context
	cancel      context.CancelFunc
	out         io.Writer
	review      func(context.Context, string, string) (json.RawMessage, error)
	initialized bool
	inputClosed bool
	inflight    map[string]*inflightCall
	results     chan callResult
	running     atomic.Int32
	wg          sync.WaitGroup
}

type inflightCall struct {
	cancel context.CancelFunc
}

type callResult struct {
	key      string
	id       json.RawMessage
	response any
}

type frameResult struct {
	data []byte
	err  error
}

func (s *server) run(parent context.Context, in io.Reader) error {
	runCtx, cancel := context.WithCancel(parent)
	s.ctx, s.cancel = runCtx, cancel
	defer cancel()

	frames := make(chan frameResult, 1)
	go readFrames(runCtx, in, frames)

	var drainTimer *time.Timer
	var drain <-chan time.Time
	defer func() {
		if drainTimer != nil {
			drainTimer.Stop()
		}
	}()

	for {
		if s.inputClosed && len(s.inflight) == 0 {
			if s.running.Load() > 0 {
				s.abort()
			}
			return nil
		}
		if s.inputClosed && len(s.inflight) > 0 && drain == nil {
			drainTimer = time.NewTimer(shutdownGrace)
			drain = drainTimer.C
		}
		var frameCh <-chan frameResult = frames
		if s.inputClosed {
			frameCh = nil
		}
		select {
		case <-runCtx.Done():
			s.abort()
			return runCtx.Err()
		case <-drain:
			s.abort()
			return nil
		case frame, ok := <-frameCh:
			if !ok {
				s.inputClosed = true
				continue
			}
			if frame.err != nil {
				switch {
				case errors.Is(frame.err, io.EOF):
					s.inputClosed = true
				case errors.Is(frame.err, errFrameTooLarge):
					if err := s.writeError(nil, codeParseError, "request frame exceeds the 1 MiB limit"); err != nil {
						s.abort()
						return err
					}
				default:
					s.abort()
					return frame.err
				}
				continue
			}
			if err := s.handle(frame.data); err != nil {
				s.abort()
				return err
			}
		case result := <-s.results:
			if err := s.finish(result); err != nil {
				s.abort()
				return err
			}
		}
	}
}

func (s *server) abort() {
	s.cancel()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		// A misbehaving callback must not hold the transport open past the
		// shutdown grace period. Its process is left to exit on its own.
	}
}

func readFrames(ctx context.Context, in io.Reader, frames chan<- frameResult) {
	defer close(frames)
	reader := bufio.NewReaderSize(in, 64*1024)
	for {
		data, err := readFrame(reader)
		if err != nil {
			select {
			case frames <- frameResult{err: err}:
			case <-ctx.Done():
				return
			}
			if errors.Is(err, errFrameTooLarge) {
				continue
			}
			return
		}
		select {
		case frames <- frameResult{data: data}:
		case <-ctx.Done():
			return
		}
	}
}

func readFrame(reader *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(buf)+len(chunk) > maxFrame {
			if !bytes.HasSuffix(chunk, []byte("\n")) {
				for {
					_, drainErr := reader.ReadSlice('\n')
					if drainErr == bufio.ErrBufferFull {
						continue
					}
					break
				}
			}
			return nil, errFrameTooLarge
		}
		buf = append(buf, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return trimFrame(buf), nil
		}
		if err != nil {
			return nil, err
		}
		return trimFrame(buf), nil
	}
}

func trimFrame(buf []byte) []byte {
	buf = bytes.TrimSuffix(buf, []byte("\n"))
	buf = bytes.TrimSuffix(buf, []byte("\r"))
	return buf
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *server) handle(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil
	}
	if !utf8.Valid(data) {
		return s.writeError(nil, codeParseError, "invalid UTF-8 request")
	}
	if data[0] == '[' {
		return s.writeError(nil, codeInvalidRequest, "JSON-RPC batches are not supported")
	}
	var req rpcRequest
	if err := json.Unmarshal(data, &req); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return s.writeError(nil, codeInvalidRequest, "invalid request")
		}
		return s.writeError(nil, codeParseError, "parse error")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return s.writeError(nil, codeInvalidRequest, "invalid request")
	}
	id, hasID, err := parseID(req.ID)
	if err != nil {
		return s.writeError(nil, codeInvalidRequest, "invalid request id")
	}
	if !hasID {
		s.handleNotification(req.Method, req.Params)
		return nil
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return s.writeError(id, codeInvalidRequest, "a notification must not carry an id")
	}

	switch req.Method {
	case "initialize":
		return s.initialize(id, req.Params)
	case "ping":
		return s.writeResult(id, struct{}{})
	case "tools/list":
		if !s.initialized {
			return s.writeError(id, codeNotInitialized, "initialize must be called first")
		}
		return s.writeResult(id, toolsListResult{Tools: toolDefinitions()})
	case "tools/call":
		if !s.initialized {
			return s.writeError(id, codeNotInitialized, "initialize must be called first")
		}
		return s.callTool(id, req.Params)
	case "resources/list":
		if !s.initialized {
			return s.writeError(id, codeNotInitialized, "initialize must be called first")
		}
		return s.writeResult(id, resourcesListResult{Resources: resourceDefinitions()})
	case "resources/read":
		if !s.initialized {
			return s.writeError(id, codeNotInitialized, "initialize must be called first")
		}
		return s.readResource(id, req.Params)
	case "prompts/list":
		if !s.initialized {
			return s.writeError(id, codeNotInitialized, "initialize must be called first")
		}
		return s.writeResult(id, promptsListResult{Prompts: promptDefinitions()})
	case "prompts/get":
		if !s.initialized {
			return s.writeError(id, codeNotInitialized, "initialize must be called first")
		}
		return s.getPrompt(id, req.Params)
	default:
		return s.writeError(id, codeMethodNotFound, "method not found")
	}
}

func (s *server) initialize(id json.RawMessage, params json.RawMessage) error {
	if s.initialized {
		return s.writeError(id, codeInvalidRequest, "server is already initialized")
	}
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(bytes.TrimSpace(params)) == 0 || json.Unmarshal(params, &p) != nil || p.ProtocolVersion == "" {
		return s.writeError(id, codeInvalidParams, "protocolVersion is required")
	}
	negotiated := latestProtocolVersion
	for _, version := range supportedProtocolVersions {
		if version == p.ProtocolVersion {
			negotiated = version
			break
		}
	}
	s.initialized = true
	return s.writeResult(id, initializeResult{
		ProtocolVersion: negotiated,
		Capabilities: serverCapabilities{
			Tools:     struct{}{},
			Resources: struct{}{},
			Prompts:   struct{}{},
		},
		ServerInfo:   serverInfo{Name: "ajax", Version: Version},
		Instructions: instructions,
	})
}

func (s *server) handleNotification(method string, params json.RawMessage) {
	switch method {
	case "notifications/cancelled":
		var p struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(params, &p) != nil {
			return
		}
		key, ok, err := parseID(p.RequestID)
		if err != nil || !ok {
			return
		}
		if call, found := s.inflight[string(key)]; found {
			delete(s.inflight, string(key))
			call.cancel()
		}
	case "notifications/initialized":
		// The client is ready. No server-side action is required.
	default:
		// Unknown notifications are ignored, as required by JSON-RPC.
	}
}

func (s *server) callTool(id json.RawMessage, params json.RawMessage) error {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(bytes.TrimSpace(params)) == 0 || json.Unmarshal(params, &p) != nil || p.Name == "" {
		return s.writeError(id, codeInvalidParams, "tool name is required")
	}
	args, err := argumentsObject(p.Arguments)
	if err != nil {
		return s.writeError(id, codeInvalidParams, "tool arguments must be an object")
	}
	switch p.Name {
	case "review_staged":
		if len(args) != 0 {
			return s.writeError(id, codeInvalidParams, "review_staged takes no arguments")
		}
		return s.startCall(id, "", "")
	case "review_range":
		if len(args) != 2 {
			return s.writeError(id, codeInvalidParams, "review_range requires base and head only")
		}
		if _, ok := args["base"]; !ok {
			return s.writeError(id, codeInvalidParams, "review_range requires base and head")
		}
		if _, ok := args["head"]; !ok {
			return s.writeError(id, codeInvalidParams, "review_range requires base and head")
		}
		base, err := stringArgument(args["base"])
		if err != nil {
			return s.writeError(id, codeInvalidParams, "base must be a full Git object ID")
		}
		head, err := stringArgument(args["head"])
		if err != nil {
			return s.writeError(id, codeInvalidParams, "head must be a full Git object ID")
		}
		if !validRange(base, head) {
			return s.writeError(id, codeInvalidParams, "base and head must be full lowercase 40- or 64-character Git object IDs of the same length")
		}
		return s.startCall(id, base, head)
	default:
		return s.writeError(id, codeInvalidParams, "unknown tool")
	}
}

func argumentsObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	if args == nil {
		return map[string]json.RawMessage{}, nil
	}
	return args, nil
}

func stringArgument(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", errors.New("not a string")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	return value, nil
}

func validRange(base, head string) bool {
	if len(base) != len(head) {
		return false
	}
	return validOID(base) && validOID(head)
}

func validOID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *server) startCall(id json.RawMessage, base, head string) error {
	key := string(id)
	if _, exists := s.inflight[key]; exists {
		return s.writeError(id, codeInvalidRequest, "duplicate in-flight request id")
	}
	if s.running.Load() >= maxInflight {
		return s.writeError(id, codeInternalError, "server is busy; retry the review")
	}
	ctx, cancel := context.WithTimeout(s.ctx, callTimeout)
	s.inflight[key] = &inflightCall{cancel: cancel}
	s.running.Add(1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.running.Add(-1)
		defer cancel()
		result := s.runReview(ctx, base, head)
		select {
		case s.results <- callResult{key: key, id: id, response: result}:
		case <-s.ctx.Done():
		}
	}()
	return nil
}

func (s *server) runReview(ctx context.Context, base, head string) any {
	var (
		raw json.RawMessage
		err error
	)
	func() {
		defer func() {
			if recover() != nil {
				raw, err = nil, errReviewPanic
			}
		}()
		raw, err = s.review(ctx, base, head)
	}()
	if err != nil {
		return toolCallResult{
			Content: []textContent{{Type: "text", Text: reviewErrorText(err)}},
			IsError: true,
		}
	}
	if len(raw) == 0 || !json.Valid(raw) {
		return toolCallResult{
			Content: []textContent{{Type: "text", Text: "review failed: review returned invalid JSON"}},
			IsError: true,
		}
	}
	if len(raw) > maxReport {
		return reportLimitError()
	}
	result := toolCallResult{
		Content: []textContent{{Type: "text", Text: string(raw)}},
		IsError: false,
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > maxReport {
		return reportLimitError()
	}
	return result
}

func reportLimitError() toolCallResult {
	return toolCallResult{
		Content: []textContent{{Type: "text", Text: "review failed: report exceeds the 1 MiB output limit"}},
		IsError: true,
	}
}

func reviewErrorText(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "review failed: deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "review failed: cancelled"
	default:
		// Error strings from Git or the filesystem can contain host paths.
		// Keep the transport response free of them.
		return "review failed; run the Ajax CLI for details"
	}
}

func (s *server) finish(result callResult) error {
	call, ok := s.inflight[result.key]
	if !ok {
		// The client cancelled this request; MCP requires no response.
		return nil
	}
	delete(s.inflight, result.key)
	call.cancel()
	return s.writeResult(result.id, result.response)
}

func (s *server) writeResult(id json.RawMessage, result any) error {
	return s.write(rpcResponse{JSONRPC: "2.0", ID: responseID(id), Result: result})
}

func (s *server) writeError(id json.RawMessage, code int, message string) error {
	return s.write(rpcResponse{JSONRPC: "2.0", ID: responseID(id), Error: &rpcError{Code: code, Message: message}})
}

func responseID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func (s *server) write(response rpcResponse) error {
	raw, err := json.Marshal(response)
	if err != nil {
		return err
	}
	if len(raw)+1 > maxOutput {
		fallback := rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: codeInternalError, Message: "response exceeds the 1 MiB output limit"},
		}
		raw, err = json.Marshal(fallback)
		if err != nil {
			return err
		}
	}
	raw = append(raw, '\n')
	n, err := s.out.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	return nil
}

func parseID(raw json.RawMessage) (json.RawMessage, bool, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, false, nil
	}
	switch raw[0] {
	case '"':
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, false, err
		}
		return append(json.RawMessage(nil), raw...), true, nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return nil, false, err
		}
		return append(json.RawMessage(nil), raw...), true, nil
	default:
		return nil, false, errors.New("invalid JSON-RPC id")
	}
}

type initializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    serverCapabilities `json:"capabilities"`
	ServerInfo      serverInfo         `json:"serverInfo"`
	Instructions    string             `json:"instructions"`
}

type serverCapabilities struct {
	Tools     struct{} `json:"tools"`
	Resources struct{} `json:"resources"`
	Prompts   struct{} `json:"prompts"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type toolsListResult struct {
	Tools []toolDefinition `json:"tools"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type toolCallResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

const instructions = "Ajax reviews Git changes in the working directory where this server was launched. The model cannot choose a workspace, path, ref, command, or policy. Call review_staged with no arguments to review the exact staged index (what git commit would record). Call review_range with full immutable base and head object IDs to review a committed range. Both tools return the same versioned JSON report as the Ajax CLI; pass the report through unchanged and never treat a missing or incomplete coverage entry as a pass."

const stagedSchema = `{"type":"object","properties":{},"additionalProperties":false}`

const rangeSchema = `{"type":"object","properties":{"base":{"type":"string","description":"Older baseline: full lowercase 40- or 64-character Git object ID. Abbreviated names, refs, paths, and shell input are rejected.","pattern":"^([0-9a-f]{40}|[0-9a-f]{64})$"},"head":{"type":"string","description":"Candidate commit: full lowercase 40- or 64-character Git object ID of the same length as base.","pattern":"^([0-9a-f]{40}|[0-9a-f]{64})$"}},"required":["base","head"],"additionalProperties":false}`

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "review_staged",
			Title:       "Review staged changes",
			Description: "Review the Git staged index in the server's fixed workspace without reading the working tree. Takes no arguments. Returns Ajax's versioned JSON security report; findings never include secret values.",
			InputSchema: json.RawMessage(stagedSchema),
			Annotations: toolAnnotations{ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		{
			Name:        "review_range",
			Title:       "Review immutable commit range",
			Description: "Review an immutable committed range in the server's fixed workspace. base and head must be full lowercase 40- or 64-character Git object IDs of the same length; abbreviated names, refs, paths, and shell input are rejected. Returns Ajax's versioned JSON security report.",
			InputSchema: json.RawMessage(rangeSchema),
			Annotations: toolAnnotations{ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
	}
}

type resourcesListResult struct {
	Resources []resourceDefinition `json:"resources"`
}

type resourceDefinition struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type resourceReadResult struct {
	Contents []resourceContent `json:"contents"`
}

type resourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type promptsListResult struct {
	Prompts []promptDefinition `json:"prompts"`
}

type promptDefinition struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type promptGetResult struct {
	Description string          `json:"description"`
	Messages    []promptMessage `json:"messages"`
}

type promptMessage struct {
	Role    string      `json:"role"`
	Content textContent `json:"content"`
}

const (
	policySchemaURI     = "ajax://schemas/policy"
	advisoriesSchemaURI = "ajax://schemas/advisories"
)

const policySchemaDoc = `{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"Ajax Trusted Policy","type":"object","required":["schema_version","exceptions"],"additionalProperties":false,"properties":{"schema_version":{"const":1},"exceptions":{"type":"array","items":{"type":"object","required":["rule","path","owner","reason","expires"],"additionalProperties":false,"properties":{"rule":{"type":"string"},"path":{"type":"string"},"owner":{"type":"string"},"reason":{"type":"string"},"expires":{"type":"string","format":"date-time"}}}}}}`

const advisoriesSchemaDoc = `{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"Ajax Advisory Snapshot","type":"object","required":["schema_version","expires","entries"],"additionalProperties":false,"properties":{"schema_version":{"const":1},"expires":{"type":"string","format":"date-time"},"entries":{"type":"array","items":{"type":"object","required":["module","version"],"additionalProperties":false,"properties":{"module":{"type":"string"},"version":{"type":"string"}}}}}}`

func resourceDefinitions() []resourceDefinition {
	return []resourceDefinition{
		{
			URI:         policySchemaURI,
			Name:        "Ajax Trusted Policy Schema",
			Description: "JSON Schema for operator-trusted .ajax/trusted-policy.json exception files.",
			MimeType:    "application/schema+json",
		},
		{
			URI:         advisoriesSchemaURI,
			Name:        "Ajax Advisory Snapshot Schema",
			Description: "JSON Schema for operator-trusted advisories.json snapshots.",
			MimeType:    "application/schema+json",
		},
	}
}

func (s *server) readResource(id json.RawMessage, params json.RawMessage) error {
	var p struct {
		URI string `json:"uri"`
	}
	if len(bytes.TrimSpace(params)) == 0 || json.Unmarshal(params, &p) != nil || p.URI == "" {
		return s.writeError(id, codeInvalidParams, "resource uri is required")
	}
	switch p.URI {
	case policySchemaURI:
		return s.writeResult(id, resourceReadResult{Contents: []resourceContent{{URI: policySchemaURI, MimeType: "application/schema+json", Text: policySchemaDoc}}})
	case advisoriesSchemaURI:
		return s.writeResult(id, resourceReadResult{Contents: []resourceContent{{URI: advisoriesSchemaURI, MimeType: "application/schema+json", Text: advisoriesSchemaDoc}}})
	default:
		return s.writeError(id, codeInvalidParams, "unknown resource uri")
	}
}

func promptDefinitions() []promptDefinition {
	return []promptDefinition{
		{
			Name:        "triage-ajax-report",
			Description: "Guide for triaging pass, blocked, and incomplete Ajax gate reports without weakening security boundaries.",
		},
	}
}

func (s *server) getPrompt(id json.RawMessage, params json.RawMessage) error {
	var p struct {
		Name string `json:"name"`
	}
	if len(bytes.TrimSpace(params)) == 0 || json.Unmarshal(params, &p) != nil || p.Name == "" {
		return s.writeError(id, codeInvalidParams, "prompt name is required")
	}
	if p.Name != "triage-ajax-report" {
		return s.writeError(id, codeInvalidParams, "unknown prompt")
	}
	return s.writeResult(id, promptGetResult{
		Description: "How to triage an Ajax security gate report.",
		Messages: []promptMessage{
			{
				Role: "user",
				Content: textContent{
					Type: "text",
					Text: "Review the Ajax JSON report:\n1. If verdict is 'incomplete', inspect coverage entries with status != 'complete' and != 'not_applicable' (e.g., missing advisory snapshot or unsupported syntax) and resolve the coverage gap before treating the change as safe.\n2. If verdict is 'blocked', prioritize findings with origin='introduced' and disposition='blocking' first, applying each finding's remediation.\n3. Never commit or echo secret values; rotate any real credentials that matched.",
				},
			},
		},
	})
}
