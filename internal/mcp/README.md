# Ajax MCP transport

`internal/mcp` is a bounded, read-only stdio server. It exposes exactly two
tools, `review_staged` and `review_range`, and delegates both to the review
function supplied by the caller. The transport itself has no filesystem,
shell, Git-write, network, policy-override, or arbitrary-file surface.

## Contract

```go
func Serve(
    ctx context.Context,
    in io.Reader,
    out io.Writer,
    review func(context.Context, string, string) (json.RawMessage, error),
) error
```

- `review(ctx, "", "")` means the staged index.
- `review(ctx, base, head)` means an immutable committed range. The transport
  only accepts two full lowercase 40- or 64-character object IDs of the same
  length; abbreviated names, refs, paths, and shell text are rejected before
  the callback runs.
- `Serve` returns `nil` on input EOF. In-flight reviews get a two-second drain
  window to answer, then are cancelled; a non-cooperative callback cannot hold
  the process open past the cancellation grace period. A cancelled `ctx`
  aborts in-flight reviews and returns the context error.
- The callback must honour its context. It is the only place workspace
  selection happens; the model cannot supply a path.

## CLI integration

Run `ajax mcp` in the operator-selected Git working directory, or set
`AJAX_WORKSPACE` in the server’s launch environment. The CLI uses
its built-in policy; it takes no policy, advisory, or workspace overrides from
MCP tool arguments. Dependency changes that need a local advisory snapshot can
be checked directly with `ajax gate --advisories FILE`. The server's lifetime
is separate from the 30-second budget for each review. Stdout is protocol only.

An operator may add `--endpoint` and `--model` to the launch command to enable
three tool-free AI specialists against a trusted local model server. The MCP
tool schemas do not change; an opt-in result includes `ai_review` only as an
advisory field, with a snapshot identity check before merging the reports.

## Protocol and limits

- Newline-delimited JSON-RPC 2.0; notifications get no response.
- Supported initialization-based revisions: `2025-11-25`, `2025-06-18`,
  `2025-03-26`, `2024-11-05`. Unknown versions negotiate down to `2025-11-25`.
  The stateless `2026-07-28` revision is not implemented.
- One request line is capped at 1 MiB; one response line is capped at 1 MiB.
  A review report over the reserve produces a bounded `isError` tool result.
- At most four reviews run at once; excess calls get a retryable JSON-RPC
  error instead of unbounded processes.
- `notifications/cancelled` stops a matching in-flight review and suppresses
  its response. Duplicate in-flight IDs, invalid IDs, batches, and malformed
  frames are rejected without terminating the stream.
- stdout carries protocol frames only.

Tests drive real newline-delimited JSON-RPC fixtures through `Serve`, including
frame/output caps, range rejection, cancellation, malformed IDs, and EOF:

```sh
go test ./internal/mcp
```
