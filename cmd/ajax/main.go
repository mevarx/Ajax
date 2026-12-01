package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mevarx/ajax/internal/aireview"
	"github.com/mevarx/ajax/internal/checks"
	"github.com/mevarx/ajax/internal/mcp"
	"github.com/mevarx/ajax/internal/policy"
	"github.com/mevarx/ajax/internal/review"
	"github.com/mevarx/ajax/internal/sarif"
	"github.com/mevarx/ajax/internal/staged"
)

const usage = "Usage: ajax gate (--staged | --base FULL_SHA --head FULL_SHA) [--format text|json|sarif] [--policy FILE] [--advisories FILE]\n       ajax advisories generate [--go-mod FILE] [--out FILE] [--ttl DURATION]\n       ajax swarm [collect] --staged [--focus=actions-write-all|workflow-injection]\n       ajax ai-review (--staged | --base FULL_SHA --head FULL_SHA) --endpoint URL --model NAME\n       ajax mcp [--endpoint URL --model NAME]\n       ajax version\n       ajax doctor"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		endpoint := flags.String("endpoint", "", "")
		model := flags.String("model", "", "")
		if err := flags.Parse(os.Args[2:]); err != nil || flags.NArg() != 0 || (*endpoint == "") != (*model == "") {
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
		var client *aireview.Client
		if *endpoint != "" {
			var err error
			client, err = aireview.New(*endpoint, *model)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		if err := serveMCPWithAI(context.Background(), os.Stdin, os.Stdout, client); err != nil {
			fmt.Fprintln(os.Stderr, "ajax: MCP transport stopped with an error")
			os.Exit(2)
		}
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "swarm" && os.Args[2] == "collect" {
		focus, ok := swarmFocus(os.Args[3:])
		if !ok {
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
		r, err := aireview.CollectSwarm(context.Background(), ".", focus, os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ajax: invalid results or staged evidence unavailable")
			os.Exit(2)
		}
		if json.NewEncoder(os.Stdout).Encode(r) != nil || r.Status != "complete" {
			os.Exit(2)
		}
		return
	}
	os.Exit(run(context.Background(), ".", os.Args[1:], os.Stdout, os.Stderr))
}

func mcpWorkspace() string {
	if configured := os.Getenv("AJAX_WORKSPACE"); configured != "" {
		return configured
	}
	return "."
}

func serveMCP(ctx context.Context, in io.Reader, out io.Writer) error {
	return serveMCPWithAI(ctx, in, out, nil)
}

func serveMCPWithAI(ctx context.Context, in io.Reader, out io.Writer, client *aireview.Client) error {
	return serveWithAI(ctx, mcpWorkspace(), in, out, client)
}

func serve(ctx context.Context, dir string, in io.Reader, out io.Writer) error {
	return serveWithAI(ctx, dir, in, out, nil)
}

func serveWithAI(ctx context.Context, dir string, in io.Reader, out io.Writer, client *aireview.Client) error {
	return mcp.Serve(ctx, in, out, func(ctx context.Context, base, head string) (json.RawMessage, error) {
		if client == nil {
			return json.Marshal(review.Evaluate(ctx, dir, base, head, policy.Default()))
		}
		// Compare independently captured identities before combining reports. AI
		// completion and concerns never change the deterministic verdict.
		advisory := make(chan aireview.Report, 1)
		go func() { advisory <- client.Review(ctx, dir, base, head) }()
		gate := review.Evaluate(ctx, dir, base, head, policy.Default())
		ai := <-advisory
		if gate.SnapshotID == "" || gate.SnapshotID != ai.SnapshotID {
			ai = aireview.Report{SchemaVersion: 1, Status: "partial", Scope: gate.Scope, Reason: "AI and gate snapshots could not be matched", Workers: []aireview.Worker{}}
		}
		return json.Marshal(struct {
			review.Report
			AI aireview.Report `json:"ai_review"`
		}{Report: gate, AI: ai})
	})
}

func run(ctx context.Context, dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 1 && args[0] == "doctor" {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		reader, err := staged.Open(dir)
		if err == nil {
			_, err = reader.Capture(ctx)
		}
		ready := err == nil
		if json.NewEncoder(stdout).Encode(struct {
			Version string `json:"version"`
			Ready   bool   `json:"snapshot_ready"`
		}{mcp.Version, ready}) != nil || !ready {
			return 2
		}
		return 0
	}
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "ajax "+mcp.Version)
		return 0
	}
	if len(args) > 0 && args[0] == "swarm" {
		focus, ok := swarmFocus(args[1:])
		if !ok {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		bundle, err := aireview.PrepareSwarm(ctx, dir, focus)
		if err != nil {
			fmt.Fprintln(stderr, "ajax: cannot prepare a stable staged snapshot")
			return 2
		}
		if json.NewEncoder(stdout).Encode(bundle) != nil {
			return 2
		}
		return 0
	}
	if len(args) > 0 && args[0] == "advisories" {
		return runAdvisories(ctx, dir, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "ai-review" {
		return runAI(ctx, dir, args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "gate" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet("gate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	indexed := flags.Bool("staged", false, "")
	base := flags.String("base", "", "")
	head := flags.String("head", "", "")
	feedPath := flags.String("advisories", "", "")
	policyPath := flags.String("policy", "", "")
	format := flags.String("format", "text", "")
	if err := flags.Parse(args[1:]); err == flag.ErrHelp {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || (*indexed && (*base != "" || *head != "")) || (!*indexed && (*base == "" || *head == "")) || flags.NArg() != 0 || (*format != "text" && *format != "json" && *format != "sarif") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var report review.Report
	current, policyErr := loadPolicy(dir, *policyPath)
	var feed *checks.AdvisoryFeed
	if policyErr == nil && *feedPath != "" {
		feed, policyErr = loadFeed(dir, *feedPath)
	}
	if policyErr != nil {
		scope := "range"
		if *indexed {
			scope = "staged"
		}
		report = review.Failure(scope, policyErr.Error())
	} else {
		report = review.Evaluate(ctx, dir, *base, *head, current, feed)
	}

	var err error
	switch *format {
	case "json":
		err = json.NewEncoder(stdout).Encode(report)
	case "sarif":
		data := sarif.Input{Verdict: report.Verdict, SnapshotID: report.SnapshotID}
		for _, f := range report.Findings {
			if f.Disposition == "blocking" {
				data.Findings = append(data.Findings, sarif.Finding{Rule: f.Rule, Path: f.Path, Line: f.Line, Remediation: f.Remediation})
			}
		}
		for _, c := range report.Coverage {
			if c.Status != "complete" && c.Status != "not_applicable" {
				data.CoverageGaps++
			}
		}
		err = sarif.Write(stdout, data)
	default:
		err = report.WriteText(stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "ajax: could not write report")
		return 2
	}
	return report.ExitCode()
}

func loadPolicy(dir, path string) (policy.Policy, error) {
	if path == "" {
		return policy.Default(), nil
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return policy.Policy{}, errors.New("cannot open regular Ajax policy file")
	}
	f, err := os.Open(path)
	if err != nil {
		return policy.Policy{}, errors.New("cannot open Ajax policy file")
	}
	defer f.Close()
	return policy.Parse(f)
}

func loadFeed(dir, path string) (*checks.AdvisoryFeed, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("cannot open regular Ajax advisory file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open Ajax advisory file")
	}
	defer f.Close()
	return checks.ParseAdvisories(f, time.Now().UTC())
}

func runAI(ctx context.Context, dir string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ai-review", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	staged := flags.Bool("staged", false, "")
	base := flags.String("base", "", "")
	head := flags.String("head", "", "")
	endpoint := flags.String("endpoint", "", "")
	model := flags.String("model", "", "")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if err != nil || flags.NArg() != 0 || (*staged && (*base != "" || *head != "")) || (!*staged && (*base == "" || *head == "")) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	client, err := aireview.New(*endpoint, *model)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	result := client.Review(ctx, dir, *base, *head)
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, "ajax: could not write AI review")
		return 2
	}
	if result.Status != "complete" {
		return 2
	}
	return 0
}

func swarmFocus(args []string) (string, bool) {
	if len(args) == 1 && args[0] == "--staged" {
		return "", true
	}
	if len(args) == 2 && args[0] == "--staged" {
		switch args[1] {
		case "--focus=" + aireview.ActionsWriteAll:
			return aireview.ActionsWriteAll, true
		case "--focus=" + aireview.WorkflowInjection:
			return aireview.WorkflowInjection, true
		}
	}
	return "", false
}
