package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mevarx/ajax/internal/checks"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

const defaultOSVBatchEndpoint = "https://api.osv.dev/v1/querybatch"

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []osvBatchResult `json:"results"`
}

type osvBatchResult struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
}

type advisoryFeedFile struct {
	SchemaVersion int                 `json:"schema_version"`
	Expires       string              `json:"expires"`
	Entries       []advisoryEntryFile `json:"entries"`
}

type advisoryEntryFile struct {
	Module  string `json:"module"`
	Version string `json:"version"`
}

func runAdvisories(ctx context.Context, dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "generate" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet("advisories generate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	goModPath := flags.String("go-mod", "go.mod", "")
	outPath := flags.String("out", "advisories.json", "")
	ttl := flags.Duration("ttl", 7*24*time.Hour, "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *goModPath == "" || *outPath == "" || *ttl <= 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}

	modFile := *goModPath
	if !filepath.IsAbs(modFile) {
		modFile = filepath.Join(dir, modFile)
	}
	outFile := *outPath
	if !filepath.IsAbs(outFile) {
		outFile = filepath.Join(dir, outFile)
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	count, err := generateAdvisories(ctx, modFile, outFile, *ttl, defaultOSVBatchEndpoint, nil)
	if err != nil {
		fmt.Fprintf(stderr, "ajax: %s\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Wrote %d advisory entries to %s\n", count, *outPath)
	return 0
}

func generateAdvisories(ctx context.Context, goModPath, outPath string, ttl time.Duration, endpoint string, client *http.Client) (int, error) {
	rawMod, err := os.ReadFile(goModPath)
	if err != nil {
		return 0, errors.New("cannot read go.mod")
	}
	parsed, err := modfile.Parse("go.mod", rawMod, nil)
	if err != nil {
		return 0, errors.New("cannot parse go.mod")
	}

	seen := map[module.Version]bool{}
	var modules []module.Version
	for _, req := range parsed.Require {
		if module.Check(req.Mod.Path, req.Mod.Version) != nil || seen[req.Mod] {
			continue
		}
		seen[req.Mod] = true
		modules = append(modules, req.Mod)
	}

	entries := []advisoryEntryFile{}
	if len(modules) > 0 {
		if client == nil {
			client = &http.Client{
				Timeout: 15 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		const batchSize = 500
		for i := 0; i < len(modules); i += batchSize {
			end := i + batchSize
			if end > len(modules) {
				end = len(modules)
			}
			chunk := modules[i:end]
			reqBody := osvBatchRequest{Queries: make([]osvQuery, len(chunk))}
			for j, m := range chunk {
				reqBody.Queries[j] = osvQuery{
					Package: osvPackage{Name: m.Path, Ecosystem: "Go"},
					Version: m.Version,
				}
			}
			payload, err := json.Marshal(reqBody)
			if err != nil {
				return 0, err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
			if err != nil {
				return 0, err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return 0, errors.New("advisory query failed")
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			if readErr != nil || resp.StatusCode != http.StatusOK {
				return 0, errors.New("advisory service returned an error")
			}
			var decoded osvBatchResponse
			if err := json.Unmarshal(body, &decoded); err != nil || len(decoded.Results) != len(chunk) {
				return 0, errors.New("invalid advisory service response")
			}
			for j, res := range decoded.Results {
				if len(res.Vulns) > 0 {
					entries = append(entries, advisoryEntryFile{
						Module:  chunk[j].Path,
						Version: chunk[j].Version,
					})
				}
			}
		}
	}

	now := time.Now().UTC()
	feed := advisoryFeedFile{
		SchemaVersion: 1,
		Expires:       now.Add(ttl).Format(time.RFC3339),
		Entries:       entries,
	}
	encoded, err := json.MarshalIndent(feed, "", "  ")
	if err != nil {
		return 0, err
	}
	encoded = append(encoded, '\n')
	if _, err := checks.ParseAdvisories(bytes.NewReader(encoded), now); err != nil {
		return 0, errors.New("generated advisory feed failed validation")
	}
	if err := os.WriteFile(outPath, encoded, 0o644); err != nil {
		return 0, errors.New("cannot write advisory snapshot")
	}
	return len(entries), nil
}
