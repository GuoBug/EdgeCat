// EdgeCat CLI subcommand: memory (governed lifecycle & maintenance for R3.2 / R3.2.1).
//
// Copyright (c) 2026 Guo Qiang.
// Distributed under the terms of the Apache License 2.0.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/patchcat-dev/edgecat/internal/config"
	"github.com/patchcat-dev/edgecat/internal/filter"
	"github.com/patchcat-dev/edgecat/internal/memory"
)

func printMemoryUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: edgecat memory <subcommand> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  add            Persist a PII-sanitized long-term fact (idempotent; supports -pinned)")
	fmt.Fprintln(w, "  supersede      Atomically replace an existing fact ID with a new fact")
	fmt.Fprintln(w, "  short-term     Add a TTL-bounded rolling summary")
	fmt.Fprintln(w, "  list           List or search facts & short-term summaries for a client")
	fmt.Fprintln(w, "  sweep          Hibernate unused unpinned facts and purge expired short-term rows")
	fmt.Fprintln(w, "  wake           Wake a dormant fact back to active state")
	fmt.Fprintln(w, "  quote-missing  Mark an unpinned fact dormant due to missing source anchor")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  edgecat memory add -config edgecat.yaml -pinned \"Always reply concisely in Chinese\"")
	fmt.Fprintln(w, "  edgecat memory supersede -config edgecat.yaml -id 3 \"Gateway port migrated to 9090\"")
	fmt.Fprintln(w, "  edgecat memory list -config edgecat.yaml -query \"port\"")
	fmt.Fprintln(w, "  edgecat memory sweep -config edgecat.yaml -max-idle 720h")
	fmt.Fprintln(w, "  docker compose exec edgecat /edgecat memory list -config /etc/edgecat/edgecat.yaml")
}

func runMemory(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printMemoryUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		printMemoryUsage(stdout)
		return 0
	case "add":
		return runMemoryAdd(rest, stdout, stderr)
	case "supersede":
		return runMemorySupersede(rest, stdout, stderr)
	case "short-term":
		return runMemoryShortTerm(rest, stdout, stderr)
	case "list":
		return runMemoryList(rest, stdout, stderr)
	case "sweep":
		return runMemorySweep(rest, stdout, stderr)
	case "wake":
		return runMemoryWake(rest, stdout, stderr)
	case "quote-missing":
		return runMemoryQuoteMissing(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "[Memory] Unknown subcommand %q\n\n", sub)
		printMemoryUsage(stderr)
		return 2
	}
}

func openCLIMemoryPlugin(configPath, dbOverride string) (*memory.Plugin, *config.Config, error) {
	var cfg *config.Config
	var err error
	if strings.TrimSpace(configPath) != "" {
		cfg, err = config.LoadConfig(configPath)
		if err != nil {
			return nil, nil, err
		}
	} else {
		cfg = config.DefaultConfig()
	}

	sqlitePath := cfg.Memory.SQLitePath
	if strings.TrimSpace(dbOverride) != "" {
		sqlitePath = strings.TrimSpace(dbOverride)
	}

	var masker *filter.Masker
	if cfg.Filter.Enabled {
		masker = filter.NewMaskerFromRules(
			cfg.Filter.MaskPhone,
			cfg.Filter.MaskEmail,
			cfg.Filter.MaskIPv4,
			cfg.Filter.MaskAPIKey,
			cfg.Filter.MaskIDCard,
			cfg.Filter.MaskBankCard,
		)
	}

	plugin, err := memory.NewPlugin(memory.Options{
		SQLitePath:            sqlitePath,
		MaxPinnedFacts:        cfg.Memory.MaxPinnedFacts,
		MaxFacts:              cfg.Memory.MaxFacts,
		MaxShortTerm:          cfg.Memory.MaxShortTerm,
		QueryTimeoutMs:        cfg.Memory.QueryTimeoutMs,
		ReaderMaxOpenConns:    1,
		PrependDynamicContext: cfg.Memory.PrependDynamicContext,
		Masker:                masker,
		HMACSecret:            []byte(cfg.Filter.HMACSecret),
	})
	if err != nil {
		return nil, nil, err
	}
	return plugin, cfg, nil
}

// resolveCLIClientName determines the target client namespace safely:
//   - Explicit -client always wins.
//   - When auth is disabled, defaults to "anonymous".
//   - When auth is enabled with exactly 1 client, defaults to that client's name.
//   - When auth is enabled with multiple clients, requires explicit -client to prevent
//     accidentally writing facts into an unreachable "anonymous" namespace.
func resolveCLIClientName(cfg *config.Config, explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	if cfg == nil || !cfg.Auth.Enabled {
		return "anonymous", nil
	}
	if len(cfg.Auth.Clients) == 1 && strings.TrimSpace(cfg.Auth.Clients[0].Name) != "" {
		return strings.TrimSpace(cfg.Auth.Clients[0].Name), nil
	}
	names := make([]string, 0, len(cfg.Auth.Clients))
	for _, c := range cfg.Auth.Clients {
		if strings.TrimSpace(c.Name) != "" {
			names = append(names, strings.TrimSpace(c.Name))
		}
	}
	return "", fmt.Errorf("multiple auth.clients configured (%s); pass -client <name> explicitly", strings.Join(names, ", "))
}

func resolvePositionalOrFlagText(flagVal string, positional []string) string {
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal)
	}
	return strings.TrimSpace(strings.Join(positional, " "))
}

func runMemoryAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	clientFlag := fs.String("client", "", "Client namespace (defaults to anonymous or sole auth client)")
	factFlag := fs.String("fact", "", "Fact text (may also be passed as trailing positional arguments)")
	tags := fs.String("tags", "", "Optional tags for lexical indexing")
	pinned := fs.Bool("pinned", false, "Pin fact into Zone 1 deterministic static prefix (never auto-dormant)")
	quote := fs.String("quote", "", "Optional source quote anchor (PII-sanitized before storage)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	factText := resolvePositionalOrFlagText(*factFlag, fs.Args())
	if factText == "" {
		fmt.Fprintln(stderr, "[Memory] Error: fact text cannot be empty (pass -fact \"...\" or trailing text)")
		return 2
	}

	plugin, cfg, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	clientName, err := resolveCLIClientName(cfg, *clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] %v\n", err)
		return 2
	}

	id, err := plugin.AddFactWithMeta(context.Background(), clientName, factText, memory.FactMeta{
		Tags:        *tags,
		Pinned:      *pinned,
		SourceQuote: *quote,
	})
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] AddFact failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "[OK] Saved fact id=%d client=%q pinned=%v\n", id, clientName, *pinned)
	if !cfg.Memory.Enabled {
		fmt.Fprintln(stdout, "     Hint: set memory.enabled: true in your config to activate runtime context injection.")
	}
	return 0
}

func runMemorySupersede(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory supersede", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	clientFlag := fs.String("client", "", "Client namespace")
	oldID := fs.Int64("id", 0, "Existing fact ID to supersede (required)")
	factFlag := fs.String("fact", "", "Replacement fact text (or pass as trailing positional arguments)")
	tags := fs.String("tags", "", "Optional tags for the replacement fact")
	quote := fs.String("quote", "", "Optional source quote anchor")
	pinned := fs.Bool("pinned", false, "Explicitly set pinned flag on replacement fact (inherits from -id if omitted)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *oldID <= 0 {
		fmt.Fprintln(stderr, "[Memory] Error: -id <positive_fact_id> is required")
		return 2
	}
	newText := resolvePositionalOrFlagText(*factFlag, fs.Args())
	if newText == "" {
		fmt.Fprintln(stderr, "[Memory] Error: replacement fact text cannot be empty")
		return 2
	}

	pinnedExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pinned" {
			pinnedExplicit = true
		}
	})

	plugin, cfg, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	clientName, err := resolveCLIClientName(cfg, *clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] %v\n", err)
		return 2
	}

	ctx := context.Background()
	var newID int64
	if !pinnedExplicit && strings.TrimSpace(*quote) == "" {
		newID, err = plugin.SupersedeFact(ctx, clientName, *oldID, newText, *tags)
	} else {
		effectivePinned := *pinned
		if !pinnedExplicit {
			oldFact, getErr := plugin.GetFact(ctx, clientName, *oldID)
			if getErr != nil {
				fmt.Fprintf(stderr, "[Memory] SupersedeFact failed: %v\n", getErr)
				return 1
			}
			effectivePinned = oldFact.Pinned
		}
		newID, err = plugin.SupersedeFactWithMeta(ctx, clientName, *oldID, newText, memory.FactMeta{
			Tags:        *tags,
			Pinned:      effectivePinned,
			SourceQuote: *quote,
		})
	}
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] SupersedeFact failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "[OK] Superseded fact %d -> new id=%d (client=%q)\n", *oldID, newID, clientName)
	return 0
}

func runMemoryShortTerm(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory short-term", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	clientFlag := fs.String("client", "", "Client namespace")
	summaryFlag := fs.String("summary", "", "Short-term summary text (or pass as trailing positional arguments)")
	ttl := fs.Duration("ttl", 30*time.Minute, "Summary expiration TTL (e.g., 30m, 2h)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	summaryText := resolvePositionalOrFlagText(*summaryFlag, fs.Args())
	if summaryText == "" {
		fmt.Fprintln(stderr, "[Memory] Error: short-term summary cannot be empty")
		return 2
	}

	plugin, cfg, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	clientName, err := resolveCLIClientName(cfg, *clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] %v\n", err)
		return 2
	}

	id, err := plugin.AddShortTerm(context.Background(), clientName, summaryText, *ttl)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] AddShortTerm failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "[OK] Saved short-term summary id=%d client=%q ttl=%s\n", id, clientName, ttl.String())
	return 0
}

func runMemoryList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	clientFlag := fs.String("client", "", "Client namespace")
	query := fs.String("query", "", "Optional search query (runs SearchFacts with lineage resolution)")
	allStates := fs.Bool("all", false, "Include both dormant and superseded historical facts")
	includeDormant := fs.Bool("include-dormant", false, "Include dormant facts")
	includeSuperseded := fs.Bool("include-superseded", false, "Include superseded historical facts")
	limit := fs.Int("limit", 50, "Maximum facts to display")
	asJSON := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	plugin, cfg, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	clientName, err := resolveCLIClientName(cfg, *clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] %v\n", err)
		return 2
	}

	ctx := context.Background()
	var facts []memory.Fact
	if strings.TrimSpace(*query) != "" {
		pinned, pErr := plugin.ListPinnedFacts(ctx, clientName, cfg.Memory.MaxPinnedFacts)
		if pErr != nil {
			fmt.Fprintf(stderr, "[Memory] ListPinnedFacts failed: %v\n", pErr)
			return 1
		}
		dynamic, sErr := plugin.SearchFacts(ctx, clientName, *query, *limit)
		if sErr != nil {
			fmt.Fprintf(stderr, "[Memory] SearchFacts failed: %v\n", sErr)
			return 1
		}
		facts = append(facts, pinned...)
		facts = append(facts, dynamic...)
	} else {
		facts, err = plugin.ListFacts(ctx, clientName, memory.ListFactsOptions{
			IncludeDormant:    *allStates || *includeDormant,
			IncludeSuperseded: *allStates || *includeSuperseded,
			Limit:             *limit,
		})
		if err != nil {
			fmt.Fprintf(stderr, "[Memory] ListFacts failed: %v\n", err)
			return 1
		}
	}

	shortTerm, err := plugin.ListShortTerm(ctx, clientName, cfg.Memory.MaxShortTerm)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] ListShortTerm failed: %v\n", err)
		return 1
	}

	if *asJSON {
		out := map[string]any{
			"client":     clientName,
			"facts":      facts,
			"short_term": shortTerm,
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	fmt.Fprintf(stdout, "== Memory Namespace: %s (facts=%d, active_short_term=%d) ==\n", clientName, len(facts), len(shortTerm))
	for _, f := range facts {
		state := "active"
		if f.Pinned {
			state = "pinned"
		}
		if f.SupersededBy != nil {
			state = fmt.Sprintf("superseded->%d", *f.SupersededBy)
		} else if f.DormantReason != "" {
			state = "dormant:" + f.DormantReason
		}
		tagSuffix := ""
		if f.Tags != "" {
			tagSuffix = fmt.Sprintf(" [tags:%s]", f.Tags)
		}
		fmt.Fprintf(stdout, "  #%d (%s, served=%d)%s: %s\n", f.ID, state, f.ServedCount, tagSuffix, f.Fact)
	}
	for _, st := range shortTerm {
		fmt.Fprintf(stdout, "  [short-term #%d, expires=%s]: %s\n", st.ID, st.ExpiresAt.Format(time.RFC3339), st.Summary)
	}
	return 0
}

func runMemorySweep(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory sweep", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	maxIdle := fs.Duration("max-idle", 30*24*time.Hour, "Hibernate unpinned active facts unserved longer than this duration (e.g., 720h)")
	purgeExpired := fs.Bool("purge-expired", true, "Also delete expired short-term summaries")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	plugin, _, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	ctx := context.Background()
	swept, err := plugin.SweepDormantUnused(ctx, *maxIdle)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] SweepDormantUnused failed: %v\n", err)
		return 1
	}

	var purged int64
	if *purgeExpired {
		purged, err = plugin.PurgeExpired(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "[Memory] PurgeExpired failed: %v\n", err)
			return 1
		}
	}

	fmt.Fprintf(stdout, "[OK] Maintenance complete: dormant_unused=%d (max_idle=%s), short_term_purged=%d\n",
		swept, maxIdle.String(), purged)
	return 0
}

func runMemoryWake(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory wake", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	clientFlag := fs.String("client", "", "Client namespace")
	id := fs.Int64("id", 0, "Fact ID to wake (required)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *id <= 0 {
		fmt.Fprintln(stderr, "[Memory] Error: -id <positive_fact_id> is required")
		return 2
	}

	plugin, cfg, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	clientName, err := resolveCLIClientName(cfg, *clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] %v\n", err)
		return 2
	}

	if err := plugin.WakeFact(context.Background(), clientName, *id); err != nil {
		fmt.Fprintf(stderr, "[Memory] WakeFact failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "[OK] Woke fact id=%d (client=%q)\n", *id, clientName)
	return 0
}

func runMemoryQuoteMissing(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory quote-missing", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "configs/edgecat.example.yaml", "Path to YAML/JSON configuration file")
	dbPath := fs.String("db", "", "Optional override for memory SQLite path")
	clientFlag := fs.String("client", "", "Client namespace")
	id := fs.Int64("id", 0, "Fact ID whose source quote is missing (required)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *id <= 0 {
		fmt.Fprintln(stderr, "[Memory] Error: -id <positive_fact_id> is required")
		return 2
	}

	plugin, cfg, err := openCLIMemoryPlugin(*configPath, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] Failed to open memory store: %v\n", err)
		return 1
	}
	defer func() { _ = plugin.Close() }()

	clientName, err := resolveCLIClientName(cfg, *clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[Memory] %v\n", err)
		return 2
	}

	if err := plugin.MarkQuoteMissing(context.Background(), clientName, *id); err != nil {
		fmt.Fprintf(stderr, "[Memory] MarkQuoteMissing failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "[OK] Marked fact id=%d as quote_missing (client=%q)\n", *id, clientName)
	return 0
}
