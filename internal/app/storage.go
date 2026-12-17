package app

import (
	"context"
	"donghuang/internal/hostagent"
	"donghuang/internal/vuln"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

// Storage tools run without loading model configuration, starting sensors or
// executing actions. They create distinct data-conversion outputs; choosing
// these outputs as live state belongs to the release/migration coordinator.
func runStorage(args []string) error {
	if len(args) == 3 && args[0] == "compact-autonomy-state" && args[1] == "--input" {
		return hostagent.CompactAutonomyStateToPlain(args[2])
	}
	if len(args) == 3 && args[0] == "export-autonomy-state" && args[1] == "--input" {
		b, err := hostagent.ExportAutonomyStateJSON(args[2])
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	if len(args) == 3 && (args[0] == "export-host-state" || args[0] == "compact-host-state") && args[1] == "--input" {
		if args[0] == "compact-host-state" {
			return hostagent.CompactHostStateToPlain(args[2])
		}
		b, err := hostagent.ExportHostStateJSON(args[2])
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	if len(args) == 3 && args[0] == "check-history" {
		size, err := strconv.ParseInt(args[1], 10, 64)
		items, itemErr := strconv.ParseInt(args[2], 10, 64)
		if err != nil || itemErr != nil || size < 2 || size > vuln.SnapshotReadLimit() || items < 1 {
			return fmt.Errorf("漏洞历史预检参数无效")
		}
		return vuln.CheckHistory(context.Background(), os.Stdin, size, items)
	}
	if len(args) == 0 || args[0] != "migrate-vulnerabilities" && args[0] != "export-vulnerabilities" && args[0] != "status" {
		return errors.New("用法：donghuang storage migrate-vulnerabilities --input 快照.json --output 新库.sqlite；export-vulnerabilities --input 库.sqlite --output 新快照.json；status --input 库.sqlite")
	}
	mode := args[0]
	flags := flag.NewFlagSet("donghuang storage "+mode, flag.ContinueOnError)
	input := flags.String("input", "", "explicit source path (never edited)")
	output := flags.String("output", "", "new destination path (must not already exist)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *input == "" || mode != "status" && *output == "" || mode == "status" && *output != "" {
		return errors.New("需要明确输入路径及迁移/导出的新输出路径")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch mode {
	case "migrate-vulnerabilities":
		receipt, err := vuln.MigrateSnapshotFile(ctx, *input, *output)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(receipt)
	case "export-vulnerabilities":
		if err := vuln.ExportSnapshotFile(ctx, *input, *output); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"exported": true, "source_kept": true, "live_state_changed": false})
	default:
		e, err := vuln.OpenEvidenceStore(ctx, *input, false)
		if err != nil {
			return err
		}
		defer e.Close()
		head, found, err := e.Head(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"published": found, "generation": head.Generation, "state": head.Snapshot.State, "counts": head.Counts, "source_sha256": head.SourceHash})
	}
}
