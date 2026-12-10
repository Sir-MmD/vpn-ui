// Command vpnui-migrate converts a vpn-ui 1.9.x SQLite database into the
// 3x-ui v3 schema used by the v3 port.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/mhsanaei/3x-ui/v3/internal/migration/vpnui"
)

func main() {
	oldPath := flag.String("old", "", "path to the vpn-ui 1.9.x SQLite database")
	newPath := flag.String("new", "", "path for the new v3 SQLite database")
	dryRun := flag.Bool("dry-run", false, "read and report without creating the new database")
	force := flag.Bool("force", false, "allow an existing new database (the migration is insert-only)")
	jsonOut := flag.Bool("json", false, "print the report as JSON")
	flag.Parse()

	report, err := vpnui.Migrate(vpnui.Options{
		OldPath: *oldPath,
		NewPath: *newPath,
		DryRun:  *dryRun,
		Force:   *force,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "vpnui-migrate: %v\n", err)
		if report != nil && !*jsonOut {
			printReport(report)
		}
		os.Exit(1)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "vpnui-migrate: encode report: %v\n", err)
			os.Exit(1)
		}
		return
	}
	printReport(report)
}

func printReport(r *vpnui.Report) {
	mode := "migrated"
	if r.DryRun {
		mode = "dry-run"
	}
	fmt.Printf("vpn-ui -> v3 %s\n", mode)
	fmt.Printf("  old: %s\n", r.OldPath)
	if !r.DryRun {
		fmt.Printf("  new: %s\n", r.NewPath)
	}
	fmt.Println("  source rows:")
	printCounts(r.OldCounts)
	if !r.DryRun {
		fmt.Println("  new database:")
		printCounts(r.NewCounts)
		fmt.Println("  inserted:")
		printCounts(r.Inserted)
	}
	if len(r.Warnings) > 0 {
		fmt.Println("  warnings:")
		for _, w := range r.Warnings {
			fmt.Printf("    - %s\n", w)
		}
	}
}

func printCounts(counts map[string]int) {
	if len(counts) == 0 {
		fmt.Println("    (none)")
		return
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("    %-20s %d\n", k+":", counts[k])
	}
}
