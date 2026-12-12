package main

// p3sig upgrade — account-wide upgrades the owner runs from the binary, never a host
// script (task #2983 step 5, feedback: owner steps are p3sig subcommands only).
//
//   p3sig upgrade pq drop-classical [--apply --reason "<your words>"]
//
// A vault-signed request to the server action pqDropClassical, which runs the same §6
// planner as scripts/pq-drop-classical.php. Dry run by default (prints what would be
// dropped); --apply needs --reason, logged on the server as the audit reason with the
// counts and the signing key. Only the vault key: a delegated device or a browser
// session is refused server-side, so this never falls back to --with.

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

type pqDropResult struct {
	Applied bool           `json:"applied"`
	DryRun  bool           `json:"dry_run"`
	Counts  map[string]int `json:"counts"`
}

func cmdUpgrade(args []string) error {
	if len(args) < 2 || args[0] != "pq" || args[1] != "drop-classical" {
		return errors.New("usage: p3sig upgrade pq drop-classical [--apply --reason \"<your words>\"]")
	}
	f := parseFlags(args[2:])
	call, _, err := policyCaller(f, false) // vault key only (the server refuses anything else)
	if err != nil {
		return err
	}
	r, err := pqDropClassical(call, f["apply"] == "true", f["reason"])
	if err != nil {
		return err
	}
	printPqDrop(os.Stdout, r)
	return nil
}

// pqDropClassical sends the signed request; apply requires the owner's words (8+ chars),
// checked here too so a forgotten --reason fails before anything is signed.
func pqDropClassical(call policyCall, apply bool, reason string) (pqDropResult, error) {
	var r pqDropResult
	form := url.Values{}
	if apply {
		reason = strings.TrimSpace(reason)
		if len(reason) < 8 || reason == "true" {
			return r, errors.New("--apply needs --reason \"<your own words approving the drop>\" (8+ characters); it is logged as the audit reason")
		}
		form.Set("apply", "1")
		form.Set("owner_quote", reason)
	}
	if err := call("pqDropClassical", form, &r); err != nil {
		return r, err
	}
	if apply && !r.Applied {
		return r, errors.New("server did not apply the drop (answered as a dry run)")
	}
	return r, nil
}

func printPqDrop(w io.Writer, r pqDropResult) {
	keys := make([]string, 0, len(r.Counts))
	total := 0
	for k, n := range r.Counts {
		keys = append(keys, k)
		total += n
	}
	sort.Strings(keys)
	if r.Applied {
		fmt.Fprintln(w, "post-quantum drop APPLIED (logged as pq_drop_classical with your words):")
	} else {
		fmt.Fprintln(w, "dry run: nothing changed. The drop would remove:")
	}
	for _, k := range keys {
		fmt.Fprintf(w, "  %-32s %d\n", k, r.Counts[k])
	}
	fmt.Fprintf(w, "  %-32s %d\n", "total", total)
	if !r.Applied {
		if total == 0 {
			fmt.Fprintln(w, "nothing classical is left to drop.")
		} else {
			fmt.Fprintln(w, "to apply: p3sig upgrade pq drop-classical --apply --reason \"<your words>\"")
		}
	}
}
