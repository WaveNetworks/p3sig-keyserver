package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The docs (p3sig.com docs page) tell users to run these. A release that lacks
// one of them must fail here, not in a customer's terminal (task #3042).
var documentedCommands = []string{
	"root init", "root rotate", "root status",
	"usb init", "usb migrate", "usb clone", "usb register",
	"doctor", "upgrade", "policy",
}

func TestCommandHelp_DocumentedCommands(t *testing.T) {
	for _, c := range documentedCommands {
		h, ok := commandHelp(append(strings.Fields(c), "--help"))
		if !ok || !strings.Contains(h, "p3sig "+c) {
			t.Errorf("%q --help: ok=%v help=%q", c, ok, h)
		}
	}
	if h, ok := commandHelp([]string{"root", "--help"}); !ok || !strings.Contains(h, "root init") || !strings.Contains(h, "root rotate") {
		t.Errorf("root --help = %q", h)
	}
	if h, ok := commandHelp([]string{"nosuch", "--help"}); !ok || h != "" {
		t.Errorf("unknown command: ok=%v h=%q", ok, h)
	}
	if _, ok := commandHelp([]string{"usb", "migrate", "--drive", "x"}); ok {
		t.Error("no help flag must run the command")
	}
}

// TestBinaryHelp runs a built binary (P3SIG_BIN, set by the release workflow on
// the artifact it is about to publish) so the shipped binary itself is checked.
func TestBinaryHelp(t *testing.T) {
	bin := os.Getenv("P3SIG_BIN")
	if bin == "" {
		t.Skip("P3SIG_BIN not set")
	}
	for _, c := range append([]string{"root"}, documentedCommands...) {
		out, err := exec.Command(bin, append(strings.Fields(c), "--help")...).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "p3sig "+strings.Fields(c)[0]) {
			t.Errorf("%s %s --help: %v\n%s", bin, c, err, out)
		}
	}
}
