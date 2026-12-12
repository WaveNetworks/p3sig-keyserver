package main

import "strings"

// helpWords is the command words before the first flag: "usb migrate --help" → [usb migrate].
func helpWords(args []string) []string {
	var w []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			break
		}
		w = append(w, a)
	}
	return w
}

// commandHelp answers `p3sig CMD [SUB] -h|--help` from the usage text without
// running the command (task #3042: `usb migrate --help` used to start a
// migration, `doctor --help` ran the checks). ok=false when no help flag was
// given; "" with ok=true means no usage line names that command.
func commandHelp(args []string) (string, bool) {
	if len(args) < 2 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		return "", false
	}
	asked := false
	for _, a := range args[1:] {
		if a == "-h" || a == "--help" {
			asked = true
		}
	}
	if !asked {
		return "", false
	}
	words := helpWords(args)
	for len(words) > 0 {
		if h := usageFor(strings.Join(words, " ")); h != "" {
			return h, true
		}
		words = words[:len(words)-1] // "usb bogus --help" falls back to every usb line
	}
	return "", true
}

// usageFor returns the usage entries starting "p3sig PREFIX" plus their
// continuation lines (indented text under an entry).
func usageFor(prefix string) string {
	var b strings.Builder
	in := false
	for _, line := range strings.Split(usageText(), "\n") {
		t := strings.TrimLeft(line, " ")
		indent := len(line) - len(t)
		switch {
		case indent == 2 && strings.HasPrefix(t, "p3sig "):
			rest := strings.TrimPrefix(t, "p3sig ")
			in = rest == prefix || strings.HasPrefix(rest, prefix+" ")
		case indent <= 2:
			in = false
		}
		if in {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}
