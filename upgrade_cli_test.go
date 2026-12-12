package main

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// fakePqDropCall records what was sent and answers like pqDropClassical.
func fakePqDropCall(sent *url.Values) policyCall {
	return func(action string, extra url.Values, v any) error {
		if action != "pqDropClassical" {
			panic("wrong action " + action)
		}
		*sent = extra
		r := v.(*pqDropResult)
		r.Applied = extra.Get("apply") == "1"
		r.DryRun = !r.Applied
		r.Counts = map[string]int{"secret_ed25519_copies": 3, "keys_classical_kem": 1}
		return nil
	}
}

func TestPqDrop_DryRunByDefault(t *testing.T) {
	var sent url.Values
	r, err := pqDropClassical(fakePqDropCall(&sent), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if sent.Get("apply") != "" || sent.Get("owner_quote") != "" || r.Applied {
		t.Fatalf("dry run sent apply/quote: %v", sent)
	}
	var b bytes.Buffer
	printPqDrop(&b, r)
	if !strings.Contains(b.String(), "dry run") || !strings.Contains(b.String(), "total                            4") {
		t.Fatalf("output: %s", b.String())
	}
}

func TestPqDrop_ApplyNeedsReason(t *testing.T) {
	var sent url.Values
	for _, bad := range []string{"", "true", "  short "} {
		if _, err := pqDropClassical(fakePqDropCall(&sent), true, bad); err == nil {
			t.Fatalf("apply with reason %q accepted", bad)
		}
		if sent != nil {
			t.Fatalf("request sent without a reason: %v", sent)
		}
	}
}

func TestPqDrop_ApplySendsWords(t *testing.T) {
	var sent url.Values
	r, err := pqDropClassical(fakePqDropCall(&sent), true, " I approve dropping classical copies ")
	if err != nil {
		t.Fatal(err)
	}
	if sent.Get("apply") != "1" || sent.Get("owner_quote") != "I approve dropping classical copies" || !r.Applied {
		t.Fatalf("sent %v result %+v", sent, r)
	}
}

func TestPqDrop_RefusesSilentDryRun(t *testing.T) {
	call := func(action string, extra url.Values, v any) error {
		v.(*pqDropResult).DryRun = true
		return nil
	}
	if _, err := pqDropClassical(call, true, "I approve the drop now"); err == nil {
		t.Fatal("an apply answered as a dry run was reported as success")
	}
}
