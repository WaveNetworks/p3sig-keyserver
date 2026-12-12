package main

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Allowlist freshness (task #2983): an allowlist past its own expiry is accepted
// only while a root-delegated freshness key vouches for its exact hash + version
// under group "keyserver:<server id>".
func TestKSAllowlist_Freshness(t *testing.T) {
	f := newPolicyFixture(t)
	fresh := newSigner(t, true)
	apps := map[string]ksApp{"a0123456789abcdef01234567": {Key: ksTestAppKey(t), IPs: []string{"185.146.165.194"}}}
	a := ksAllow(f, 5, apps)
	a.Expires = f.now.Add(-time.Hour).Unix() // its own expiry has passed

	build := func(key ssh.Signer, delegAccount string, fr func(hash string) Freshness) *SignedPolicy {
		sp := ksSigned(t, f, f.dongle, a)
		db, err := signFreshnessDelegation(f.root, FreshnessDelegation{Account: delegAccount, Key: authorizedKey(key.PublicKey()), Issued: f.now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		sp.FreshnessChain = []signedBlob{db}
		sp.FreshnessSigner = authorizedKey(key.PublicKey())
		if fr != nil {
			fb, err := signFreshness(key, fr(ksAllowlistHash(*sp.KeyserverAllowlist)))
			if err != nil {
				t.Fatal(err)
			}
			sp.Freshness = &fb
		}
		return sp
	}
	good := func(h string) Freshness {
		return Freshness{Account: "7", Group: ksFreshnessGroup(ksTestServer), PolicyHash: h, Version: 5, Issued: f.now.Unix(), Expires: f.now.Add(36 * time.Hour).Unix()}
	}

	// Expired, no statement: refused (fail closed, nothing applied).
	if _, _, err := verifyKSAllowlist(build(fresh, "7", nil), f.rootFP, ksTestServer, policyState{}, f.now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired allowlist without freshness must be refused, got %v", err)
	}
	// Expired + valid statement: accepted.
	got, st, err := verifyKSAllowlist(build(fresh, "7", good), f.rootFP, ksTestServer, policyState{}, f.now)
	if err != nil || len(got.Apps) != 1 || st.Version != 5 {
		t.Fatalf("freshened allowlist refused: %v", err)
	}

	bad := map[string]func() *SignedPolicy{
		"machine-policy group": func() *SignedPolicy {
			return build(fresh, "7", func(h string) Freshness { x := good(h); x.Group = ""; return x })
		},
		"other key server": func() *SignedPolicy {
			return build(fresh, "7", func(h string) Freshness { x := good(h); x.Group = ksFreshnessGroup("someoneElse00000"); return x })
		},
		"other hash": func() *SignedPolicy {
			return build(fresh, "7", func(h string) Freshness { x := good(h); x.PolicyHash = "sha256:00"; return x })
		},
		"other version": func() *SignedPolicy {
			return build(fresh, "7", func(h string) Freshness { x := good(h); x.Version = 4; return x })
		},
		"statement expired": func() *SignedPolicy {
			return build(fresh, "7", func(h string) Freshness {
				x := good(h)
				x.Issued, x.Expires = f.now.Add(-48*time.Hour).Unix(), f.now.Add(-time.Minute).Unix()
				return x
			})
		},
		"issued in the future": func() *SignedPolicy {
			return build(fresh, "7", func(h string) Freshness { x := good(h); x.Issued = f.now.Add(24 * time.Hour).Unix(); return x })
		},
		"key delegated for another account": func() *SignedPolicy { return build(fresh, "8", good) },
		"undelegated key": func() *SignedPolicy {
			sp := build(fresh, "7", nil)
			rogue := newSigner(t, true)
			fb, _ := signFreshness(rogue, good(ksAllowlistHash(*sp.KeyserverAllowlist)))
			sp.Freshness, sp.FreshnessSigner = &fb, authorizedKey(rogue.PublicKey())
			return sp
		},
		"policy device as freshness key": func() *SignedPolicy {
			sp := build(fresh, "7", nil)
			fb, _ := signFreshness(f.dongle, good(ksAllowlistHash(*sp.KeyserverAllowlist)))
			sp.Freshness, sp.FreshnessSigner = &fb, authorizedKey(f.dongle.PublicKey())
			return sp
		},
	}
	for name, mk := range bad {
		if _, _, err := verifyKSAllowlist(mk(), f.rootFP, ksTestServer, policyState{}, f.now); err == nil {
			t.Errorf("%s: expired allowlist must stay refused", name)
		}
	}

	// A still-live allowlist needs no statement, and a broken one does not hurt it.
	a.Expires = f.now.Add(time.Hour).Unix()
	if _, _, err := verifyKSAllowlist(build(fresh, "7", func(h string) Freshness { x := good(h); x.Version = 4; return x }), f.rootFP, ksTestServer, policyState{}, f.now); err != nil {
		t.Fatalf("live allowlist refused because of a bad statement: %v", err)
	}
}
