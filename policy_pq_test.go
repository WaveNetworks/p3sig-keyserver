package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// pqVault: a vault root whose Ed25519 key and hybrid key come from one seed (§3).
type pqVault struct {
	ssh    ssh.Signer
	hybrid *HybridSigner
	pin    string
}

func newPQVault(t *testing.T) pqVault {
	t.Helper()
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHybridSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	return pqVault{ssh: s, hybrid: h, pin: rootPQFingerprint(h.PublicKey())}
}

// signedPQ: the v1 fixture with root = vault, plus hybrid co-signatures everywhere.
func signedPQ(t *testing.T, f *policyFixture, v pqVault, by ssh.Signer) *SignedPolicy {
	t.Helper()
	f.root = v.ssh
	sp := f.signed(t, by, 3, f.caKey)
	sp.RootPQKey = base64.StdEncoding.EncodeToString(v.hybrid.PublicKey())
	for i := range sp.Chain {
		if err := cosignVault(&sp.Chain[i], ctxDelegation, v.hybrid); err != nil {
			t.Fatal(err)
		}
	}
	if err := cosignVault(sp.Revocations, ctxRevocations, v.hybrid); err != nil {
		t.Fatal(err)
	}
	if err := cosignVault(&sp.Policy, ctxPolicy, v.hybrid); err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestPolicyPQ_HybridAcceptedUnderPQPin(t *testing.T) {
	f := newPolicyFixture(t)
	v := newPQVault(t)
	for _, dev := range []ssh.Signer{f.chip, f.dongle} {
		if _, err := verifySignedPolicy(signedPQ(t, f, v, dev), v.pin, policyState{}, f.now); err != nil {
			t.Fatalf("%s: %v", dev.PublicKey().Type(), err)
		}
	}
	// The same response still verifies for a v1 agent pinned on the Ed25519 fingerprint.
	if _, err := verifySignedPolicy(signedPQ(t, f, v, f.dongle), ssh.FingerprintSHA256(v.ssh.PublicKey()), policyState{}, f.now); err != nil {
		t.Fatalf("v1 pin: %v", err)
	}
}

func TestPolicyPQ_Refusals(t *testing.T) {
	f := newPolicyFixture(t)
	v := newPQVault(t)
	other := newPQVault(t)
	cases := map[string]func(sp *SignedPolicy){
		"classical-only policy":      func(sp *SignedPolicy) { sp.Policy.HybridSig = "" },
		"classical-only delegation":  func(sp *SignedPolicy) { sp.Chain[1].HybridSig = "" },
		"classical-only revocations": func(sp *SignedPolicy) { sp.Revocations.HybridSig = "" },
		"no root_pq_key":             func(sp *SignedPolicy) { sp.RootPQKey = "" },
		"swapped root_pq_key": func(sp *SignedPolicy) {
			sp.RootPQKey = base64.StdEncoding.EncodeToString(other.hybrid.PublicKey())
		},
		"hybrid by another vault":              func(sp *SignedPolicy) { _ = cosignVault(&sp.Policy, ctxPolicy, other.hybrid) },
		"delegation hybrid replayed as policy": func(sp *SignedPolicy) { sp.Policy.HybridSig = sp.Chain[0].HybridSig },
		"policy hybrid under wrong context":    func(sp *SignedPolicy) { _ = cosignVault(&sp.Policy, ctxDelegation, v.hybrid) },
		"corrupted ML-DSA half": func(sp *SignedPolicy) {
			raw, _ := base64.StdEncoding.DecodeString(sp.Policy.HybridSig)
			raw[len(raw)-100] ^= 1
			sp.Policy.HybridSig = base64.StdEncoding.EncodeToString(raw)
		},
		"corrupted Ed25519 half": func(sp *SignedPolicy) {
			raw, _ := base64.StdEncoding.DecodeString(sp.Policy.HybridSig)
			raw[5] ^= 1
			sp.Policy.HybridSig = base64.StdEncoding.EncodeToString(raw)
		},
	}
	for name, mutate := range cases {
		sp := signedPQ(t, f, v, f.dongle)
		mutate(sp)
		if _, err := verifySignedPolicy(sp, v.pin, policyState{}, f.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A root_pq_key whose Ed25519 half isn't the root key: pin of `other` matches, root key doesn't.
	sp := signedPQ(t, f, v, f.dongle)
	sp.RootPQKey = base64.StdEncoding.EncodeToString(other.hybrid.PublicKey())
	if _, err := verifySignedPolicy(sp, other.pin, policyState{}, f.now); err == nil || !strings.Contains(err.Error(), "not the pinned root") {
		t.Errorf("mismatched halves: %v", err)
	}
}

func TestPolicyPQ_AccountPolicy(t *testing.T) {
	f := newPolicyFixture(t)
	v := newPQVault(t)
	sp := signedPQ(t, f, v, f.dongle)
	ap := AccountPolicy{Account: "7", Version: 4, Issued: f.now.Unix(), Expires: f.now.Unix() + 3600, KRLSpec: "# none"}
	b, err := signAccountPolicy(f.dongle, ap)
	if err != nil {
		t.Fatal(err)
	}
	sp.AccountPolicy = &b
	_, errNo := verifyAccountPolicy(sp, v.pin, "m1", policyState{}, f.now)
	if errNo == nil || !strings.Contains(errNo.Error(), "hybrid") {
		t.Fatalf("classical-only account policy under PQ pin: %v", errNo)
	}
	if err := cosignVault(sp.AccountPolicy, ctxAccountPolicy, v.hybrid); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAccountPolicy(sp, v.pin, "m1", policyState{}, f.now); err != nil && strings.Contains(err.Error(), "hybrid") {
		t.Fatalf("hybrid account policy refused on the hybrid check: %v", err)
	}
}
