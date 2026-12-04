package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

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

// TestZZEmitPQServerFixture writes the fixture the PHP server test checks its
// hybrid_sig / root_pq_key handling against (p3sig tests/policy_pq_server_test.php):
//
//	P3SIG_PQ_SERVER_FIXTURE=../p3sig/tests/fixtures/policy_pq_server.json go test -run TestZZEmitPQServerFixture
func TestZZEmitPQServerFixture(t *testing.T) {
	out := os.Getenv("P3SIG_PQ_SERVER_FIXTURE")
	if out == "" {
		t.Skip("set P3SIG_PQ_SERVER_FIXTURE to write the PHP fixture")
	}
	v, other := newPQVault(t), newPQVault(t)
	_, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	dev, err := ssh.NewSignerFromKey(devPriv)
	if err != nil {
		t.Fatal(err)
	}
	type blob struct {
		Kind      string `json:"kind"`
		Ctx       string `json:"ctx"`
		Payload   string `json:"payload"`
		Sig       string `json:"sig"`
		HybridSig string `json:"hybrid_sig"`
		OtherSig  string `json:"other_vault_hybrid_sig"` // a valid hybrid sig by a DIFFERENT vault: must be refused
	}
	var blobs []blob
	add := func(kind, ctx string, b signedBlob, err error) {
		if err != nil {
			t.Fatal(err)
		}
		o := b
		if err := cosignVault(&b, ctx, v.hybrid); err != nil {
			t.Fatal(err)
		}
		if err := cosignVault(&o, ctx, other.hybrid); err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, blob{kind, ctx, b.Payload, b.Sig, b.HybridSig, o.HybridSig})
	}
	now := time.Now().Unix()
	b, err := signDelegation(v.ssh, Delegation{Account: "user:1", DeviceKey: authorizedKey(dev.PublicKey()), Label: "fixture", Issued: now})
	add("delegation", ctxDelegation, b, err)
	b, err = signRevocations(v.ssh, Revocations{Account: "user:1", Version: 1, Revoked: []string{}})
	add("revocations", ctxRevocations, b, err)
	b, err = signPolicy(dev, Policy{Account: "user:1", Version: 1})
	add("policy", ctxPolicy, b, err)
	b, err = signFreshnessDelegation(v.ssh, FreshnessDelegation{Account: "user:1", Key: authorizedKey(dev.PublicKey()), Label: "fixture", Issued: now})
	add("freshness_delegation", ctxFreshnessDelegation, b, err)
	b, err = signAccountPolicy(dev, AccountPolicy{Account: "user:1", Version: 1, Expires: now + 86400})
	add("account_policy", ctxAccountPolicy, b, err)
	otherEd, _ := ssh.NewPublicKey(ed25519.PublicKey(other.hybrid.PublicKey()[:32]))
	fx := map[string]any{
		"root_key":          authorizedKey(v.ssh.PublicKey()),
		"root_pq_key":       base64.StdEncoding.EncodeToString(v.hybrid.PublicKey()),
		"root_pq_pin":       v.pin,
		"other_root_key":    authorizedKey(otherEd),
		"other_root_pq_key": base64.StdEncoding.EncodeToString(other.hybrid.PublicKey()),
		"device_key":        authorizedKey(dev.PublicKey()),
		"blobs":             blobs,
	}
	j, _ := json.MarshalIndent(fx, "", " ")
	if err := os.WriteFile(out, append(j, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
