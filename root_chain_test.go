package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func classicalRoot(t *testing.T) rootKey {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	return rootKey{SSH: s}
}

func hybridRoot(t *testing.T) rootKey {
	seed := make([]byte, 32)
	rand.Read(seed)
	pq, err := NewHybridSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	return rootKey{SSH: s, PQ: pq}
}

func stateOf(k rootKey, v int64) rootState {
	st := rootState{Pin: k.pin(), Key: authorizedKey(k.SSH.PublicKey()), Version: v}
	if k.PQ != nil {
		st.PQ = base64.StdEncoding.EncodeToString(k.PQ.PublicKey())
	}
	return st
}

// task #2928: v0 classical (today's zm1D8lhm-style root) -> v1 hybrid (the
// post-quantum cut-over) -> v2 -> v3, each link signed by old AND new root.
func TestRootChainHandovers(t *testing.T) {
	now := time.Now()
	roots := []rootKey{classicalRoot(t), hybridRoot(t), hybridRoot(t), hybridRoot(t)}
	var chain []signedHandover
	for v := 1; v < len(roots); v++ {
		l, err := signHandover(roots[v-1], roots[v], "acct", int64(v), now, 365*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, l)
	}

	// A chain of 3 handovers is followed from the original pin.
	got, err := walkRootChain(chain, stateOf(roots[0], 0), "acct", now)
	if err != nil || got.Pin != roots[3].pin() || got.Version != 3 || !strings.HasPrefix(got.Pin, "P3PQ:") {
		t.Fatalf("walk from v0: %+v %v", got, err)
	}
	// An agent offline across 2 handovers (at v1) catches up.
	if got, err = walkRootChain(chain, stateOf(roots[1], 1), "acct", now); err != nil || got.Version != 3 || got.Pin != roots[3].pin() {
		t.Fatalf("catch-up from v1: %+v %v", got, err)
	}
	// Up to date: nothing to do.
	if got, err = walkRootChain(chain, stateOf(roots[3], 3), "acct", now); err != nil || got.Version != 3 {
		t.Fatalf("at v3: %+v %v", got, err)
	}

	// Rollback: an agent at v3 is never moved back, even by valid old links; a
	// chain that stops at v1 leaves an agent at v2 where it is.
	if got, _ = walkRootChain(chain[:1], stateOf(roots[2], 2), "acct", now); got.Version != 2 || got.Pin != roots[2].pin() {
		t.Fatalf("rollback moved the agent: %+v", got)
	}

	// Forged link: a stolen-key attacker swaps in their own root at v2.
	evil := hybridRoot(t)
	forged, _ := signHandover(evil, evil, "acct", 2, now, 0)
	bad := append(append([]signedHandover{}, chain[0]), forged, chain[2])
	if _, err := walkRootChain(bad, stateOf(roots[0], 0), "acct", now); err == nil {
		t.Fatal("forged link accepted")
	}
	// Old root stolen: the attacker signs as the real v1 but cannot sign as the new root
	// with a key they then publish under someone else's name — and a link without the
	// new root's signature is refused.
	l2, _ := signHandover(roots[1], evil, "acct", 2, now, 0)
	l2.NewSig = ""
	if _, err := walkRootChain([]signedHandover{chain[0], l2}, stateOf(roots[0], 0), "acct", now); err == nil {
		t.Fatal("handover without the new root's signature accepted")
	}
	l2, _ = signHandover(roots[1], evil, "acct", 2, now, 0)
	l2.NewHybrid = ""
	if _, err := walkRootChain([]signedHandover{chain[0], l2}, stateOf(roots[0], 0), "acct", now); err == nil {
		t.Fatal("hybrid new root without its hybrid signature accepted")
	}
	// A hybrid old root must co-sign with ML-DSA too (Ed25519 alone is not enough).
	l2, _ = signHandover(roots[1], roots[2], "acct", 2, now, 0)
	l2.OldHybrid = ""
	if _, err := walkRootChain([]signedHandover{chain[0], l2}, stateOf(roots[0], 0), "acct", now); err == nil {
		t.Fatal("hybrid old root without its hybrid signature accepted")
	}
	// Gap, other account, tampered payload.
	if _, err := walkRootChain([]signedHandover{chain[0], chain[2]}, stateOf(roots[0], 0), "acct", now); err == nil {
		t.Fatal("gap accepted")
	}
	if _, err := walkRootChain(chain, stateOf(roots[0], 0), "other", now); err == nil {
		t.Fatal("other account's chain accepted")
	}
	tp := chain[0]
	tp.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(mustB64(t, tp.Payload), `"version":1`, `"version":1 `, 1)))
	if _, err := walkRootChain([]signedHandover{tp}, stateOf(roots[0], 0), "acct", now); err == nil {
		t.Fatal("tampered payload accepted")
	}
	// The newest root expired: refused; an expired intermediate root is fine.
	later := now.Add(366 * 24 * time.Hour)
	if _, err := walkRootChain(chain, stateOf(roots[0], 0), "acct", later); err == nil {
		t.Fatal("expired newest root accepted")
	}
	fresh, _ := signHandover(roots[3], roots[0], "acct", 4, later, time.Hour)
	if got, err := walkRootChain(append(chain, fresh), stateOf(roots[0], 0), "acct", later); err != nil || got.Version != 4 {
		t.Fatalf("expired intermediates: %+v %v", got, err)
	}
}

func mustB64(t *testing.T, s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Agent end to end (task #2928): pinned to root A, the server rotates to root B
// and serves the A->B handover. The agent follows it with no re-pin, keeps
// accepting its original --root A afterwards, and refuses a chain to a root
// that A did not hand over to.
func TestAgentPullFollowsRootHandover(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	f := newPolicyFixture(t) // root A
	pinA := f.rootFP
	rootA := rootKey{SSH: f.root}
	rootB := classicalRoot(t)
	link, err := signHandover(rootA, rootB, "7", 1, f.now, 0)
	if err != nil {
		t.Fatal(err)
	}
	underB := func(chain []signedHandover, root ssh.Signer) *SignedPolicy {
		g := *f
		g.root = root
		sp := g.signed(t, f.chip, 5, f.caKey)
		sp.RootChain = chain
		sp.RootChainOrigin = &rootOrigin{Key: authorizedKey(f.root.PublicKey())}
		return sp
	}
	var serve any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"results": serve})
	}))
	defer srv.Close()
	_, mk, _ := ed25519.GenerateKey(rand.Reader)
	out := t.TempDir()

	// Before the handover: plain pull under A.
	serve = f.signed(t, f.chip, 4, f.caKey)
	if err := agentPullWith(srv.URL, "m1", mk, out, pinA, true); err != nil {
		t.Fatal(err)
	}
	// Policy now issued under B, with the chain: followed, new pin stored.
	serve = underB([]signedHandover{link}, rootB.SSH)
	if err := agentPullWith(srv.URL, "m1", mk, out, pinA, true); err != nil {
		t.Fatalf("handover not followed: %v", err)
	}
	st := loadPolicyState(out)
	if st.RootFP != rootB.pin() || st.RootOrigin != pinA || st.RootVersion != 1 {
		t.Fatalf("state after handover: %+v", st)
	}
	// The agent's unit still says --root A: fine, it maps to the walked pin.
	if err := agentPullWith(srv.URL, "m1", mk, out, pinA, true); err != nil {
		t.Fatalf("second pull with the original pin: %v", err)
	}
	// Rollback: a policy under A again (no chain) is refused now.
	serve = f.signed(t, f.chip, 6, f.caKey)
	if err := agentPullWith(srv.URL, "m1", mk, out, pinA, true); err == nil {
		t.Fatal("policy under the old root accepted after the handover")
	}

	// A fresh agent pinned to A, served a chain A -> evil that A never signed.
	evil := classicalRoot(t)
	forged, _ := signHandover(evil, evil, "7", 1, f.now, 0)
	serve = underB([]signedHandover{forged}, evil.SSH)
	if err := agentPullWith(srv.URL, "m1", mk, t.TempDir(), pinA, true); err == nil {
		t.Fatal("forged root chain accepted")
	}
}

// TestZZEmitRootChainServerFixture writes the fixture the PHP server checks its
// policyRootHandover verification against (p3sig tests/root_handover_server_test.php):
//
//	P3SIG_ROOT_CHAIN_FIXTURE=../p3sig/tests/fixtures/root_chain_server.json go test -run TestZZEmitRootChainServerFixture
//
// roots[0] classical (today's root) -> roots[1] hybrid -> roots[2] hybrid, plus
// links the server must refuse: old root only (new root's sigs swapped for a
// stranger's), a classical root handing over without the new hybrid co-sig,
// a hybrid old root without its hybrid sig, and a link signed by a stranger.
func TestZZEmitRootChainServerFixture(t *testing.T) {
	out := os.Getenv("P3SIG_ROOT_CHAIN_FIXTURE")
	if out == "" {
		t.Skip("set P3SIG_ROOT_CHAIN_FIXTURE to write the PHP fixture")
	}
	now := time.Now()
	ttl := 10 * 365 * 24 * time.Hour
	roots := []rootKey{classicalRoot(t), hybridRoot(t), hybridRoot(t)}
	stranger := hybridRoot(t)
	type root struct {
		Key string `json:"key"`
		PQ  string `json:"pq,omitempty"`
		Pin string `json:"pin"`
	}
	var rs []root
	for _, r := range roots {
		st := stateOf(r, 0)
		rs = append(rs, root{st.Key, st.PQ, st.Pin})
	}
	var chain []signedHandover
	for v := 1; v < len(roots); v++ {
		l, err := signHandover(roots[v-1], roots[v], "user:1", int64(v), now, ttl)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, l)
	}
	// Forgeries, each against the v0 -> v1 or v1 -> v2 step.
	byStranger, _ := signHandover(stranger, roots[1], "user:1", 1, now, ttl) // prev_pin is the stranger's
	byStrangerAsV0 := byStranger
	{ // same payload as the real v1 link, but the old signature is the stranger's
		x, _ := signHandover(roots[0], roots[1], "user:1", 1, now, ttl)
		y, _ := signHandover(stranger, roots[1], "user:1", 1, now, ttl)
		x.OldSig = y.OldSig
		byStrangerAsV0 = x
	}
	noNewSig := chain[0]
	noNewSig.NewSig = ""
	noNewHybrid := chain[0]
	noNewHybrid.NewHybrid = ""
	noOldHybrid := chain[1]
	noOldHybrid.OldHybrid = ""
	otherAccount, _ := signHandover(roots[0], roots[1], "user:2", 1, now, ttl)
	expired, _ := signHandover(roots[0], roots[1], "user:1", 1, now.Add(-2*time.Hour), time.Hour)
	j, _ := json.MarshalIndent(map[string]any{
		"account": "user:1", "roots": rs, "chain": chain,
		"forged": map[string]signedHandover{
			"stranger_prev":    byStranger,
			"stranger_old_sig": byStrangerAsV0,
			"no_new_sig":       noNewSig,
			"no_new_hybrid":    noNewHybrid,
			"no_old_hybrid_v2": noOldHybrid,
			"other_account":    otherAccount,
			"expired":          expired,
		},
	}, "", " ")
	if err := os.WriteFile(out, j, 0o644); err != nil {
		t.Fatal(err)
	}
}
