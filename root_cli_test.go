package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// rootFake wraps the policy fake with what p3sig's policyRootHandover does:
// it walks one link from the current root and moves the root (task #2928).
type rootFake struct {
	*fakePolicyServer
	version int64
	chain   []signedHandover
	key     string // first root's line (the origin pinned by agents)
}

func (s *rootFake) call(action string, f url.Values, v any) error {
	switch action {
	case "policyRootHandover":
		cur := rootState{Key: s.rootKey, PQ: s.rootPQ, Version: s.version}
		k, _ := parseKey(s.rootKey)
		cur.Pin = ssh.FingerprintSHA256(k)
		if s.rootPQ != "" {
			raw, _ := base64.StdEncoding.DecodeString(s.rootPQ)
			cur.Pin = rootPQFingerprint(raw)
		}
		link := signedHandover{Payload: f.Get("payload"), OldSig: f.Get("old_sig"), OldHybrid: f.Get("old_hybrid"), NewSig: f.Get("new_sig"), NewHybrid: f.Get("new_hybrid")}
		next, err := walkRootChain([]signedHandover{link}, cur, "user:1", time.Now())
		if err != nil {
			return err
		}
		if next.Version != s.version+1 {
			return errors.New("not the next version")
		}
		s.rootKey, s.rootPQ, s.version = next.Key, next.PQ, next.Version
		s.chain = append(s.chain, link)
		// like the server: blobs signed by the old root no longer count
		s.delegations, s.revocations = map[string]signedBlob{}, nil
		return nil
	case "getPolicyStatus":
		var st map[string]any
		if err := s.fakePolicyServer.call(action, f, &st); err != nil {
			return err
		}
		st["root_version"] = s.version
		ds := []map[string]any{}
		for fp, b := range s.prevDelegations() {
			var d Delegation
			raw, _ := base64.StdEncoding.DecodeString(b.Payload)
			_ = json.Unmarshal(raw, &d)
			ds = append(ds, map[string]any{"device_fp": fp, "device_key": d.DeviceKey, "label": d.Label, "expires": d.Expires, "revoked": contains(s.revoked, fp)})
		}
		st["delegations"] = ds
		j, _ := json.Marshal(st)
		return json.Unmarshal(j, v)
	}
	return s.fakePolicyServer.call(action, f, v)
}

func (s *rootFake) prevDelegations() map[string]signedBlob { return s.delegations }

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

func TestRootInitFileRoundTrip(t *testing.T) {
	key, h, err := newRootKey()
	if err != nil {
		t.Fatal(err)
	}
	vaultSeed := make([]byte, 32)
	if ed25519.NewKeyFromSeed(vaultSeed).Equal(key) {
		t.Fatal("root must have its own seed")
	}
	p := filepath.Join(t.TempDir(), "P3SIG", rootKeyFile)
	fast := Argon2Params{MemKiB: 1024, Time: 1, Par: 1}
	if err := writeRootFile(p, key, []byte("root-pass-1"), fast); err != nil {
		t.Fatal(err)
	}
	if err := writeRootFile(p, key, []byte("root-pass-1"), fast); err != nil {
		t.Fatalf("same root again must be a no-op: %v", err)
	}
	other, _, _ := newRootKey()
	if err := writeRootFile(p, other, []byte("root-pass-1"), fast); err == nil {
		t.Fatal("overwrote a different root")
	}
	if _, err := readRootFile(p, []byte("wrong-pass")); err == nil {
		t.Fatal("wrong passphrase opened the root")
	}
	got, err := readRootFile(p, []byte("root-pass-1"))
	if err != nil || !got.Equal(key) {
		t.Fatalf("read back: %v", err)
	}
	rk, _ := rootKeyOf(got)
	if rk.pin() != rootPQFingerprint(h.PublicKey()) {
		t.Fatal("pin mismatch")
	}
}

func TestRootRotateResignsAndAgentsFollow(t *testing.T) {
	now := time.Now()
	s := &rootFake{fakePolicyServer: newFakePolicyServer()}
	// v0: today's classical root (the vault key zm1D8lhm… stands in as a plain Ed25519 key).
	_, v0priv, _ := ed25519.GenerateKey(nil)
	v0s, _ := ssh.NewSignerFromKey(v0priv)
	if _, _, err := policySetRoot(s.call, v0s, nil); err != nil {
		t.Fatal(err)
	}
	origin := ssh.FingerprintSHA256(v0s.PublicKey())
	_, devPriv, _ := ed25519.GenerateKey(nil)
	dev, _ := ssh.NewSignerFromKey(devPriv)
	_, gonePriv, _ := ed25519.GenerateKey(nil)
	gone, _ := ssh.NewSignerFromKey(gonePriv)
	for _, d := range []ssh.Signer{dev, gone} {
		if _, err := policyDelegate(s.call, v0s, nil, authorizedKey(d.PublicKey()), "dongle", now.Add(24*time.Hour).Unix(), now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := policyRevoke(s.call, v0s, nil, ssh.FingerprintSHA256(gone.PublicKey())); err != nil {
		t.Fatal(err)
	}

	r1priv, _, _ := newRootKey()
	r1, _ := rootKeyOf(r1priv)
	// a wrong old root is refused before anything is sent
	if _, err := rootRotate(s.call, r1, r1, 0, now); err == nil {
		t.Fatal("rotate with a root that is not the account's")
	}
	// classical v0 -> separate hybrid v1 (the v2 cut-over); the vault seed is only the OLD root here
	res, err := rootRotate(s.call, rootKey{SSH: v0s}, r1, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != 1 || res.Delegations != 1 || res.Revocations != 2 || res.NewPin != r1.pin() {
		t.Fatalf("unexpected %+v", res)
	}
	// the re-signed blobs verify under the new root with its hybrid co-sig
	pq, _ := base64.StdEncoding.DecodeString(s.rootPQ)
	if len(s.delegations) != 1 {
		t.Fatalf("delegations under new root: %d", len(s.delegations))
	}
	for _, b := range s.delegations {
		if err := checkVaultHybrid(pq, ctxDelegation, b); err != nil {
			t.Fatal(err)
		}
	}
	if s.revocations == nil || !contains(s.revoked, ssh.FingerprintSHA256(gone.PublicKey())) {
		t.Fatal("revocation list lost across the handover")
	}
	// v1 -> v2, then an agent still pinned to v0 walks both links
	r2priv, _, _ := newRootKey()
	r2, _ := rootKeyOf(r2priv)
	if _, err := rootRotate(s.call, r1, r2, 0, now); err != nil {
		t.Fatal(err)
	}
	st, err := walkRootChain(s.chain, rootState{Pin: origin, Key: authorizedKey(v0s.PublicKey())}, "user:1", now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != 2 || st.Pin != r2.pin() {
		t.Fatalf("agent reached %+v", st)
	}
	// replaying the old handover (rollback) is refused
	if err := s.call("policyRootHandover", url.Values{"payload": {s.chain[0].Payload}, "old_sig": {s.chain[0].OldSig}, "new_sig": {s.chain[0].NewSig}}, nil); err == nil {
		t.Fatal("rollback accepted")
	}
	// the old root can no longer delegate
	if _, err := policyDelegate(s.call, r1.SSH, r1.PQ, authorizedKey(dev.PublicKey()), "x", 0, now); err == nil {
		t.Fatal("old root still delegates")
	}
	if got := describeRoot(policyStatus{RootFP: "SHA256:x", RootPQPin: r2.pin(), RootVersion: 2}); got == "" {
		t.Fatal("empty description")
	}
}
