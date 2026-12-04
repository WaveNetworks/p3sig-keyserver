package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestPolicyCLIPQFlow (task #2925): the owner publishes a post-quantum root from
// the vault key file, delegates the chip, signs a policy with the chip; every blob
// carries the vault's hybrid co-signature, the server (fake, mirroring
// policyPutBlob) requires it, and an agent pinned with P3PQ:… accepts the result.
// A dongle/agent-only root key can't co-sign, and neither can another vault.
func TestPolicyCLIPQFlow(t *testing.T) {
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "root.key")
	_, edRoot, _ := ed25519.GenerateKey(rand.Reader)
	os.WriteFile(rootFile, []byte(base64.StdEncoding.EncodeToString(edRoot)), 0o600)
	chipPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serveAgent(t, chipPriv)

	root, err := loadSigner(rootFile)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := loadVaultHybrid(rootFile)
	if err != nil || vault == nil {
		t.Fatalf("vault hybrid from key file: %v", err)
	}
	if h, err := loadVaultHybrid("agent"); h != nil || err != nil {
		t.Fatal("an ssh-agent key must not yield a hybrid co-signer")
	}
	_, otherEd, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := NewHybridSigner(otherEd.Seed())

	srv := newFakePolicyServer()
	// A hybrid key that is not the root's is refused before anything is sent.
	if _, _, err := policySetRoot(srv.call, root, other); err == nil {
		t.Fatal("published a hybrid key whose Ed25519 half is not the root")
	}
	fp, pin, err := policySetRoot(srv.call, root, vault)
	if err != nil || fp != ssh.FingerprintSHA256(root.PublicKey()) || pin != rootPQFingerprint(vault.PublicKey()) || !isPQPin(pin) {
		t.Fatalf("set PQ root: %v %s %s", err, fp, pin)
	}

	chipLine, _ := deviceKeyLine("agent")
	if _, err := policyDelegate(srv.call, root, nil, chipLine, "chip", 0, time.Now()); err == nil || !strings.Contains(err.Error(), "post-quantum") {
		t.Fatalf("delegated under a PQ root without the vault seed: %v", err)
	}
	if _, err := policyDelegate(srv.call, root, other, chipLine, "chip", 0, time.Now()); err == nil {
		t.Fatal("another vault co-signed the delegation")
	}
	if _, err := policyDelegate(srv.call, root, vault, chipLine, "chip", 0, time.Now()); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	ca := authorizedKey(newSigner(t, false).PublicKey()) + " p3sig-ca:ops"
	srv.draft = Policy{Account: "user:1", Version: now.Unix(), Issued: now.Unix(), KRLExpires: now.Add(72 * time.Hour).Unix(),
		CAKeys: []string{ca}, Grants: []PolicyGrant{{Principal: "ops", LoginUser: "root"}}}
	chip, _ := loadSigner("agent")
	yes := func(string, Policy) bool { return true }
	if _, err := policySign(srv.call, chip, nil, "m1", 72, yes); err == nil {
		t.Fatal("chip-only policy signed under a PQ root")
	}
	if v, err := policySign(srv.call, chip, firstVaultHybrid("", rootFile), "m1", 72, yes); err != nil || v != srv.draft.Version {
		t.Fatalf("PQ sign: %v", err)
	}
	if p, err := verifySignedPolicy(srv.served("m1"), pin, policyState{}, time.Now()); err != nil || p.CAKeys[0] != ca {
		t.Fatalf("P3PQ-pinned agent refused the co-signed policy: %v", err)
	}
	// Classical pin still works on the same blobs (until §6).
	if _, err := verifySignedPolicy(srv.served("m1"), fp, policyState{}, time.Now()); err != nil {
		t.Fatalf("SHA256 pin: %v", err)
	}
	// Strip the policy's hybrid sig: the P3PQ agent refuses it.
	sp := srv.served("m1")
	sp.Policy.HybridSig = ""
	if _, err := verifySignedPolicy(sp, pin, policyState{}, time.Now()); err == nil {
		t.Fatal("P3PQ agent accepted a policy without hybrid_sig")
	}

	// Revocation under a PQ root is co-signed too, and the agent then refuses the chip.
	chipFP, _ := deviceFingerprint(chipLine)
	if _, err := policyRevoke(srv.call, root, nil, chipFP); err == nil {
		t.Fatal("revoked under a PQ root without the vault seed")
	}
	if rv, err := policyRevoke(srv.call, root, vault, chipFP); err != nil || rv != 1 {
		t.Fatalf("PQ revoke: %v v%d", err, rv)
	}
	if _, err := verifySignedPolicy(srv.served("m1"), pin, policyState{}, time.Now()); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked chip accepted under P3PQ: %v", err)
	}
}
