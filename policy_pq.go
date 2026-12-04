package main

// Policy format v2: the hybrid vault co-signature (task #2925, docs/post-quantum.md
// §4.4 and §9 "Approvals").
//
// A policy outlives the moment it was signed, so a post-quantum agent never
// accepts one on a classical signature alone. Every root-issued blob
// (delegations, revocations) and every policy (per-machine or account-wide)
// additionally carries `hybrid_sig`: the §4.4 hybrid signature
// (0x02 ‖ Ed25519 ‖ ML-DSA-65, context "p3sig-sig-v2") by the VAULT key over the
// same ctx ‖ payload the classical signature covers. The device signature (dongle
// sk-ssh-ed25519, chip ecdsa-p256, …) stays as the "a person was there" factor.
//
// The agent opts in by pinning the root as `P3PQ:<base64 SHA-256 of the 1984-byte
// hybrid public key>` instead of `SHA256:…`. That pin commits to BOTH halves, so a
// future attacker who forges Ed25519 cannot swap in their own ML-DSA key. Under a
// P3PQ pin a missing or bad hybrid_sig is refused; there is no fallback. A
// `SHA256:` pin keeps the v1 behaviour (until §6 removes it).
//
// Freshness tokens are signed by the automated freshness key, not the vault; they
// are short-lived (minutes–hours) so a forgery has no lasting value. Their root
// delegations are vault-signed and do carry hybrid_sig under a P3PQ pin.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const rootPQPinPrefix = "P3PQ:"

// rootPQFingerprint is the pin for a hybrid vault public key (Ed25519 ‖ ML-DSA-65).
func rootPQFingerprint(hybridPub []byte) string {
	h := sha256.Sum256(hybridPub)
	return rootPQPinPrefix + base64.RawStdEncoding.EncodeToString(h[:])
}

func isPQPin(pin string) bool { return strings.HasPrefix(pin, rootPQPinPrefix) }

// cosignVault adds the vault's hybrid signature over the blob's ctx ‖ payload.
func cosignVault(b *signedBlob, ctx string, vault *HybridSigner) error {
	payload, err := base64.StdEncoding.DecodeString(b.Payload)
	if err != nil {
		return fmt.Errorf("payload encoding: %w", err)
	}
	sig, err := vault.Sign(append([]byte(ctx), payload...))
	if err != nil {
		return err
	}
	b.HybridSig = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// checkVaultHybrid verifies b.HybridSig under the pinned hybrid vault key.
func checkVaultHybrid(rootPQ []byte, ctx string, b signedBlob) error {
	if b.HybridSig == "" {
		return errors.New("no hybrid vault signature (post-quantum root pinned)")
	}
	payload, err := base64.StdEncoding.DecodeString(b.Payload)
	if err != nil {
		return fmt.Errorf("payload encoding: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(b.HybridSig)
	if err != nil {
		return fmt.Errorf("hybrid signature encoding: %w", err)
	}
	if err := VerifyHybrid(rootPQ, append([]byte(ctx), payload...), sig); err != nil {
		return fmt.Errorf("bad hybrid vault signature: %w", err)
	}
	return nil
}

// pinnedRootPQ resolves a P3PQ pin against sp.RootPQKey and returns the hybrid key
// plus the SHA256 fingerprint its Ed25519 half must have as sp.RootKey. For a
// legacy SHA256 pin it returns (nil, pin, nil).
func pinnedRootPQ(sp *SignedPolicy, pin string) ([]byte, string, error) {
	if !isPQPin(pin) {
		return nil, pin, nil
	}
	raw, err := base64.StdEncoding.DecodeString(sp.RootPQKey)
	if err != nil || len(raw) != hybridPubLen {
		return nil, "", errors.New("post-quantum root pinned but the policy carries no valid root_pq_key")
	}
	if got := rootPQFingerprint(raw); got != pin {
		return nil, "", fmt.Errorf("root post-quantum key %s is not the pinned root %s", got, pin)
	}
	edPub, err := ssh.NewPublicKey(ed25519.PublicKey(raw[:ed25519.PublicKeySize]))
	if err != nil {
		return nil, "", err
	}
	return raw, ssh.FingerprintSHA256(edPub), nil
}

// checkChainPQ requires the vault hybrid signature on every root-issued blob.
func checkChainPQ(rootPQ []byte, ctx string, chain []signedBlob, what string) error {
	if rootPQ == nil {
		return nil
	}
	for i, b := range chain {
		if err := checkVaultHybrid(rootPQ, ctx, b); err != nil {
			return fmt.Errorf("%s %d: %w", what, i, err)
		}
	}
	return nil
}

// policyPQ: under a P3PQ pin, the delegation chain and the policy blob itself
// must carry valid hybrid vault signatures. No-op for a SHA256 pin.
func policyPQ(sp *SignedPolicy, pin, ctx string, b signedBlob) error {
	rootPQ, _, err := pinnedRootPQ(sp, pin)
	if err != nil || rootPQ == nil {
		return err
	}
	if err := checkChainPQ(rootPQ, ctxDelegation, sp.Chain, "delegation"); err != nil {
		return err
	}
	return checkVaultHybrid(rootPQ, ctx, b)
}
