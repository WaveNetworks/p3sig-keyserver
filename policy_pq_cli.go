package main

// Policy format v2 on the owner's side (task #2925): the CLI co-signs every
// root-issued blob and every policy with the vault's §4.4 hybrid key once the
// account root is post-quantum (getPolicyStatus.root_pq_pin), and
// `p3sig policy root` publishes that hybrid key (root_pq_key) next to the
// classical root. The server (p3sig policyPutBlob / accountPolicyPut) refuses a
// blob without a valid hybrid_sig under a PQ root, and agents pinned with
// `--root P3PQ:…` refuse it too (policy_pq.go), so there is no silent fallback.
//
// The hybrid key is derived from the vault's existing 32-byte Ed25519 seed
// (docs/post-quantum.md §3): no new backup material. Only a spec that holds the
// seed can co-sign — the vault key file or the vault USB (`usb`); a dongle,
// chip or ssh-agent key never sees the seed and stays the "a person was there"
// device signature.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// loadVaultHybrid returns the hybrid vault key behind spec, or nil when spec
// does not hold an Ed25519 seed (agent, dongle, OpenSSH key file).
func loadVaultHybrid(spec string) (*HybridSigner, error) {
	var priv ed25519.PrivateKey
	switch {
	case spec == "" || spec == "true" || spec == "agent" || strings.HasPrefix(spec, "agent:") ||
		spec == "dongle" || strings.HasPrefix(spec, "dongle:"):
		return nil, nil
	case isRootSpec(spec): // the separate policy root: its own seed (task #2928)
		k, err := rootSpecKey(spec)
		if err != nil {
			return nil, err
		}
		priv = k
	case isUSBSpec(spec):
		k, err := usbKey(spec)
		if err != nil {
			return nil, err
		}
		priv = k
	default:
		data, err := os.ReadFile(spec)
		if err != nil {
			return nil, err
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, nil // an OpenSSH private key: classical only
		}
		priv = ed25519.PrivateKey(raw)
	}
	return NewHybridSigner(priv.Seed())
}

// firstVaultHybrid: the first spec that yields a hybrid vault key (nil if none).
func firstVaultHybrid(specs ...string) *HybridSigner {
	for _, s := range specs {
		if s == "" {
			continue
		}
		if h, err := loadVaultHybrid(s); err == nil && h != nil {
			return h
		}
	}
	return nil
}

// pqCosign adds the vault's hybrid co-signature when the account root is
// post-quantum (pin = getPolicyStatus.root_pq_pin; "" = classical root, nothing
// to add). A missing or different vault key is an error, never a silent skip.
func pqCosign(pin string, vault *HybridSigner, b *signedBlob, ctx string) error {
	if pin == "" {
		return nil
	}
	if vault == nil {
		return fmt.Errorf("this account's policy root is post-quantum (%s): the blob also needs the vault's hybrid co-signature — "+
			"plug in the vault USB (or pass the vault key file) so the seed is readable", pin)
	}
	if got := rootPQFingerprint(vault.PublicKey()); got != pin {
		return fmt.Errorf("the vault key given is %s, not this account's post-quantum root %s", got, pin)
	}
	return cosignVault(b, ctx, vault)
}

// rootPQPinOf: the account's post-quantum root pin ("" = classical root).
func rootPQPinOf(call policyCall) (string, error) {
	var st policyStatus
	if err := call("getPolicyStatus", nil, &st); err != nil {
		return "", err
	}
	return st.RootPQPin, nil
}

// hybridMatchesRoot: the hybrid key's Ed25519 half is the classical root (the
// server refuses a root_pq_key whose Ed25519 half is not root_key).
func hybridMatchesRoot(vault *HybridSigner, rootPub ed25519.PublicKey) error {
	if vault == nil {
		return errors.New("no hybrid vault key")
	}
	if !ed25519.PublicKey(vault.PublicKey()[:ed25519.PublicKeySize]).Equal(rootPub) {
		return errors.New("the hybrid key's Ed25519 half is not the root key")
	}
	return nil
}
