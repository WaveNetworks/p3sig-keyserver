package main

// Signed policy (task #2568): the agent no longer trusts p3sig.com's TLS alone
// for what it writes into sshd's trust files.
//
//	ROOT    — the vault key in the safe. Signs only DELEGATIONS ("device key X may
//	          sign policy for account Y", optional expiry) and the list of revoked
//	          delegations. Needed only to enrol or revoke a signing device.
//	DEVICE  — the daily dongle or a device-chip key (Secure Enclave / TPM). Signs
//	          every policy: CA list, principals, KRL, with a monotonic version.
//	SERVER  — stores the signed blobs + chain and holds no signing key.
//	AGENT   — pins the root FINGERPRINT, verifies chain → revocations → policy
//	          signature → version ≥ last seen → KRL freshness, and only then writes.
//
// Every key is an OpenSSH public key and every signature an OpenSSH signature,
// so ed25519 files, sk-ssh-ed25519 dongles and ecdsa-p256 chips all verify the
// same way. Each signed payload carries a domain-separation prefix so a
// signature over one kind can never be replayed as another.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	ctxDelegation  = "p3sig-delegation-v1\n"
	ctxRevocations = "p3sig-revocations-v1\n"
	ctxPolicy      = "p3sig-policy-v1\n"

	policyStateFile = ".p3sig-policy-state.json"
)

// Delegation: the root lets one device key sign policy for one account.
type Delegation struct {
	Account   string `json:"account"`
	DeviceKey string `json:"device_key"` // authorized_keys line
	Label     string `json:"label,omitempty"`
	Issued    int64  `json:"issued"`
	Expires   int64  `json:"expires,omitempty"` // unix; 0 = no expiry
}

// Revocations: root-signed list of device-key fingerprints that may no longer
// sign. Versioned so an attacker can't serve an older, shorter list.
type Revocations struct {
	Account string   `json:"account"`
	Version int64    `json:"version"`
	Revoked []string `json:"revoked"` // SHA256:… fingerprints
}

type PolicyGrant struct {
	Principal string `json:"principal"`
	LoginUser string `json:"login_user"`
}

// Policy: everything the agent writes into sshd's files.
type Policy struct {
	Account    string        `json:"account"`
	Version    int64         `json:"version"`
	Issued     int64         `json:"issued"`
	KRLExpires int64         `json:"krl_expires"` // a fresh signed KRL must arrive before this
	CAKeys     []string      `json:"trusted_user_ca_keys"`
	Grants     []PolicyGrant `json:"grants"`
	KRLSpec    string        `json:"krl_spec"`
}

// signedBlob: base64 payload + base64 ssh.Marshal(*ssh.Signature).
type signedBlob struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
	// HybridSig: the vault's §4.4 hybrid co-signature (policy_pq.go). Required under a P3PQ root pin.
	HybridSig string `json:"hybrid_sig,omitempty"`
}

// SignedPolicy is what getSignedPolicy returns.
type SignedPolicy struct {
	RootKey     string       `json:"root_key"` // checked against the pinned fingerprint
	Chain       []signedBlob `json:"chain"`
	Revocations *signedBlob  `json:"revocations,omitempty"`
	Policy      signedBlob   `json:"policy"`
	Signer      string       `json:"signer"`                // device key that signed Policy (or AccountPolicy)
	RootPQKey   string       `json:"root_pq_key,omitempty"` // base64 hybrid vault key (Ed25519 ‖ ML-DSA-65); checked against a P3PQ pin

	// Account-wide format (task #2631). Old agents ignore these fields.
	AccountPolicy   *signedBlob  `json:"account_policy,omitempty"`
	Freshness       *signedBlob  `json:"freshness,omitempty"`
	FreshnessSigner string       `json:"freshness_signer,omitempty"`
	FreshnessChain  []signedBlob `json:"freshness_chain,omitempty"`

	// Root handover chain (task #2928, root_chain.go). RootChainOrigin is the
	// key of the root the chain starts from (version 0), checked against the
	// pin of an agent that has not walked yet. Old agents ignore these fields.
	RootChain       []signedHandover `json:"root_chain,omitempty"`
	RootChainOrigin *rootOrigin      `json:"root_chain_origin,omitempty"`

	// Signed key-server allowlist (task #2983, keyserver_policy.go). Agents ignore it.
	KeyserverAllowlist *signedBlob `json:"keyserver_allowlist,omitempty"`
}

type rootOrigin struct {
	Key string `json:"key"`          // authorized_keys line
	PQ  string `json:"pq,omitempty"` // base64 hybrid key, when the origin root is hybrid
}

type policyState struct {
	RootFP             string `json:"root_fp"`
	Version            int64  `json:"version"`
	RevocationsVersion int64  `json:"revocations_version"`
	KRLExpires         int64  `json:"krl_expires"`
	Format             string `json:"format,omitempty"` // "" = per-machine, "account" = account-wide (task #2631)

	// Root handover (task #2928): RootFP is the CURRENT pin after walking the
	// chain; RootOrigin the pin it was first given (--root keeps naming it).
	RootOrigin  string `json:"root_origin,omitempty"`
	RootVersion int64  `json:"root_version,omitempty"`
	RootKey     string `json:"root_key,omitempty"`
	RootPQ      string `json:"root_pq,omitempty"`

	// PolicyHash (task #2982 item 11): sha256 of the applied payload, so the SAME
	// version with different content is refused instead of accepted.
	PolicyHash string `json:"policy_hash,omitempty"`
}

// policyPayloadHash is the hex sha256 of a signed payload.
func policyPayloadHash(payload string) string {
	h := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(h[:])
}

// checkPolicyVersion: strictly newer, or the identical payload at the same version.
func checkPolicyVersion(v int64, payload string, st policyState) error {
	if v < st.Version {
		return fmt.Errorf("policy v%d is older than v%d already applied (replay)", v, st.Version)
	}
	if v == st.Version && st.PolicyHash != "" && policyPayloadHash(payload) != st.PolicyHash {
		return fmt.Errorf("policy v%d differs from the v%d already applied; a change needs a higher version", v, st.Version)
	}
	return nil
}

var errStaleKRL = errors.New("signed KRL has expired — keeping the last good config")

// ─── signing (root + device side) ───────────────────────────────────────────

func signBlob(s ssh.Signer, ctx string, v any) (signedBlob, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return signedBlob{}, err
	}
	sig, err := s.Sign(nil, append([]byte(ctx), payload...))
	if err != nil {
		return signedBlob{}, err
	}
	return signedBlob{
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(ssh.Marshal(sig)),
	}, nil
}

func signDelegation(root ssh.Signer, d Delegation) (signedBlob, error) {
	return signBlob(root, ctxDelegation, d)
}

func signRevocations(root ssh.Signer, r Revocations) (signedBlob, error) {
	return signBlob(root, ctxRevocations, r)
}

func signPolicy(device ssh.Signer, p Policy) (signedBlob, error) {
	return signBlob(device, ctxPolicy, p)
}

func authorizedKey(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// ─── verification (agent side) ──────────────────────────────────────────────

func openSignedBlob(pub ssh.PublicKey, ctx string, b signedBlob, v any) error {
	payload, err := base64.StdEncoding.DecodeString(b.Payload)
	if err != nil {
		return fmt.Errorf("payload encoding: %w", err)
	}
	rawSig, err := base64.StdEncoding.DecodeString(b.Sig)
	if err != nil {
		return fmt.Errorf("signature encoding: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(rawSig, sig); err != nil {
		return fmt.Errorf("signature format: %w", err)
	}
	if err := pub.Verify(append([]byte(ctx), payload...), sig); err != nil {
		return fmt.Errorf("bad signature: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func parseKey(line string) (ssh.PublicKey, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return k, err
}

// verifySignedPolicy checks sp against the pinned root fingerprint and the last
// state this agent accepted. It returns the policy only when every check passes.
func verifySignedPolicy(sp *SignedPolicy, rootFP string, st policyState, now time.Time) (*Policy, error) {
	root, revoked, err := verifyRootAndRevocations(sp, rootFP, st)
	if err != nil {
		return nil, err
	}
	signer, err := parseKey(sp.Signer)
	if err != nil {
		return nil, fmt.Errorf("signer key: %w", err)
	}
	signerFP := ssh.FingerprintSHA256(signer)
	if revoked[signerFP] {
		return nil, fmt.Errorf("signing device %s has been revoked", signerFP)
	}
	// The signer must hold a live root delegation; collect the accounts it covers.
	accounts, err := liveDelegations(root, sp.Chain, signerFP, now)
	if err != nil {
		return nil, err
	}

	var p Policy
	if err := openSignedBlob(signer, ctxPolicy, sp.Policy, &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := policyPQ(sp, rootFP, ctxPolicy, sp.Policy); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if !accounts[p.Account] {
		return nil, fmt.Errorf("device %s is not delegated for account %q", signerFP, p.Account)
	}
	if err := checkPolicyVersion(p.Version, sp.Policy.Payload, st); err != nil {
		return nil, err
	}
	if p.KRLExpires == 0 || now.Unix() >= p.KRLExpires {
		return &p, errStaleKRL
	}
	for _, k := range p.CAKeys {
		if _, err := parseKey(k); err != nil {
			return nil, fmt.Errorf("policy CA key is not an OpenSSH public key: %w", err)
		}
	}
	return &p, nil
}

// nextState is the state to persist after p (and its revocation list) was applied.
func nextState(sp *SignedPolicy, rootFP string, p *Policy, prev policyState) policyState {
	st := policyState{RootFP: rootFP, Version: p.Version, KRLExpires: p.KRLExpires, RevocationsVersion: prev.RevocationsVersion, Format: prev.Format,
		RootOrigin: prev.RootOrigin, RootVersion: prev.RootVersion, RootKey: prev.RootKey, RootPQ: prev.RootPQ}
	st.PolicyHash = policyPayloadHash(sp.Policy.Payload)
	if sp.AccountPolicy != nil && sp.AccountPolicy.Payload != "" {
		st.Format = formatAccount
		st.PolicyHash = policyPayloadHash(sp.AccountPolicy.Payload)
	}
	if sp.Revocations != nil {
		var r Revocations
		if b, err := base64.StdEncoding.DecodeString(sp.Revocations.Payload); err == nil && json.Unmarshal(b, &r) == nil {
			st.RevocationsVersion = r.Version
		}
	}
	return st
}

func loadPolicyState(outDir string) policyState {
	var st policyState
	if b, err := os.ReadFile(filepath.Join(outDir, policyStateFile)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func savePolicyState(outDir string, st policyState) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return writeFileAtomic(filepath.Join(outDir, policyStateFile), append(b, '\n'), 0o600)
}

// writeFileAtomic replaces path in one rename, so sshd never reads a half file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
