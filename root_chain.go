package main

// Signed root handover (task #2928): a TUF-style root chain, so rotating the
// policy root never means re-pinning servers by hand.
//
// The policy root is used about once a year (delegations, handovers,
// revocations). `p3sig root rotate` makes root vN+1 and signs a HANDOVER:
// "root vN+1 = <key>, issued, expires". BOTH roots sign it (TUF's rule): the old
// one proves the hand-over is authorised, the new one proves its holder accepted
// it, so a stolen old root alone cannot hand the account to an attacker's key.
// A hybrid root (Ed25519 ‖ ML-DSA-65, §4.4) signs with both halves.
//
// The server publishes the chain. An agent pinned to vN walks vN → vN+1 → …
// verifying every link, refuses a forged link, a missing signature or a
// rollback (a version not above what it already reached), and then stores the
// new pin. An agent offline across several handovers catches up the same way.
// The only manual re-pin is the emergency path when the old root is lost.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

const ctxRootHandover = "p3sig-root-handover-v1\n"

// RootHandover is the signed statement "root Version is NewKey/NewPQ, after Prev".
type RootHandover struct {
	Account string `json:"account"`
	Version int64  `json:"version"`           // the NEW root's version (old + 1)
	PrevPin string `json:"prev_pin"`          // the pin of the root handing over (SHA256:… or P3PQ:…)
	NewKey  string `json:"new_key"`           // authorized_keys line (the Ed25519 half of a hybrid root)
	NewPQ   string `json:"new_pq,omitempty"`  // base64 hybrid public key (Ed25519 ‖ ML-DSA-65); empty = classical root
	Issued  int64  `json:"issued"`            // unix
	Expires int64  `json:"expires,omitempty"` // unix; the newest root must not be expired (0 = none)
}

// signedHandover carries one payload and the signatures of both roots.
type signedHandover struct {
	Payload   string `json:"payload"`
	OldSig    string `json:"old_sig"`              // ssh signature by the old root's (Ed25519) key
	OldHybrid string `json:"old_hybrid,omitempty"` // §4.4 by the old root, required when it was hybrid
	NewSig    string `json:"new_sig"`              // ssh signature by the new root's (Ed25519) key
	NewHybrid string `json:"new_hybrid,omitempty"` // §4.4 by the new root, required when it is hybrid
}

// rootKey is a policy root: an ssh signer and, for a hybrid root, its §4.4 signer.
type rootKey struct {
	SSH ssh.Signer
	PQ  *HybridSigner // nil = classical root
}

// rootPin is what agents pin for a root: P3PQ for a hybrid root (commits to
// both halves), SHA256 for a classical one.
func (k rootKey) pin() string {
	if k.PQ != nil {
		return rootPQFingerprint(k.PQ.PublicKey())
	}
	return ssh.FingerprintSHA256(k.SSH.PublicKey())
}

func sshSigB64(s ssh.Signer, msg []byte) (string, error) {
	sig, err := s.Sign(nil, msg)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), nil
}

// signHandover: old hands over to next as version, signed by both.
func signHandover(old, next rootKey, account string, version int64, now time.Time, ttl time.Duration) (signedHandover, error) {
	h := RootHandover{Account: account, Version: version, PrevPin: old.pin(), NewKey: authorizedKey(next.SSH.PublicKey()), Issued: now.Unix()}
	if next.PQ != nil {
		h.NewPQ = base64.StdEncoding.EncodeToString(next.PQ.PublicKey())
	}
	if ttl > 0 {
		h.Expires = now.Add(ttl).Unix()
	}
	payload, err := json.Marshal(h)
	if err != nil {
		return signedHandover{}, err
	}
	msg := append([]byte(ctxRootHandover), payload...)
	out := signedHandover{Payload: base64.StdEncoding.EncodeToString(payload)}
	if out.OldSig, err = sshSigB64(old.SSH, msg); err != nil {
		return out, err
	}
	if out.NewSig, err = sshSigB64(next.SSH, msg); err != nil {
		return out, err
	}
	for _, x := range []struct {
		k   *HybridSigner
		dst *string
	}{{old.PQ, &out.OldHybrid}, {next.PQ, &out.NewHybrid}} {
		if x.k != nil {
			s, err := x.k.Sign(msg)
			if err != nil {
				return out, err
			}
			*x.dst = base64.StdEncoding.EncodeToString(s)
		}
	}
	return out, nil
}

// rootState is where an agent's root walk stands.
type rootState struct {
	Pin     string // current pin (SHA256:… or P3PQ:…)
	Key     string // authorized_keys line of the current root ("" when only the pin is known)
	PQ      string // base64 hybrid key of the current root, if hybrid
	Version int64  // root version reached (0 = the initially pinned root)
}

func verifySSHB64(line string, msg []byte, b64 string) error {
	pub, err := parseKey(line)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || b64 == "" {
		return errors.New("missing signature")
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(raw, sig); err != nil {
		return fmt.Errorf("signature format: %w", err)
	}
	return pub.Verify(msg, sig)
}

func verifyHybridB64(pqB64 string, msg []byte, b64 string) error {
	pub, err := base64.StdEncoding.DecodeString(pqB64)
	if err != nil {
		return errors.New("hybrid key encoding")
	}
	sig, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || b64 == "" {
		return errors.New("missing hybrid signature")
	}
	return VerifyHybrid(pub, msg, sig)
}

// walkRootChain follows chain from st and returns the newest root reached.
// For the pinned root itself the caller passes st.Key/st.PQ (the server's
// root_key / root_pq_key, already checked against the pin); after that each
// link's new key is the next link's old key. Links at or below st.Version are
// skipped (never a way back); every later link must verify, in order.
func walkRootChain(chain []signedHandover, st rootState, account string, now time.Time) (rootState, error) {
	cur := st
	for i, l := range chain {
		payload, err := base64.StdEncoding.DecodeString(l.Payload)
		if err != nil {
			return st, fmt.Errorf("root handover %d: payload encoding", i)
		}
		var h RootHandover
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&h); err != nil {
			return st, fmt.Errorf("root handover %d: %w", i, err)
		}
		if h.Version <= cur.Version {
			continue // already behind us; never a way back (rollback)
		}
		if h.Version != cur.Version+1 {
			return st, fmt.Errorf("root handover to v%d but this agent is at v%d (gap)", h.Version, cur.Version)
		}
		if h.Account != account {
			return st, fmt.Errorf("root handover v%d is for account %q", h.Version, h.Account)
		}
		if h.PrevPin != cur.Pin {
			return st, fmt.Errorf("root handover v%d does not come from the pinned root %s", h.Version, cur.Pin)
		}
		if cur.Key == "" {
			return st, fmt.Errorf("root handover v%d: the current root's key is unknown", h.Version)
		}
		msg := append([]byte(ctxRootHandover), payload...)
		if err := verifySSHB64(cur.Key, msg, l.OldSig); err != nil {
			return st, fmt.Errorf("root handover v%d: old root signature: %w", h.Version, err)
		}
		if cur.PQ != "" {
			if err := verifyHybridB64(cur.PQ, msg, l.OldHybrid); err != nil {
				return st, fmt.Errorf("root handover v%d: old root hybrid signature: %w", h.Version, err)
			}
		}
		if err := verifySSHB64(h.NewKey, msg, l.NewSig); err != nil {
			return st, fmt.Errorf("root handover v%d: new root signature: %w", h.Version, err)
		}
		next := rootState{Key: h.NewKey, Version: h.Version}
		if h.NewPQ != "" {
			pq, err := base64.StdEncoding.DecodeString(h.NewPQ)
			if err != nil || len(pq) != hybridPubLen {
				return st, fmt.Errorf("root handover v%d: bad hybrid key", h.Version)
			}
			// The Ed25519 half of the hybrid key must be the ssh key that signed.
			if k, err := parseKey(h.NewKey); err != nil || !bytes.Equal(k.Marshal()[len(k.Marshal())-32:], pq[:32]) {
				return st, fmt.Errorf("root handover v%d: new_key is not the hybrid key's Ed25519 half", h.Version)
			}
			if err := verifyHybridB64(h.NewPQ, msg, l.NewHybrid); err != nil {
				return st, fmt.Errorf("root handover v%d: new root hybrid signature: %w", h.Version, err)
			}
			next.PQ, next.Pin = h.NewPQ, rootPQFingerprint(pq)
		} else {
			k, _ := parseKey(h.NewKey)
			next.Pin = ssh.FingerprintSHA256(k)
		}
		// TUF: an expired intermediate root is fine to walk through; the newest is not.
		if h.Expires != 0 && now.Unix() >= h.Expires && isLastAbove(chain[i+1:], h.Version) {
			return st, fmt.Errorf("root v%d has expired and nothing hands over from it", h.Version)
		}
		cur = next
	}
	return cur, nil
}

// isLastAbove: no later link in rest moves past version v.
func isLastAbove(rest []signedHandover, v int64) bool {
	for _, l := range rest {
		b, _ := base64.StdEncoding.DecodeString(l.Payload)
		var h RootHandover
		if json.Unmarshal(b, &h) == nil && h.Version > v {
			return false
		}
	}
	return true
}

// followRootChain applies a served root chain to the agent's state: it starts
// from the root this agent last reached (or the served origin, checked against
// the pin) and returns the pin to verify the policy under plus the updated
// state. Without a chain it changes nothing.
func followRootChain(sp *SignedPolicy, pin string, st policyState, account string, now time.Time) (string, policyState, error) {
	if len(sp.RootChain) == 0 {
		return pin, st, nil
	}
	base := rootState{Pin: pin, Key: st.RootKey, PQ: st.RootPQ, Version: st.RootVersion}
	if st.RootKey == "" || st.RootFP != pin {
		o := sp.RootChainOrigin
		if o == nil {
			return pin, st, errors.New("root chain served without its origin root")
		}
		k, err := parseKey(o.Key)
		if err != nil {
			return pin, st, fmt.Errorf("root chain origin: %w", err)
		}
		got := ssh.FingerprintSHA256(k)
		if o.PQ != "" {
			raw, err := base64.StdEncoding.DecodeString(o.PQ)
			if err != nil || len(raw) != hybridPubLen {
				return pin, st, errors.New("root chain origin: bad hybrid key")
			}
			got = rootPQFingerprint(raw)
		}
		if got != pin {
			return pin, st, fmt.Errorf("root chain starts at %s, not the pinned root %s", got, pin)
		}
		base = rootState{Pin: pin, Key: o.Key, PQ: o.PQ, Version: 0}
	}
	reached, err := walkRootChain(sp.RootChain, base, account, now)
	if err != nil {
		return pin, st, err
	}
	if st.RootOrigin == "" {
		st.RootOrigin = pin
	}
	st.RootFP, st.RootKey, st.RootPQ, st.RootVersion = reached.Pin, reached.Key, reached.PQ, reached.Version
	return reached.Pin, st, nil
}

// policyAccount: the account the served policy names (read before its
// signature is checked; a handover for another account still fails the walk,
// and the policy itself is verified afterwards under the reached root).
func policyAccount(sp *SignedPolicy) string {
	b := sp.Policy
	if sp.AccountPolicy != nil && sp.AccountPolicy.Payload != "" {
		b = *sp.AccountPolicy
	}
	raw, _ := base64.StdEncoding.DecodeString(b.Payload)
	var v struct {
		Account string `json:"account"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Account
}
