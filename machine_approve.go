package main

// ─── p3sig machine waiting | approve — one-touch batch grant (task #2930) ────
// Machines enrolled with a token land with NO grants ("waiting for approval").
// `p3sig machine approve --bundle B --all-waiting` (or --machines id,id) is the
// CLI side of the Machines page's "Approve selected": it fetches the batch work
// (getBatchGrantWork: the machines' keys + this account's own copies of every
// secret in the bundle), opens each secret ONCE with the vault key, seals value
// and name to every machine key, and hands the server the grants + copies in one
// batchGrantMachines call per page, which the server stores in one transaction,
// all or nothing. With --with DEVICE the machine copies are signed envelopes
// (like `secret reseal`), so agents with a pinned root verify who sealed them.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// batchMaxMachines is the server's per-call machine cap (P3SIG_BATCH_GRANT_MAX);
// batchMaxCopies keeps one request body reasonable (same page size as the browser).
const (
	batchMaxMachines = 1000
	batchMaxCopies   = 2000
)

type waitingMachine struct {
	MachineID string `json:"machine_id"`
	Name      string `json:"name"`
	Labels    any    `json:"labels"`
	Created   string `json:"created"`
	TokenName string `json:"token_name"`
}

type batchWork struct {
	BundleID string `json:"bundle_id"`
	Keys     []struct {
		MachineID string `json:"machine_id"`
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
		Kem       string `json:"kem_public_key"`
	} `json:"keys"`
	Secrets []struct {
		SecretID string `json:"secret_id"`
		Copies   map[string]struct {
			Enc  string `json:"encrypted_data"`
			Meta string `json:"encrypted_meta"`
		} `json:"copies"`
	} `json:"secrets"`
}

type approveResult struct {
	Granted, Sealed, Calls int
	Seal, Upload           time.Duration
}

func cmdMachine(sub string, f map[string]string) error {
	usage := "usage: p3sig machine waiting | approve --bundle BUNDLE_ID (--all-waiting | --machines ID,ID) [--with DEVICE] | key-proof --machine ID"
	if sub == "key-proof" {
		return cmdMachineKeyProof(f)
	}
	if sub != "waiting" && sub != "approve" {
		return fmt.Errorf("%s", usage)
	}
	apiBase, keyPath, err := resolveIdentity(f)
	if err != nil {
		return err
	}
	call := func(action string, extra url.Values, v any) error {
		return userRequest(apiBase, action, keyPath, extra, v)
	}
	if sub == "waiting" {
		ms, err := listWaiting(call)
		if err != nil {
			return err
		}
		if len(ms) == 0 {
			fmt.Println("no machines are waiting for approval.")
			return nil
		}
		for _, m := range ms {
			fmt.Printf("%s\t%s\t%s\n", m.MachineID, m.Name, m.TokenName)
		}
		fmt.Fprintf(os.Stderr, "%d machine(s) waiting. Approve: p3sig machine approve --bundle B --all-waiting\n", len(ms))
		return nil
	}
	bundle := f["bundle"]
	if bundle == "" || bundle == "true" {
		return fmt.Errorf("--bundle is required\n%s", usage)
	}
	var ids []string
	if m := f["machines"]; m != "" && m != "true" {
		for _, id := range strings.Split(m, ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	} else if f["all-waiting"] == "true" {
		ms, err := listWaiting(call)
		if err != nil {
			return err
		}
		for _, m := range ms {
			ids = append(ids, m.MachineID)
		}
	} else {
		return fmt.Errorf("say which machines: --all-waiting or --machines ID,ID\n%s", usage)
	}
	if len(ids) == 0 {
		fmt.Println("no machines are waiting for approval.")
		return nil
	}
	key, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	var dev ssh.Signer
	if w := f["with"]; w != "" && w != "true" {
		if dev, err = loadSigner(w); err != nil {
			return fmt.Errorf("--with (delegated device: agent[:SHA256:…] or a key file): %w", err)
		}
	}
	r, err := machineApprove(call, key, dev, bundle, ids, time.Now())
	if err != nil {
		if r.Granted > 0 {
			fmt.Fprintf(os.Stderr, "approved %d machine(s) before the error; the rest are still waiting (rerun to finish).\n", r.Granted)
		}
		return err
	}
	signed := "plain (no --with device)"
	if dev != nil {
		signed = "signed by " + ssh.FingerprintSHA256(dev.PublicKey())
	}
	fmt.Printf("p3sig: approved %d machine(s) with bundle %s: %d cop(ies) %s in %d request(s) (seal %s, upload %s).\n",
		r.Granted, bundle, r.Sealed, signed, r.Calls, r.Seal.Round(time.Millisecond), r.Upload.Round(time.Millisecond))
	return nil
}

func listWaiting(call policyCall) ([]waitingMachine, error) {
	var res struct {
		Machines []waitingMachine `json:"machines"`
	}
	if err := call("listWaitingMachines", nil, &res); err != nil {
		return nil, err
	}
	return res.Machines, nil
}

// machineApprove is the testable core. Each page is all or nothing on the server;
// pages already stored stay approved if a later one fails.
func machineApprove(call policyCall, vaultKey ed25519.PrivateKey, dev ssh.Signer, bundle string, ids []string, now time.Time) (approveResult, error) {
	var r approveResult
	var account string
	if dev != nil {
		var st policyStatus
		if err := call("getPolicyStatus", nil, &st); err != nil {
			return r, err
		}
		if err := requireLiveDelegation(st, dev, now); err != nil {
			return r, err
		}
		account = st.Account
	}
	for len(ids) > 0 {
		n := min(len(ids), batchMaxMachines)
		chunk := ids[:n]
		ids = ids[n:]
		mj, _ := json.Marshal(chunk)
		q := url.Values{}
		q.Set("bundle_id", bundle)
		q.Set("machine_ids", string(mj))
		var w batchWork
		if err := call("getBatchGrantWork", q, &w); err != nil {
			return r, err
		}
		// Open every secret once with the vault key.
		type opened struct {
			id, value string
			meta      secretMeta
		}
		var secrets []opened
		for _, s := range w.Secrets {
			ok := false
			for _, c := range s.Copies {
				m, err := openSecretName(c.Meta, vaultKey)
				if err != nil {
					continue
				}
				if v, err := openSealedBox(c.Enc, vaultKey); err == nil {
					if strings.HasPrefix(v, signedSecretPrefix) {
						return r, fmt.Errorf("secret %s: your own copy holds a signed envelope, refusing to nest it", s.SecretID)
					}
					secrets = append(secrets, opened{s.SecretID, v, m})
					ok = true
					break
				}
			}
			if !ok {
				return r, fmt.Errorf("secret %s in the bundle has no copy this vault key opens; nothing approved (use the vault key that saved it)", s.SecretID)
			}
		}
		// Page by machine so every page carries all its machines' copies (the server
		// refuses a page that leaves any machine half-sealed).
		keysOf := map[string][]int{}
		for i, k := range w.Keys {
			keysOf[k.MachineID] = append(keysOf[k.MachineID], i)
		}
		per := max(1, batchMaxCopies/max(1, len(secrets)))
		for start := 0; start < len(chunk); start += per {
			page := chunk[start:min(len(chunk), start+per)]
			t0 := time.Now()
			var out []resealCopy
			for _, mid := range page {
				for _, ki := range keysOf[mid] {
					k := w.Keys[ki]
					for _, s := range secrets {
						c, err := sealForMachine(dev, account, s.id, s.value, s.meta, k.KeyID, k.PublicKey, k.Kem, now)
						if err != nil {
							return r, fmt.Errorf("secret %s → machine %s: %w", s.id, mid, err)
						}
						out = append(out, resealCopy{SecretID: s.id, sealedCopy: c})
					}
				}
			}
			r.Seal += time.Since(t0)
			pj, _ := json.Marshal(page)
			cj, _ := json.Marshal(out)
			if out == nil {
				cj = []byte("[]")
			}
			save := url.Values{}
			save.Set("bundle_id", bundle)
			save.Set("machine_ids", string(pj))
			save.Set("sealed_copies", string(cj))
			var res struct {
				Granted int `json:"granted"`
				Sealed  int `json:"sealed"`
			}
			t1 := time.Now()
			if err := call("batchGrantMachines", save, &res); err != nil {
				return r, err
			}
			r.Upload += time.Since(t1)
			r.Calls++
			r.Granted += res.Granted
			r.Sealed += len(out)
		}
	}
	return r, nil
}

// sealForMachine makes one machine copy: a signed envelope when a delegated device
// is given, else a plain sealed value (what the browser makes); the name is sealed
// to the same key either way. Seal v2 when the machine published a KEM key.
func sealForMachine(dev ssh.Signer, account, secretID, value string, meta secretMeta, keyID, pubB64, kemB64 string, now time.Time) (sealedCopy, error) {
	if dev == nil {
		return sealSecretFor(value, meta, keyID, pubB64, kemB64)
	}
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return sealedCopy{}, fmt.Errorf("machine key %s is malformed", keyID)
	}
	s := SignedSecret{Account: account, SecretID: secretID, Name: meta.Label, Value: value,
		Recipient: machineKeyFP(ed25519.PublicKey(raw)), Issued: now.Unix()}
	enc, err := sealSignedSecret(dev, s, pubB64, kemB64)
	if err != nil {
		return sealedCopy{}, err
	}
	mj, _ := json.Marshal(meta)
	m, err := sealForRecipientRaw(mj, pubB64, kemB64)
	if err != nil {
		return sealedCopy{}, err
	}
	return sealedCopy{KeyID: keyID, Enc: enc, Meta: m}, nil
}
