package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// `p3sig machine approve` (task #2930): 1000 waiting machines x 3 secrets are sealed
// client-side and handed over in pages that each cover every machine in them;
// every copy opens with its machine key; an undelegated --with device sends nothing.
func TestMachineApproveBatch(t *testing.T) {
	const nMachines, nSecrets = 1000, 3
	vPub, vPriv, _ := ed25519.GenerateKey(rand.Reader)
	b64 := base64.StdEncoding.EncodeToString
	privs := map[string]ed25519.PrivateKey{}
	var keys []map[string]any
	var ids []string
	for i := 0; i < nMachines; i++ {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		mid, kid := fmt.Sprintf("m%d", i), fmt.Sprintf("K%d", i)
		privs[kid] = priv
		ids = append(ids, mid)
		keys = append(keys, map[string]any{"machine_id": mid, "key_id": kid, "public_key": b64(pub), "kem_public_key": nil, "pq": 0})
	}
	var secrets []any
	for s := 0; s < nSecrets; s++ {
		own, err := sealSecretFor(fmt.Sprintf("value-%d", s), secretMeta{Label: fmt.Sprintf("NAME_%d", s)}, "KU1", b64(vPub), "")
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, map[string]any{"secret_id": fmt.Sprintf("s%d", s),
			"copies": map[string]any{"KU1": map[string]string{"encrypted_data": own.Enc, "encrypted_meta": own.Meta}}})
	}
	granted := map[string]bool{}
	var copies []resealCopy
	calls := 0
	fake := func(action string, extra url.Values, v any) error {
		var body []byte
		switch action {
		case "listWaitingMachines":
			ms := []any{}
			for _, id := range ids {
				ms = append(ms, map[string]string{"machine_id": id, "name": "host-" + id})
			}
			body, _ = json.Marshal(map[string]any{"machines": ms})
		case "getBatchGrantWork":
			var want []string
			json.Unmarshal([]byte(extra.Get("machine_ids")), &want)
			if extra.Get("bundle_id") != "B1" || len(want) > batchMaxMachines {
				t.Fatalf("bad work request %v (%d machines)", extra.Get("bundle_id"), len(want))
			}
			body, _ = json.Marshal(map[string]any{"bundle_id": "B1", "keys": keys, "secrets": secrets})
		case "batchGrantMachines":
			calls++
			var page []string
			var cs []resealCopy
			json.Unmarshal([]byte(extra.Get("machine_ids")), &page)
			json.Unmarshal([]byte(extra.Get("sealed_copies")), &cs)
			if len(cs) != len(page)*nSecrets {
				t.Fatalf("page of %d machines carries %d copies, want %d (half-sealed)", len(page), len(cs), len(page)*nSecrets)
			}
			for _, m := range page {
				granted[m] = true
			}
			copies = append(copies, cs...)
			body, _ = json.Marshal(map[string]int{"granted": len(page), "sealed": len(cs)})
		default:
			t.Fatalf("unexpected action %s", action)
		}
		return json.Unmarshal(body, v)
	}

	// An undelegated device is refused before anything is sealed or sent.
	f := newPolicyFixture(t)
	refuse := func(action string, extra url.Values, v any) error {
		if action == "getPolicyStatus" {
			return json.Unmarshal([]byte(`{"account":"7","delegations":[]}`), v)
		}
		return fake(action, extra, v)
	}
	if _, err := machineApprove(refuse, vPriv, f.dongle, "B1", ids, f.now); err == nil || calls != 0 {
		t.Fatalf("undelegated device approved machines (%v, %d calls)", err, calls)
	}

	ws, err := listWaiting(fake)
	if err != nil || len(ws) != nMachines {
		t.Fatalf("waiting list: %d %v", len(ws), err)
	}
	t0 := time.Now()
	r, err := machineApprove(fake, vPriv, nil, "B1", ids, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("1000 machines x 3 secrets: %d copies, %d request(s), seal %s, upload %s, total %s",
		r.Sealed, r.Calls, r.Seal, r.Upload, time.Since(t0))
	if r.Granted != nMachines || len(granted) != nMachines || r.Sealed != nMachines*nSecrets || r.Calls < 2 {
		t.Fatalf("granted=%d sealed=%d calls=%d", r.Granted, r.Sealed, r.Calls)
	}
	for i, c := range copies {
		if i%97 != 0 { // spot-check
			continue
		}
		v, err := openSealedBox(c.Enc, privs[c.KeyID])
		name, err2 := openSecretName(c.Meta, privs[c.KeyID])
		if err != nil || err2 != nil || v != "value-"+c.SecretID[1:] || name.Label != "NAME_"+c.SecretID[1:] {
			t.Fatalf("copy %s/%s does not open to its secret: %q %q %v %v", c.SecretID, c.KeyID, v, name.Label, err, err2)
		}
	}
}

// With a delegated device the machine copies are signed envelopes the agent verifies.
func TestMachineApproveSigned(t *testing.T) {
	f := newPolicyFixture(t)
	vPub, vPriv, _ := ed25519.GenerateKey(rand.Reader)
	mPub, mPriv, _ := ed25519.GenerateKey(rand.Reader)
	b64 := base64.StdEncoding.EncodeToString
	own, _ := sealSecretFor("hunter2", secretMeta{Label: "DB_PASS"}, "KU1", b64(vPub), "")
	var saved []resealCopy
	call := func(action string, extra url.Values, v any) error {
		var body string
		switch action {
		case "getPolicyStatus":
			body = `{"account":"7","delegations":[{"device_fp":"` + ssh.FingerprintSHA256(f.chip.PublicKey()) + `"}]}`
		case "getBatchGrantWork":
			w, _ := json.Marshal(map[string]any{"bundle_id": "B1",
				"keys":    []any{map[string]any{"machine_id": "m1", "key_id": "KM1", "public_key": b64(mPub)}},
				"secrets": []any{map[string]any{"secret_id": "s1", "copies": map[string]any{"KU1": map[string]string{"encrypted_data": own.Enc, "encrypted_meta": own.Meta}}}}})
			body = string(w)
		case "batchGrantMachines":
			json.Unmarshal([]byte(extra.Get("sealed_copies")), &saved)
			body = `{"granted":1,"sealed":1}`
		default:
			t.Fatalf("unexpected action %s", action)
		}
		return json.Unmarshal([]byte(body), v)
	}
	if _, err := machineApprove(call, vPriv, f.chip, "B1", []string{"m1"}, f.now); err != nil || len(saved) != 1 {
		t.Fatalf("signed approve: %v (%d copies)", err, len(saved))
	}
	trust, err := newSecretTrust(f.signed(t, f.chip, 1, f.caKey), f.rootFP)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := openSealedBox(saved[0].Enc, mPriv)
	if v, err := openSecretValue(p, "s1", "DB_PASS", machineKeyFP(mPub), trust, f.now); err != nil || v != "hunter2" {
		t.Fatalf("signed machine copy does not verify: %q %v", v, err)
	}
}
