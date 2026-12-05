package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
)

// fakeEnrollServer mimics p3sig_enroll_machine: checks the proof of possession,
// gives a new key a machine (one use), and answers a known key with the same machine.
func fakeEnrollServer(t *testing.T, token string) (*httptest.Server, *int) {
	var mu sync.Mutex
	byKey := map[string]string{}
	uses := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = r.ParseForm()
		if r.Form.Get("action") != "enrollMachine" || r.Form.Get("token") != token {
			w.Write([]byte(`{"error":"Enrollment token not recognised."}`))
			return
		}
		pub := r.Form.Get("public_key")
		pk, _ := base64.StdEncoding.DecodeString(pub)
		sig, _ := base64.StdEncoding.DecodeString(r.Form.Get("signature"))
		msg := "enroll|" + token + "|" + pub + "|" + r.Form.Get("ts")
		if len(pk) != ed25519.PublicKeySize || !ed25519.Verify(pk, []byte(msg), sig) {
			w.Write([]byte(`{"error":"Proof of possession failed (signature or clock)."}`))
			return
		}
		// Same check as p3sig_pq_keys_check: the halves are signed by this key's hybrid.
		kem, _ := base64.StdEncoding.DecodeString(r.Form.Get("kem_public_key"))
		spk, _ := base64.StdEncoding.DecodeString(r.Form.Get("sig_pq_public_key"))
		proof, _ := base64.StdEncoding.DecodeString(r.Form.Get("pq_proof"))
		if len(kem) != 1216 || VerifyHybrid(append(append([]byte{}, pk...), spk...), pqKeysMessage(pk, kem, spk), proof) != nil {
			w.Write([]byte(`{"error":"Post-quantum keys refused."}`))
			return
		}
		id, already := byKey[pub]
		if !already {
			uses++
			id = "m" + strconv.Itoa(uses)
			byKey[pub] = id
		}
		out, _ := json.Marshal(map[string]any{"results": map[string]any{"machine": map[string]any{
			"machine_id": id, "name": r.Form.Get("hostname"), "org_id": "O1",
			"labels": []string{"env=prod", r.Form.Get("labels")}, "approval": "waiting", "already_enrolled": already, "pq": 1,
		}}})
		w.Write(out)
	}))
	return srv, &uses
}

func TestInitTokenIdempotent(t *testing.T) {
	srv, uses := fakeEnrollServer(t, "p3e_test")
	defer srv.Close()
	dir := t.TempDir()
	f := map[string]string{"token": "p3e_test", "url": srv.URL, "key": filepath.Join(dir, "machine.key"),
		"config": filepath.Join(dir, "config.json"), "labels": "rack=4", "hostname": "web-01"}

	if err := cmdInitToken(f); err != nil {
		t.Fatalf("first enroll: %v", err)
	}
	cfg1, _ := os.ReadFile(f["config"])
	key1, _ := os.ReadFile(f["key"])
	st1, _ := os.Stat(f["config"])
	c, _ := loadConfigFrom(f["config"])
	if c.Profiles["default"].Machine != "m1" || c.DefaultProfile != "default" || c.Profiles["default"].URL != srv.URL {
		t.Fatalf("profile not saved: %+v", c)
	}
	if fi, _ := os.Stat(f["key"]); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}

	// Rerun (Ansible): same key, same machine, no use spent, config untouched.
	if err := cmdInitToken(f); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	cfg2, _ := os.ReadFile(f["config"])
	key2, _ := os.ReadFile(f["key"])
	st2, _ := os.Stat(f["config"])
	if string(cfg1) != string(cfg2) || string(key1) != string(key2) || !st1.ModTime().Equal(st2.ModTime()) {
		t.Fatal("rerun changed the key or config")
	}
	if *uses != 1 {
		t.Fatalf("rerun consumed a use: %d", *uses)
	}

	// A different machine with the same token gets its own key + machine.
	f2 := map[string]string{"token": "p3e_test", "url": srv.URL, "key": filepath.Join(dir, "b.key"),
		"config": filepath.Join(dir, "b.json"), "hostname": "web-02"}
	if err := cmdInitToken(f2); err != nil {
		t.Fatal(err)
	}
	c2, _ := loadConfigFrom(f2["config"])
	if c2.Profiles["default"].Machine != "m2" || *uses != 2 {
		t.Fatalf("second machine: %+v uses=%d", c2, *uses)
	}
}

func TestInitTokenRefusals(t *testing.T) {
	srv, _ := fakeEnrollServer(t, "p3e_test")
	defer srv.Close()
	dir := t.TempDir()
	f := map[string]string{"token": "p3e_wrong", "url": srv.URL, "key": filepath.Join(dir, "k"), "config": filepath.Join(dir, "c.json")}
	if err := cmdInitToken(f); err == nil {
		t.Fatal("unknown token accepted")
	}
	if _, err := os.Stat(f["config"]); err == nil {
		t.Fatal("config written for a refused enrollment")
	}
	// Token from a file (keeps it out of ps / shell history).
	tf := filepath.Join(dir, "tok")
	os.WriteFile(tf, []byte("p3e_test\n"), 0o600)
	f = map[string]string{"token-file": tf, "url": srv.URL, "key": filepath.Join(dir, "k"), "config": filepath.Join(dir, "c.json")}
	if !wantsTokenInit(f) {
		t.Fatal("token-file not recognised as token init")
	}
	if err := cmdInitToken(f); err != nil {
		t.Fatalf("token-file: %v", err)
	}
}

func TestEnrollSignMatchesServerMessage(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := base64.StdEncoding.EncodeToString(pub)
	sig, _ := base64.StdEncoding.DecodeString(enrollSign(priv, "p3e_x", p, 1700000000))
	if !ed25519.Verify(pub, []byte("enroll|p3e_x|"+p+"|1700000000"), sig) {
		t.Fatal("signature is not over enroll|token|pub|ts")
	}
}
