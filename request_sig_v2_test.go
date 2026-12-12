package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Cross-language vector: p3sig include/common/requestSig.php p3sig_request_body_hash on the
// same fields (signature fields excluded, UTF-8 value, separators inside a value, empty value).
func TestRequestBodyHash_PHPVector(t *testing.T) {
	form := url.Values{
		"action": {"whoami"}, "pubkey": {"AAAA+/="}, "ts": {"1800000000"}, "sig_v": {"2"},
		"nonce": {"abcdefghijklmnop"}, "signature": {"x"}, "signature_pq": {"y"}, "device_sig": {"z"},
		"note": {"héllo, 1:2|3"}, "empty": {""},
	}
	got, err := requestBodyHash(form)
	if err != nil {
		t.Fatal(err)
	}
	if want := "2bedc97fad36da318e608f3c1eaa8420a8e93b34cb7e5b0d779f96fde0d2b452"; got != want {
		t.Fatalf("body hash %s, PHP says %s", got, want)
	}
	for _, bad := range []url.Values{{"a": {"1", "2"}}, {"a[]": {"1"}}, {"a.b": {"1"}}} {
		if _, err := requestBodyHash(bad); err == nil {
			t.Fatalf("%v: should be refused", bad)
		}
	}
}

func TestRequestHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://P3SIG.com/p3sig/api/index.php": "p3sig.com",
		"http://127.0.0.1:8080/api":             "127.0.0.1",
	} {
		if got, err := requestHost(in); err != nil || got != want {
			t.Fatalf("%s -> %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := requestHost("/no/host"); err == nil {
		t.Fatal("a URL without a host must be refused")
	}
}

// v2Server checks each request the way requestSig.php does and records what it saw.
func v2Server(t *testing.T, verify func(r *http.Request, msg []byte) bool) (*httptest.Server, *[]string) {
	var nonces []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		f := r.PostForm
		if f.Get("sig_v") != "2" {
			t.Errorf("sig_v = %q", f.Get("sig_v"))
		}
		bh, err := requestBodyHash(f)
		if err != nil {
			t.Error(err)
		}
		host := strings.ToLower(strings.Split(r.Host, ":")[0])
		principal := f.Get("pubkey") + f.Get("machine_id")
		if fp := f.Get("device_key"); fp != "" {
			pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(fp))
			principal = ssh.FingerprintSHA256(pk)
		}
		msg := "p3sig/v2|" + f.Get("action") + "|" + principal + "|" + f.Get("ts") + "|" + f.Get("nonce") + "|" + bh + "|" + host
		if !verify(r, []byte(msg)) {
			t.Errorf("signature does not cover %q", msg)
		}
		nonces = append(nonces, f.Get("nonce"))
		w.Write([]byte(`{"results":{}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &nonces
}

func TestUserAndMachineRequests_SignV2(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	pub := key.Public().(ed25519.PublicKey)
	srv, nonces := v2Server(t, func(r *http.Request, msg []byte) bool {
		sig, _ := base64.StdEncoding.DecodeString(r.PostForm.Get("signature"))
		v1 := r.PostForm.Get("pubkey") + r.PostForm.Get("machine_id") + "|" + r.PostForm.Get("ts")
		if ed25519.Verify(pub, []byte(v1), sig) {
			t.Error("request still verifies as v1 (no action/body bound)")
		}
		return ed25519.Verify(pub, msg, sig) && r.PostForm.Get("signature_pq") != ""
	})
	extra := url.Values{"apply": {"1"}, "owner_quote": {"drop the classical halves now"}}
	if err := userRequestKey(srv.URL, "pqDropClassical", key, extra, nil); err != nil {
		t.Fatal(err)
	}
	if err := userRequestKey(srv.URL, "pqDropClassical", key, extra, nil); err != nil {
		t.Fatal(err)
	}
	if err := pullInto(srv.URL, "getSecrets", "m_test", key, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(*nonces) != 3 || (*nonces)[0] == (*nonces)[1] || len((*nonces)[0]) < 16 {
		t.Fatalf("nonces must be fresh per request: %v", *nonces)
	}
}

func TestDeviceRequest_SignsV2(t *testing.T) {
	for name, dev := range deviceSigners(t) {
		srv, _ := v2Server(t, func(r *http.Request, msg []byte) bool {
			raw, _ := base64.StdEncoding.DecodeString(r.PostForm.Get("device_sig"))
			sig := new(ssh.Signature)
			if ssh.Unmarshal(raw, sig) != nil {
				return false
			}
			return dev.PublicKey().Verify(append([]byte(deviceAuthCtx), msg...), sig) == nil
		})
		if err := deviceRequest(srv.URL, "policyPutBlob", dev, "user:1", url.Values{"kind": {"policy"}}, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A field added after signing is outside the signature.
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	dev, _ := ssh.NewSignerFromKey(ek)
	f, err := deviceAuthFormV2("https://p3sig.com/api", dev, "getPolicyStatus", "", nil, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	bh1, _ := requestBodyHash(f)
	f.Set("blob", "tampered")
	if bh2, _ := requestBodyHash(f); bh1 == bh2 {
		t.Fatal("body hash ignores an added field")
	}
}
