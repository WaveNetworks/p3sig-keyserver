package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

// fakeKSServer stands in for p3sig's keyserverAllowlistDraft / Put / getKeyserverAllowlist (task #2983 step 2).
type fakeKSServer struct {
	t       *testing.T
	f       *policyFixture
	draft   string // base64 payload the server drafts
	stored  *signedBlob
	signer  string
	puts    int
	current int64
}

func (s *fakeKSServer) call(action string, extra url.Values, v any) error {
	var out any
	switch action {
	case "getPolicyStatus":
		out = map[string]any{"account": "7", "root_fp": s.f.rootFP}
	case "keyserverAllowlistDraft":
		if extra.Get("keyserver_id") != "ks1" {
			return errors.New("keyserver_id is not one of your active key servers.")
		}
		out = map[string]any{"payload": s.draft, "skipped": []string{"blog (no app key)"}, "stale": true, "current_version": s.current}
	case "keyserverAllowlistPut":
		s.puts++
		b := signedBlob{Payload: extra.Get("payload"), Sig: extra.Get("sig")}
		var a KeyserverAllowlist
		if err := openSignedBlob(s.f.dongle.PublicKey(), ctxKSAllowlist, b, &a); err != nil {
			s.t.Fatalf("put: signature does not verify: %v", err)
		}
		s.stored, s.signer = &b, extra.Get("signer")
	case "getKeyserverAllowlist":
		sp := s.f.signed(s.t, s.f.dongle, 1, s.f.caKey)
		sp.Policy = signedBlob{}
		sp.KeyserverAllowlist = s.stored
		out = sp
	default:
		return errors.New("unexpected action " + action)
	}
	if v == nil {
		return nil
	}
	raw, _ := json.Marshal(out)
	return json.Unmarshal(raw, v)
}

func ksDraftB64(t *testing.T, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestKSAllowlistSign_ReviewSignStoreApply(t *testing.T) {
	f := newPolicyFixture(t)
	app := "a0123456789abcdef01234567"
	a := ksAllow(f, 2, map[string]ksApp{app: {Key: ksTestAppKey(t), IPs: []string{"185.146.165.194"}}})
	s := &fakeKSServer{t: t, f: f, draft: ksDraftB64(t, a), current: 1}

	var shown string
	v, env, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 0, func(d string) bool { shown = d; return true })
	if err != nil || v != 2 {
		t.Fatalf("sign: v=%d err=%v", v, err)
	}
	for _, want := range []string{app, "185.146.165.194", "allowlist v2", "not included (no app key yet): blog"} {
		if !strings.Contains(shown, want) {
			t.Errorf("review text lacks %q:\n%s", want, shown)
		}
	}
	if s.signer != authorizedKey(f.dongle.PublicKey()) {
		t.Errorf("signer sent = %q", s.signer)
	}
	// The envelope is what `policy apply` takes: it verifies under the pinned root.
	var sp SignedPolicy
	if err := json.Unmarshal(env, &sp); err != nil {
		t.Fatal(err)
	}
	got, _, err := verifyKSAllowlist(&sp, f.rootFP, ksTestServer, policyState{}, f.now)
	if err != nil || got.Version != 2 || len(got.Apps) != 1 {
		t.Fatalf("envelope does not verify: %v %+v", err, got)
	}
}

func TestKSAllowlistSign_Refusals(t *testing.T) {
	f := newPolicyFixture(t)
	good := ksAllow(f, 2, map[string]ksApp{"a0123456789abcdef01234567": {Key: ksTestAppKey(t)}})
	yes := func(string) bool { return true }

	// Declined: nothing stored.
	s := &fakeKSServer{t: t, f: f, draft: ksDraftB64(t, good)}
	if v, _, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 0, func(string) bool { return false }); err != nil || v != 0 || s.puts != 0 {
		t.Fatalf("declined: v=%d err=%v puts=%d", v, err, s.puts)
	}

	bad := map[string]string{
		"unknown field": ksDraftB64(t, map[string]any{"account": "7", "server": ksTestServer, "version": 2, "issued": 1, "apps": map[string]any{}, "extra_admin": "x"}),
		"bad app key":   ksDraftB64(t, ksAllow(f, 2, map[string]ksApp{"a1": {Key: "bm90LWEta2V5"}})),
		"bad ip":        ksDraftB64(t, ksAllow(f, 2, map[string]ksApp{"a1": {Key: ksTestAppKey(t), IPs: []string{"evil.example"}}})),
		"not newer":     ksDraftB64(t, ksAllow(f, 1, nil)),
		"no server":     ksDraftB64(t, KeyserverAllowlist{Account: "7", Version: 2}),
	}
	for name, d := range bad {
		s := &fakeKSServer{t: t, f: f, draft: d, current: 1}
		if _, _, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 0, yes); err == nil || s.puts != 0 {
			t.Errorf("%s: signed anyway (err=%v puts=%d)", name, err, s.puts)
		}
	}
	// Someone else's key server id: the server's refusal comes back, nothing signed.
	s = &fakeKSServer{t: t, f: f, draft: ksDraftB64(t, good)}
	if _, _, err := ksAllowlistSign(s.call, f.dongle, nil, "nope", 0, yes); err == nil || s.puts != 0 {
		t.Errorf("foreign key server: %v", err)
	}
}
