package main

import (
	"strings"
	"testing"
	"time"
)

// `p3sig policy refresh --group keyserver:<id>` (task #2983): the freshness key
// vouches for a key server's signed allowlist, and the key server accepts the
// result after the allowlist's own expiry.
func TestKSRefresh_VouchesForAllowlist(t *testing.T) {
	f := newPolicyFixture(t)
	fresh := newSigner(t, true)
	apps := map[string]ksApp{"a0123456789abcdef01234567": {Key: ksTestAppKey(t), IPs: []string{"185.146.165.194"}}}
	a := ksAllow(f, 5, apps)
	a.Expires = f.now.Add(2 * time.Hour).Unix()
	sp := ksSigned(t, f, f.dongle, a)
	db, err := signFreshnessDelegation(f.root, FreshnessDelegation{Account: "7", Key: authorizedKey(fresh.PublicKey()), Issued: f.now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	sp.FreshnessChain, sp.FreshnessSigner = []signedBlob{db}, authorizedKey(fresh.PublicKey())

	var fb signedBlob
	var st refreshState
	group := ksFreshnessGroup(ksTestServer)
	if _, err := freshnessRefresh(fakeRefresh(t, sp, &fb), fresh, "7", group, f.rootFP, 36*time.Hour, &st, f.now); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if st.Version != 5 {
		t.Fatalf("state version %d", st.Version)
	}
	later := f.now.Add(10 * time.Hour) // allowlist's own expiry has passed
	if _, _, err := verifyKSAllowlist(sp, f.rootFP, ksTestServer, policyState{}, later); err == nil {
		t.Fatal("expired allowlist accepted without a statement")
	}
	sp.Freshness = &fb
	if _, _, err := verifyKSAllowlist(sp, f.rootFP, ksTestServer, policyState{}, later); err != nil {
		t.Fatalf("refreshed allowlist refused: %v", err)
	}
	sp.Freshness = nil

	// Refusals: a group naming another key server, an older version than vouched, no allowlist served.
	if _, err := freshnessRefresh(fakeRefresh(t, sp, &fb), fresh, "7", ksFreshnessGroup("someoneElse00000"), f.rootFP, 36*time.Hour, &refreshState{}, f.now); err == nil || !strings.Contains(err.Error(), "not 7") {
		t.Fatalf("other key server: %v", err)
	}
	if _, err := freshnessRefresh(fakeRefresh(t, sp, &fb), fresh, "7", group, f.rootFP, 36*time.Hour, &refreshState{Version: 6}, f.now); err == nil {
		t.Fatal("older allowlist than already vouched for was vouched")
	}
	none := *sp
	none.KeyserverAllowlist = nil
	if _, err := freshnessRefresh(fakeRefresh(t, &none, &fb), fresh, "7", group, f.rootFP, 36*time.Hour, &refreshState{}, f.now); err == nil {
		t.Fatal("no allowlist served, still vouched")
	}
}

// `keyserver policy sign --expires-hours N`: the draft must carry that expiry;
// a draft whose expiry does not match what was asked is not signed.
func TestKSAllowlistSign_ExpiresHours(t *testing.T) {
	f := newPolicyFixture(t)
	app := "a0123456789abcdef01234567"
	a := ksAllow(f, 2, map[string]ksApp{app: {Key: ksTestAppKey(t), IPs: []string{"185.146.165.194"}}})
	yes := func(string) bool { return true }

	a.Expires = time.Now().Add(24 * time.Hour).Unix()
	s := &fakeKSServer{t: t, f: f, draft: ksDraftB64(t, a), current: 1}
	if _, _, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 0, yes); err == nil || s.puts != 0 {
		t.Fatal("expiring draft signed when none was asked for")
	}
	if v, _, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 24, yes); err != nil || v != 2 || s.puts != 1 {
		t.Fatalf("24h draft: v=%d err=%v", v, err)
	}
	if _, _, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 1, yes); err == nil {
		t.Fatal("draft expiring later than asked was signed")
	}
	a.Expires = 0
	s = &fakeKSServer{t: t, f: f, draft: ksDraftB64(t, a), current: 1}
	if _, _, err := ksAllowlistSign(s.call, f.dongle, nil, "ks1", 24, yes); err == nil || s.puts != 0 {
		t.Fatal("non-expiring draft signed when an expiry was asked for")
	}
}
