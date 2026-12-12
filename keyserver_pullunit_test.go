package main

import (
	"crypto/elliptic"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Task #2983: the root half of the pull timer takes the server id from
// keyserver.pub, never the TPM. Every form an install wrote must give the same
// id as the chip point; a forged proof or garbage is refused.
func TestKSServerIDFromPub(t *testing.T) {
	k, pub := popTestKey(t)
	pt := elliptic.Marshal(elliptic.P256(), k.X, k.Y) //nolint:staticcheck
	want := ksServerID(pt)
	signed, err := ksSignedPub(pub, rsSigner(k))
	if err != nil {
		t.Fatal(err)
	}
	for name, line := range map[string]string{
		"signed":         signed + "\n",
		"signed wrapped": signed[:100] + "\n" + signed[100:],
		"bare hybrid":    base64.StdEncoding.EncodeToString(pub),
		"bare point":     base64.StdEncoding.EncodeToString(pt),
	} {
		got, err := ksServerIDFromPub(line)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", name, got, err, want)
		}
	}
	k2, _ := popTestKey(t)
	forged, _ := ksSignedPub(pub, rsSigner(k2))
	for name, line := range map[string]string{
		"forged proof": forged,
		"not base64":   "!!!",
		"short":        base64.StdEncoding.EncodeToString(pt[:40]),
		"compressed":   base64.StdEncoding.EncodeToString(append([]byte{2}, pt[1:65]...)),
	} {
		if _, err := ksServerIDFromPub(line); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// ksLocalServerID --server-pub reads the file without touching a keystore.
	p := filepath.Join(t.TempDir(), "keyserver.pub")
	if err := os.WriteFile(p, []byte(signed+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := ksLocalServerID(map[string]string{"server-pub": p}, &ksConfig{Label: "nope"}); err != nil || got != want {
		t.Fatalf("--server-pub: %q %v", got, err)
	}
}

// The pull unit must keep the split: chip half as p3sig-ks with --fetch-only,
// install half as root with --server-pub, idle until a root is pinned.
func TestKSPullUnitSplit(t *testing.T) {
	b, err := os.ReadFile("packaging/keyserver/p3sig-ks-allowlist-pull.service")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"User=p3sig-ks",
		"ConditionPathExists=/etc/p3sig/" + ksPolicyStateFile,
		"ExecStart=/usr/local/bin/p3sig keyserver policy pull --config /etc/p3sig/keyserver.json --fetch-only ",
		"ExecStartPost=+/usr/local/bin/p3sig keyserver policy apply --config /etc/p3sig/keyserver.json --server-pub /etc/p3sig/keyserver.pub --file ",
		"ExecStartPost=+/bin/systemctl reload p3sig-keyserver",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("pull unit lost %q", want)
		}
	}
}
