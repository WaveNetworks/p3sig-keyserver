package main

// Fleet enrollment, client side (task #2930, design §2.4).
//
//   p3sig init --token TOKEN [--labels a,b] [--system] [--url URL] [--profile NAME]
//       Non-interactive enrollment with a reusable, scoped enrollment token (Ansible,
//       cloud-init, a shell loop). Generates the machine key if there is none, proves
//       possession by signing "enroll|<token>|<public_key>|<ts>", and saves the profile.
//       Idempotent: on an enrolled machine the key is kept, the server answers "already
//       enrolled" without spending a use, and the config is left alone.
//       The machine lands with NO grants ("waiting for approval") until an admin grants it.
//       The token may also come from $P3SIG_ENROLL_TOKEN or --token-file (keeps it out of ps).
//
//   p3sig enroll-token create --name NAME [--org [ORG_ID]] [--labels a,b] [--max-uses N]
//       [--hours H] [--require-attestation]
//       Make a token with your vault key (p3sig login). The token alone goes to stdout,
//       so TOKEN=$(p3sig enroll-token create …) works; it is shown once, only its hash is kept.

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type enrolledMachine struct {
	MachineID       string   `json:"machine_id"`
	Name            string   `json:"name"`
	OrgID           *string  `json:"org_id"`
	Labels          []string `json:"labels"`
	Approval        string   `json:"approval"`
	AlreadyEnrolled bool     `json:"already_enrolled"`
	PQ              int      `json:"pq"`
}

func enrollTokenFrom(f map[string]string) (string, error) {
	if t := strings.TrimSpace(f["token"]); t != "" && t != "true" {
		return t, nil
	}
	if p := f["token-file"]; p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv("P3SIG_ENROLL_TOKEN")), nil
}

// wantsTokenInit is true when `p3sig init` should take the non-interactive token path.
func wantsTokenInit(f map[string]string) bool {
	return f["token"] != "" || f["token-file"] != "" || os.Getenv("P3SIG_ENROLL_TOKEN") != ""
}

// enrollSign is the proof of possession the server checks (p3sig_enroll_machine).
func enrollSign(key ed25519.PrivateKey, token, pub string, ts int64) string {
	msg := "enroll|" + token + "|" + pub + "|" + strconv.FormatInt(ts, 10)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(msg)))
}

func cmdInitToken(f map[string]string) error {
	token, err := enrollTokenFrom(f)
	if err != nil {
		return err
	}
	if token == "" {
		return fmt.Errorf("usage: p3sig init --token TOKEN [--labels a,b] [--system] [--url URL] (or $P3SIG_ENROLL_TOKEN / --token-file)")
	}
	cfgDefault, keyDefault := initPaths(f["system"] == "true")
	cfgPath := firstNonEmpty(f["config"], cfgDefault)
	keyPath := firstNonEmpty(f["key"], keyDefault)
	apiBase := firstNonEmpty(f["url"], os.Getenv("P3SIG_URL"), defaultAPI)
	profile := firstNonEmpty(f["profile"], "default")
	host := f["hostname"]
	if host == "" {
		host, _ = os.Hostname()
	}

	newKey := false
	if _, err := os.Stat(keyPath); err != nil {
		if _, err := generateKeyFile(keyPath); err != nil {
			return fmt.Errorf("generate key at %s: %w (try --key PATH, or sudo with --system)", keyPath, err)
		}
		newKey = true
	}
	key, err := loadKey(keyPath)
	if err != nil {
		return fmt.Errorf("machine key %s: %w", keyPath, err)
	}
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	ts := time.Now().Unix()

	form := url.Values{}
	form.Set("action", "enrollMachine")
	form.Set("token", token)
	form.Set("public_key", pub)
	form.Set("ts", strconv.FormatInt(ts, 10))
	form.Set("signature", enrollSign(key, token, pub, ts))
	form.Set("hostname", host)
	// Post-quantum halves of the same seed (task #2925, §5.1): the machine key is pq=1 from
	// enrollment, so the first grant an admin approves is already seal v2 to it.
	kem, spk, proof, err := pqKeysFor(key)
	if err != nil {
		return fmt.Errorf("derive post-quantum keys: %w", err)
	}
	form.Set("kem_public_key", kem)
	form.Set("sig_pq_public_key", spk)
	form.Set("pq_proof", proof)
	if l := f["labels"]; l != "" && l != "true" {
		form.Set("labels", l)
	}
	if a := f["attestation"]; a != "" && a != "true" {
		form.Set("attestation", a)
	}
	var res struct {
		Machine enrolledMachine `json:"machine"`
	}
	if err := postForm(apiBase, form, &res); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	m := res.Machine
	if m.MachineID == "" {
		return fmt.Errorf("enroll: the server returned no machine id")
	}

	cfg, _ := loadConfigFrom(cfgPath)
	want := Profile{URL: apiBase, Machine: m.MachineID, Key: keyPath, Out: defaultOut}
	if old, ok := cfg.Profiles[profile]; ok && old.Out != "" {
		want.Out = old.Out
	}
	cfgChanged := cfg.Profiles[profile] != want || cfg.DefaultProfile == ""
	if cfgChanged {
		cfg.Profiles[profile] = want
		if cfg.DefaultProfile == "" {
			cfg.DefaultProfile = profile
		}
		if err := saveConfigTo(cfgPath, cfg); err != nil {
			return fmt.Errorf("save config %s: %w", cfgPath, err)
		}
	}

	// First word is stable for automation: Ansible's changed_when matches "p3sig: enrolled".
	if m.AlreadyEnrolled && !newKey && !cfgChanged {
		fmt.Printf("p3sig: unchanged — already enrolled as machine %s (%s), approval: %s\n", m.MachineID, m.Name, m.Approval)
		return nil
	}
	fmt.Printf("p3sig: enrolled machine %s (%s), labels: %s\n", m.MachineID, m.Name, strings.Join(m.Labels, ","))
	fmt.Printf("  key %s · config %s (profile %q)\n", keyPath, cfgPath, profile)
	if m.Approval == "waiting" {
		fmt.Println("  It has NO grants yet: an admin approves it from \"Waiting for approval\" on the Machines page.")
	}
	return nil
}

func cmdEnrollToken(sub string, f map[string]string) error {
	if sub != "create" {
		return fmt.Errorf("usage: p3sig enroll-token create --name NAME [--org [ORG_ID]] [--labels a,b] [--max-uses N] [--hours H] [--require-attestation]")
	}
	if f["name"] == "" || f["name"] == "true" {
		return fmt.Errorf("--name is required (e.g. --name \"web fleet, December\")")
	}
	apiBase, keyPath, err := resolveIdentity(f)
	if err != nil {
		return err
	}
	extra := url.Values{}
	extra.Set("name", f["name"])
	extra.Set("max_uses", firstNonEmpty(f["max-uses"], "1"))
	extra.Set("expires_hours", firstNonEmpty(f["hours"], "24"))
	if l := f["labels"]; l != "" && l != "true" {
		extra.Set("labels", l)
	}
	if o, ok := f["org"]; ok {
		extra.Set("scope", "org")
		if o != "true" {
			extra.Set("org_id", o)
		}
	}
	if f["require-attestation"] == "true" {
		extra.Set("require_attestation", "1")
	}
	var res struct {
		Token   string  `json:"token"`
		TokenID string  `json:"token_id"`
		OrgID   *string `json:"org_id"`
	}
	if err := userRequest(apiBase, "enrollTokenCreate", keyPath, extra, &res); err != nil {
		return err
	}
	scope := "your personal machines"
	if res.OrgID != nil && *res.OrgID != "" {
		scope = "org " + *res.OrgID
	}
	fmt.Fprintf(os.Stderr, "enrollment token %s created for %s (max %s uses, %sh). Shown once; only its hash is stored.\n",
		res.TokenID, scope, extra.Get("max_uses"), extra.Get("expires_hours"))
	fmt.Println(res.Token)
	return nil
}
