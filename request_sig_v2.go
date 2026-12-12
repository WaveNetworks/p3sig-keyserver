package main

// request_sig_v2.go — v2 request signatures (task #2981 item 4 client half, task #2983).
//
// v1 signed only "<principal>|<ts>": no action, no body, so a signature captured where TLS
// ends could be replayed as ANY action with ANY fields within ±300 s. v2 signs (server:
// p3sig include/common/requestSig.php, docs/machine-identity-and-secret-delivery.md §2.6):
//
//	p3sig/v2|<action>|<principal>|<ts>|<nonce>|<sha256hex(body)>|<host>
//
// body = every form field except signature, signature_pq, device_sig, sorted by name (byte
// order), each written as netstrings "<len>:<name>,<len>:<value>,". The server keeps each
// (principal, nonce) for 15 minutes and refuses a second use. A vault or machine key that has
// sent one valid v2 request is marked on the server, and its v1 signatures are refused from
// then on, so every user/machine request in this binary goes v2 at once.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// requestSigFields are not part of the signed body (they carry the signature itself).
var requestSigFields = map[string]bool{"signature": true, "signature_pq": true, "device_sig": true}

// requestBodyHash = sha256 hex of the canonical body (PHP p3sig_request_body_hash).
// A repeated or array-style field is refused: PHP would keep only one value (or make an
// array, which the server refuses), so the client must never sign something else.
func requestBodyHash(form url.Values) (string, error) {
	keys := make([]string, 0, len(form))
	for k, vals := range form {
		if requestSigFields[k] {
			continue
		}
		if len(vals) != 1 {
			return "", fmt.Errorf("v2 request: field %q must have exactly one value", k)
		}
		if strings.ContainsAny(k, "[]. ") {
			return "", fmt.Errorf("v2 request: field name %q is not allowed", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := form[k][0]
		b.WriteString(strconv.Itoa(len(k)) + ":" + k + "," + strconv.Itoa(len(v)) + ":" + v + ",")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), nil
}

// requestHost = the host the request goes to, as the server signs it: lower-case, no port.
func requestHost(apiBase string) (string, error) {
	u, err := url.Parse(apiBase)
	if err != nil {
		return "", fmt.Errorf("API URL %q: %w", apiBase, err)
	}
	h := strings.ToLower(u.Hostname())
	if h == "" {
		return "", fmt.Errorf("API URL %q has no host", apiBase)
	}
	return h, nil
}

// newRequestNonce: 24 chars of base64url (18 random bytes), inside the server's 16..64.
func newRequestNonce() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// requestV2Message sets sig_v=2 and a fresh nonce on form, then returns the message to sign.
// Call it AFTER every other field is set (action and ts included): anything added later is
// outside the signature and makes the server refuse the request.
func requestV2Message(apiBase string, form url.Values, principal string) ([]byte, error) {
	action, ts := form.Get("action"), form.Get("ts")
	if action == "" || ts == "" || principal == "" {
		return nil, errors.New("v2 request needs action, ts and a principal")
	}
	host, err := requestHost(apiBase)
	if err != nil {
		return nil, err
	}
	nonce, err := newRequestNonce()
	if err != nil {
		return nil, err
	}
	form.Set("sig_v", "2")
	form.Set("nonce", nonce)
	bh, err := requestBodyHash(form)
	if err != nil {
		return nil, err
	}
	return []byte("p3sig/v2|" + action + "|" + principal + "|" + ts + "|" + nonce + "|" + bh + "|" + host), nil
}
