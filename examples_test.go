package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The app has the same file, and a test that does the same with it. So ldh never packs what a phone refuses.
func TestSharedExamples(t *testing.T) {
	text, err := os.ReadFile("testdata/web-app-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples struct {
		Accepted, Refused map[string]json.RawMessage
		Signature         struct {
			Repo, Tag, SHA256, Fingerprint string
			File                           struct{ Key, Signature string }
		}
	}
	if err := json.Unmarshal(text, &examples); err != nil {
		t.Fatal(err)
	}
	if len(examples.Accepted) == 0 || len(examples.Refused) == 0 {
		t.Fatal("there are no examples")
	}
	check := func(manifest json.RawMessage) error {
		_, err := checkApp(webApp(t, string(manifest), map[string][]byte{"server": good, "bin/server": good}))
		return err
	}
	for name, manifest := range examples.Accepted {
		if err := check(manifest); err != nil {
			t.Errorf("%s: should be fine, got %v", name, err)
		}
	}
	for name, manifest := range examples.Refused {
		if check(manifest) == nil {
			t.Errorf("%s: should be refused", name)
		}
	}

	s := examples.Signature
	key, _ := base64.StdEncoding.DecodeString(s.File.Key)
	signature, _ := base64.StdEncoding.DecodeString(s.File.Signature)
	print := sha256.Sum256(key)
	if hex.EncodeToString(print[:]) != s.Fingerprint {
		t.Error("another fingerprint")
	}
	public, err := x509.ParsePKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(message(s.Repo, s.Tag, s.SHA256))
	if !ecdsa.VerifyASN1(public.(*ecdsa.PublicKey), sum[:], signature) {
		t.Error("the signed text isn't the one of the app")
	}
}
