package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAsusWRTValidate(t *testing.T) {
	c := &Config{}
	c.Collectors.AsusWRT = []AsusWRT{{Common: Common{Name: "home", Enabled: true, URL: "http://10.0.0.1"}}}
	_, problems := c.validate()
	all := strings.Join(problems, "\n")
	for _, want := range []string{"url", "username", "private_key", "host_key"} {
		if !strings.Contains(all, "collectors.asuswrt[0]."+want) {
			t.Errorf("no problem for %s in:\n%s", want, all)
		}
	}
}

// A key that can't be read is a problem at save time, not a collector that fails later.
func TestAsusWRTKeys(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	entry := AsusWRT{Common: Common{Name: "home", Enabled: true, URL: "ssh://10.0.0.1"}, Username: "admin",
		PrivateKey: string(pem.EncodeToMemory(block)), HostKey: "# 10.0.0.1:22 SSH-2.0-dropbear\n10.0.0.1 " + pub}
	check := func(e AsusWRT) string {
		c := &Config{}
		c.Collectors.AsusWRT = []AsusWRT{e}
		_, problems := c.validate()
		return strings.Join(problems, "\n")
	}
	if got := check(entry); strings.Contains(got, "asuswrt") {
		t.Errorf("good keys refused: %s", got)
	}
	bad := entry
	bad.PrivateKey, bad.HostKey = "not a key", "nor this"
	got := check(bad)
	for _, want := range []string{"collectors.asuswrt[0].private_key", "collectors.asuswrt[0].host_key"} {
		if !strings.Contains(got, want) {
			t.Errorf("no problem for %s in:\n%s", want, got)
		}
	}
}
