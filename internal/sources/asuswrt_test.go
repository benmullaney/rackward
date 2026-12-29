package sources

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAsusWRTSource(t *testing.T) {
	ctx := context.Background()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(block))
	signer, _ := ssh.NewSignerFromKey(priv)

	c, st := newCat(t, nil)
	err = c.Add(ctx, Input{Name: "asus", Kind: "asuswrt",
		Fields: map[string]any{"url": "ssh://10.0.0.1", "username": "admin",
			"host_key": string(ssh.MarshalAuthorizedKey(signer.PublicKey()))},
		Secrets: map[string]*string{"private_key": s(key)}})
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := st.DB().QueryRowContext(ctx, `SELECT secrets || fields FROM source WHERE name = 'asus'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "PRIVATE KEY") {
		t.Fatalf("key stored in clear: %s", raw)
	}
	list, err := c.List(ctx)
	if err != nil || len(list) != 1 || !list[0].SecretsSet["private_key"] || list[0].Fields["private_key"] != nil {
		t.Fatalf("list = %+v (%v)", list, err)
	}
	x, _ := c.stored(ctx, "asus")
	m, err := c.entry(x)
	if err != nil || m["private_key"] != key {
		t.Fatalf("the key didn't survive: %v", err)
	}
	if cs, err := c.Collectors(ctx); err != nil || len(cs) != 1 || cs[0].Kind() != "asuswrt" {
		t.Fatalf("collectors = %v (%v)", cs, err)
	}
}

func TestAsusWRTConfigKeyHidden(t *testing.T) {
	if !strings.Contains(strings.Join(allSecretNames, " "), "private_key") {
		t.Error("a key from config.yaml would be listed as an ordinary field")
	}
	for _, k := range Kinds() {
		if k.Kind != "asuswrt" {
			continue
		}
		for _, f := range k.Fields {
			if f.Name == "private_key" && (!f.Secret || f.Type != "textarea") {
				t.Errorf("private_key field = %+v", f)
			}
		}
		return
	}
	t.Error("asuswrt isn't offered on the Sources page")
}
