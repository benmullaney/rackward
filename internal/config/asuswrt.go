package config

import (
	"strings"

	"golang.org/x/crypto/ssh"
)

// ParseSSHKey reads a private key without a passphrase. One pasted into a form
// may have CRLF line ends or have lost its last newline.
func ParseSSHKey(pem string) (ssh.Signer, error) {
	return ssh.ParsePrivateKey([]byte(strings.TrimSpace(strings.ReplaceAll(pem, "\r", "")) + "\n"))
}

// ParseSSHHostKey takes a public key line as it is in authorized_keys, or as
// ssh-keyscan prints it (with the host's name in front).
func ParseSSHHostKey(line string) (ssh.PublicKey, error) {
	line = strings.TrimSpace(line)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		if _, rest, ok := strings.Cut(line, " "); ok {
			pub, _, _, _, err = ssh.ParseAuthorizedKey([]byte(rest))
		}
	}
	return pub, err
}
