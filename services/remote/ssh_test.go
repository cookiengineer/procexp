package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		target string
		user   string
		host   string
		port   string
	}{
		{"alice@example.org", "alice", "example.org", "22"},
		{"alice@example.org:2222", "alice", "example.org", "2222"},
		{"alice@[2001:db8::1]:2200", "alice", "2001:db8::1", "2200"},
		{"alice@2001:db8::1", "alice", "2001:db8::1", "22"},
	}
	for _, tc := range cases {
		config := DefaultSSHConfig()
		if err := config.ApplyTarget(tc.target); err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		if config.User != tc.user || config.Host != tc.host || config.Port != tc.port {
			t.Fatalf("%s -> user=%q host=%q port=%q", tc.target, config.User, config.Host, config.Port)
		}
	}
}

func TestMapArchitectureAndQuoting(t *testing.T) {
	if mapArchitecture("x86_64") != "amd64" || mapArchitecture("aarch64") != "arm64" {
		t.Fatal("architecture mapping failed")
	}
	if got := shellQuote("a'b c"); got != `'a'\''b c'` {
		t.Fatalf("shellQuote = %q", got)
	}
}

func TestKnownHostAlgorithms(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	line := "hydratwo " + sshPublic.Type() + " " + base64.StdEncoding.EncodeToString(sshPublic.Marshal()) + "\n"
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	algorithms := knownHostAlgorithms(path, "hydratwo:22")
	if len(algorithms) != 1 || algorithms[0] != sshPublic.Type() {
		t.Fatalf("algorithms = %v", algorithms)
	}
	if got := knownHostAlgorithms(path, "other:22"); len(got) != 0 {
		t.Fatalf("unexpected algorithms for other host: %v", got)
	}
}

func TestAppendKnownHost(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPublic, _ := ssh.NewPublicKey(public)
	path := filepath.Join(t.TempDir(), ".ssh", "known_hosts")
	if err := appendKnownHost(path, "hydratwo:22", sshPublic); err != nil {
		t.Fatalf("append: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "hydratwo ") {
		t.Fatalf("known_hosts = %q", data)
	}
}
