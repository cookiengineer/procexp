package remote

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Prompter supplies interactive credentials and host-key decisions. Methods
// may block while the UI displays a modal dialog.
type Prompter interface {
	Password(host, user string) (string, error)
	Passphrase(keyPath string) (string, error)
	ConfirmHostKey(host, algorithm, fingerprint string) (bool, error)
}

type SSHConfig struct {
	User         string
	Host         string
	Port         string
	IdentityFile string
	KnownHosts   string
	Timeout      time.Duration
	Prompter     Prompter
	AgentSocket  string
}

func DefaultSSHConfig() SSHConfig {
	return SSHConfig{
		Port:        "22",
		Timeout:     15 * time.Second,
		AgentSocket: os.Getenv("SSH_AUTH_SOCK"),
	}
}

func (c SSHConfig) address() string {
	port := c.Port
	if port == "" {
		port = "22"
	}
	return net.JoinHostPort(c.Host, port)
}

func (c SSHConfig) DisplayTarget() string {
	host := c.Host
	if c.Port != "" && c.Port != "22" {
		host = net.JoinHostPort(c.Host, c.Port)
	}
	if c.User == "" {
		return host
	}
	return c.User + "@" + host
}

func defaultKnownHostsPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh", "known_hosts")
}

func parseTarget(target string) (string, string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", errors.New("empty SSH target")
	}
	if strings.Contains(target, "://") {
		return "", "", fmt.Errorf("SSH target must be user@host[:port], got %q", target)
	}
	userPart := ""
	hostPart := target
	if at := strings.LastIndex(target, "@"); at >= 0 {
		userPart = target[:at]
		hostPart = target[at+1:]
	}
	if hostPart == "" {
		return "", "", fmt.Errorf("missing host in SSH target %q", target)
	}
	host := hostPart
	port := "22"
	if strings.HasPrefix(hostPart, "[") {
		if end := strings.LastIndex(hostPart, "]"); end > 0 {
			host = hostPart[1:end]
			rest := hostPart[end+1:]
			if strings.HasPrefix(rest, ":") && len(rest) > 1 {
				port = rest[1:]
			}
		}
	} else if colon := strings.LastIndex(hostPart, ":"); colon > 0 && strings.Count(hostPart, ":") == 1 {
		host = hostPart[:colon]
		port = hostPart[colon+1:]
	}
	if userPart == "" {
		if current, err := user.Current(); err == nil {
			userPart = current.Username
		}
	}
	return userPart, net.JoinHostPort(host, port), nil
}

// ApplyTarget parses user@host[:port] into the configuration.
func (c *SSHConfig) ApplyTarget(target string) error {
	targetUser, address, err := parseTarget(target)
	if err != nil {
		return err
	}
	host, port, splitErr := net.SplitHostPort(address)
	if splitErr != nil {
		return splitErr
	}
	if c.User == "" {
		c.User = targetUser
	}
	c.Host = host
	c.Port = port
	return nil
}

type sshClient struct {
	client    *ssh.Client
	agentConn net.Conn
	config    SSHConfig
}

// connect opens an authenticated SSH connection.
func connectSSH(ctx context.Context, config SSHConfig) (*sshClient, error) {
	if config.Host == "" {
		return nil, errors.New("missing SSH host")
	}
	if config.Port == "" {
		config.Port = "22"
	}
	if config.Timeout <= 0 {
		config.Timeout = 15 * time.Second
	}
	if config.KnownHosts == "" {
		config.KnownHosts = defaultKnownHostsPath()
	}
	if config.AgentSocket == "" {
		config.AgentSocket = os.Getenv("SSH_AUTH_SOCK")
	}
	address := config.address()

	hostKeyCallback, err := buildHostKeyCallback(config)
	if err != nil {
		return nil, err
	}
	authMethods, agentConn, closeAgent, err := buildAuthMethods(config)
	if err != nil {
		if closeAgent != nil {
			closeAgent()
		}
		return nil, err
	}
	clientConfig := &ssh.ClientConfig{
		User:            config.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         config.Timeout,
	}
	// Servers often prefer a host key algorithm that is not present in
	// known_hosts (for example RSA while known_hosts only trusts ed25519).
	// Restrict the negotiation to algorithms known for this host so the
	// callback is not called with an unexpected key type and mistaken for a
	// key mismatch.
	if algorithms := knownHostAlgorithms(config.KnownHosts, address); len(algorithms) > 0 {
		clientConfig.HostKeyAlgorithms = algorithms
	}
	dialer := net.Dialer{Timeout: config.Timeout}
	netConn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		if closeAgent != nil {
			closeAgent()
		}
		return nil, fmt.Errorf("connect %s: %w", address, err)
	}
	// Tie the handshake to the context deadline.
	if deadline, ok := ctx.Deadline(); ok {
		_ = netConn.SetDeadline(deadline)
	} else {
		_ = netConn.SetDeadline(time.Now().Add(config.Timeout))
	}
	sshConn, channels, requests, handshakeErr := ssh.NewClientConn(netConn, address, clientConfig)
	if handshakeErr != nil {
		_ = netConn.Close()
		if closeAgent != nil {
			closeAgent()
		}
		return nil, fmt.Errorf("SSH handshake with %s: %w", address, handshakeErr)
	}
	_ = netConn.SetDeadline(time.Time{})
	return &sshClient{
		client:    ssh.NewClient(sshConn, channels, requests),
		agentConn: agentConn,
		config:    config,
	}, nil
}

func buildHostKeyCallback(config SSHConfig) (ssh.HostKeyCallback, error) {
	path := config.KnownHosts
	var base ssh.HostKeyCallback
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			parsed, parseErr := knownhosts.New(path)
			if parseErr != nil {
				return nil, fmt.Errorf("parse known_hosts: %w", parseErr)
			}
			base = parsed
		}
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if base != nil {
			err := base(hostname, remote, key)
			if err == nil {
				return nil
			}
			var keyError *knownhosts.KeyError
			if errors.As(err, &keyError) && len(keyError.Want) > 0 {
				return fmt.Errorf("host key mismatch for %s (possible man-in-the-middle attack)", hostname)
			}
			if !errors.As(err, &keyError) {
				return err
			}
		}
		if config.Prompter == nil {
			return fmt.Errorf("unknown host key for %s (%s %s); add it to known_hosts or confirm interactively",
				hostname, key.Type(), ssh.FingerprintSHA256(key))
		}
		accepted, promptErr := config.Prompter.ConfirmHostKey(hostname, key.Type(), ssh.FingerprintSHA256(key))
		if promptErr != nil {
			return promptErr
		}
		if !accepted {
			return fmt.Errorf("host key for %s was not accepted", hostname)
		}
		if path != "" {
			if appendErr := appendKnownHost(path, hostname, key); appendErr != nil {
				return fmt.Errorf("save host key: %w", appendErr)
			}
		}
		return nil
	}, nil
}

func knownHostAlgorithms(path, address string) []string {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	target := knownhosts.Normalize(address)
	hostOnly := target
	if colon := strings.LastIndex(target, ":"); colon > 0 && !strings.HasPrefix(target, "[") {
		hostOnly = target[:colon]
	}
	seen := map[string]bool{}
	var types []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		matched := false
		for _, pattern := range strings.Split(fields[0], ",") {
			if matchKnownHostPattern(pattern, target) || matchKnownHostPattern(pattern, hostOnly) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		keyType := fields[1]
		if seen[keyType] {
			continue
		}
		seen[keyType] = true
		types = append(types, keyType)
		if keyType == "ssh-rsa" {
			types = append(types, "rsa-sha2-512", "rsa-sha2-256")
		}
	}
	return types
}

func matchKnownHostPattern(pattern, hostname string) bool {
	if pattern == hostname {
		return true
	}
	if !strings.HasPrefix(pattern, "|1|") {
		// Wildcard patterns such as *.example.org.
		if strings.HasPrefix(pattern, "*.") {
			return strings.HasSuffix(hostname, pattern[1:])
		}
		return false
	}
	parts := strings.Split(pattern, "|")
	if len(parts) != 4 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(hostname))
	return hmac.Equal(mac.Sum(nil), expected)
}

func appendKnownHost(path, hostname string, key ssh.PublicKey) error {
	normalized := knownhosts.Normalize(hostname)
	line := knownhosts.Line([]string{normalized}, key)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.WriteString(line + "\n")
	return err
}

func buildAuthMethods(config SSHConfig) ([]ssh.AuthMethod, net.Conn, func(), error) {
	var methods []ssh.AuthMethod
	var agentConn net.Conn
	closeAgent := func() {
		if agentConn != nil {
			_ = agentConn.Close()
		}
	}

	var signers []ssh.Signer
	if config.AgentSocket != "" {
		if conn, err := net.DialTimeout("unix", config.AgentSocket, 2*time.Second); err == nil {
			agentConn = conn
			agentClient := agent.NewClient(conn)
			if agentSigners, signErr := agentClient.Signers(); signErr == nil {
				signers = append(signers, agentSigners...)
			}
		}
	}

	identityPaths := []string{}
	if config.IdentityFile != "" {
		identityPaths = append(identityPaths, expandHome(config.IdentityFile))
	} else if home, err := os.UserHomeDir(); err == nil {
		for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			identityPaths = append(identityPaths, filepath.Join(home, ".ssh", name))
		}
	} else {
		return nil, agentConn, closeAgent, nil
	}
	for _, path := range identityPaths {
		signer, err := loadSigner(path, config.Prompter)
		if err != nil {
			if config.IdentityFile != "" {
				return nil, agentConn, closeAgent, err
			}
			continue
		}
		if signer != nil {
			signers = append(signers, signer)
		}
	}
	if len(signers) > 0 {
		signersCopy := append([]ssh.Signer(nil), signers...)
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			return signersCopy, nil
		}))
	}

	if config.Prompter != nil {
		var once sync.Once
		var cached string
		var cachedErr error
		password := func() (string, error) {
			once.Do(func() {
				cached, cachedErr = config.Prompter.Password(config.Host, config.User)
			})
			return cached, cachedErr
		}
		methods = append(methods, ssh.PasswordCallback(password))
		methods = append(methods, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			value, err := password()
			if err != nil {
				return nil, err
			}
			answers := make([]string, len(questions))
			for index := range answers {
				answers[index] = value
			}
			return answers, nil
		}))
	}
	if len(methods) == 0 {
		return nil, agentConn, closeAgent, errors.New("no SSH authentication methods available")
	}
	return methods, agentConn, closeAgent, nil
}

func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func loadSigner(path string, prompter Prompter) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read identity %s: %w", path, err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err == nil {
		return signer, nil
	}
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if prompter == nil {
			return nil, fmt.Errorf("identity %s is encrypted and no passphrase prompt is available", path)
		}
		passphrase, promptErr := prompter.Passphrase(path)
		if promptErr != nil {
			return nil, promptErr
		}
		signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(passphrase))
		if err != nil {
			return nil, fmt.Errorf("decrypt identity %s: %w", path, err)
		}
		return signer, nil
	}
	return nil, fmt.Errorf("parse identity %s: %w", path, err)
}

func (c *sshClient) Close() error {
	if c.agentConn != nil {
		_ = c.agentConn.Close()
	}
	if c.client != nil {
		return c.client.Close()
	}
	return nil
}
