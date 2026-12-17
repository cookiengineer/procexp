package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cookiengineer/procexp/services/probeassets"
	"github.com/cookiengineer/procexp/services/remote/protocol"
)

type sshStream struct {
	session *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  *limitedBuffer
	done    chan struct{}
}

func (s *sshStream) Read(p []byte) (int, error)  { return s.stdout.Read(p) }
func (s *sshStream) Write(p []byte) (int, error) { return s.stdin.Write(p) }

func (s *sshStream) Close() error {
	_ = s.stdin.Close()
	return s.session.Close()
}

type limitedBuffer struct {
	mu   sync.Mutex
	data []byte
	max  int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max == 0 {
		b.max = 8192
	}
	b.data = append(b.data, p...)
	if len(b.data) > b.max {
		b.data = b.data[len(b.data)-b.max:]
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.data))
}

func startStream(client *ssh.Client, command string) (*sshStream, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open SSH session: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	stream := &sshStream{
		session: session,
		stdin:   stdin,
		stdout:  stdout,
		stderr:  &limitedBuffer{},
		done:    make(chan struct{}),
	}
	session.Stderr = stream.stderr
	if err := session.Start(command); err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("start remote probe: %w", err)
	}
	go func() {
		_ = session.Wait()
		close(stream.done)
	}()
	return stream, nil
}

func runRemoteCommand(ctx context.Context, client *ssh.Client, command string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var stdout, stderr limitedBuffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return "", ctx.Err()
	case runErr := <-done:
		if runErr != nil {
			detail := stderr.String()
			if detail != "" {
				return stdout.String(), fmt.Errorf("%w: %s", runErr, detail)
			}
			return stdout.String(), runErr
		}
		return stdout.String(), nil
	}
}

type remoteInfo struct {
	OS   string
	Arch string
	UID  string
	Home string
}

const detectMarker = "__PROCEXP_DETECT__"

func detectRemote(ctx context.Context, client *ssh.Client) (remoteInfo, error) {
	command := fmt.Sprintf(`printf '%s\n%%s\n%%s\n%%s\n%%s\n' "$(uname -s)" "$(uname -m)" "$(id -u)" "$HOME"`, detectMarker)
	output, err := runRemoteCommand(ctx, client, command)
	if err != nil {
		return remoteInfo{}, fmt.Errorf("detect remote system: %w", err)
	}
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	start := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == detectMarker {
			start = index + 1
			break
		}
	}
	if start < 0 || len(lines) < start+4 {
		return remoteInfo{}, fmt.Errorf("unexpected remote detection output: %q", output)
	}
	info := remoteInfo{
		OS:   strings.TrimSpace(lines[start]),
		Arch: strings.TrimSpace(lines[start+1]),
		UID:  strings.TrimSpace(lines[start+2]),
		Home: strings.TrimSpace(lines[start+3]),
	}
	return info, nil
}

func mapArchitecture(machine string) string {
	switch strings.ToLower(strings.TrimSpace(machine)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "i386", "i486", "i586", "i686", "x86":
		return "386"
	case "armv6l", "armv7l", "armv8l", "arm":
		return "arm"
	default:
		return ""
	}
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func uploadProbe(ctx context.Context, client *ssh.Client, dir, finalPath string, data []byte) error {
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	suffix := hex.EncodeToString(random)
	// The directory must be a real directory owned by the remote user; it is
	// created private so no other local user can replace the probe.
	command := fmt.Sprintf(
		`umask 077; dir=%s; if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; }; then echo "unsafe probe directory" >&2; exit 3; fi; mkdir -p "$dir" || exit 4; if [ -L "$dir" ] || [ ! -d "$dir" ] || [ ! -O "$dir" ]; then echo "probe directory is not owned by the remote user" >&2; exit 5; fi; chmod 700 "$dir" || exit 6; tmp="$dir/.upload.%s"; cat > "$tmp" || exit 7; chmod 700 "$tmp" || exit 8; mv -f "$tmp" %s`,
		shellQuote(dir), suffix, shellQuote(finalPath))
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return err
	}
	var stderr limitedBuffer
	session.Stderr = &stderr
	session.Stdout = &stderr
	done := make(chan error, 1)
	if err := session.Start(command); err != nil {
		_ = session.Close()
		return fmt.Errorf("start upload: %w", err)
	}
	go func() {
		_, writeErr := io.Copy(stdin, bytes.NewReader(data))
		closeErr := stdin.Close()
		if writeErr != nil {
			done <- writeErr
			return
		}
		if closeErr != nil {
			done <- closeErr
			return
		}
		done <- session.Wait()
	}()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return ctx.Err()
	case runErr := <-done:
		_ = session.Close()
		if runErr != nil {
			detail := stderr.String()
			if detail != "" {
				return fmt.Errorf("upload probe: %w: %s", runErr, detail)
			}
			return fmt.Errorf("upload probe: %w", runErr)
		}
		return nil
	}
}

func tryStartAgent(ctx context.Context, transport *sshClient, path string, expectedHash string, interval time.Duration, logger *slog.Logger) (*Client, error) {
	stream, err := startStream(transport.client, shellQuote(path)+" -agent")
	if err != nil {
		return nil, err
	}
	conn := protocol.NewConn(stream, stream)
	timeout := 3 * time.Second
	helloCh := make(chan struct {
		message protocol.Message
		err     error
	}, 1)
	go func() {
		message, readErr := conn.Read()
		helloCh <- struct {
			message protocol.Message
			err     error
		}{message, readErr}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		_ = stream.Close()
		return nil, ctx.Err()
	case <-timer.C:
		_ = stream.Close()
		return nil, fmt.Errorf("timed out waiting for remote probe handshake")
	case result := <-helloCh:
		if result.err != nil {
			_ = stream.Close()
			detail := stream.stderr.String()
			if detail != "" {
				return nil, fmt.Errorf("remote probe handshake failed: %w: %s", result.err, detail)
			}
			return nil, fmt.Errorf("remote probe handshake failed: %w", result.err)
		}
		message := result.message
		if message.Kind != protocol.KindHello || message.Hello == nil {
			_ = stream.Close()
			return nil, fmt.Errorf("remote probe returned unexpected handshake %q", message.Kind)
		}
		if message.Hello.ProtocolVersion != protocol.Version {
			_ = stream.Close()
			return nil, fmt.Errorf("remote probe protocol version %d does not match %d", message.Hello.ProtocolVersion, protocol.Version)
		}
		if message.Hello.BuildHash != expectedHash {
			_ = stream.Close()
			return nil, fmt.Errorf("remote probe build hash does not match this client")
		}
		if message.Hello.OS != "" && message.Hello.OS != "linux" {
			_ = stream.Close()
			return nil, fmt.Errorf("remote probe runs on unsupported OS %q", message.Hello.OS)
		}
		return newClient(transport, stream, conn, *message.Hello, path, transport.config.DisplayTarget(), interval, logger)
	}
}

func deployAndStartAgent(ctx context.Context, transport *sshClient, config SSHConfig, interval time.Duration, logger *slog.Logger) (*Client, error) {
	client := transport.client
	info, err := detectRemote(ctx, client)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(info.OS, "linux") {
		return nil, fmt.Errorf("remote host runs %s; only Linux is supported", info.OS)
	}
	arch := mapArchitecture(info.Arch)
	if arch == "" {
		return nil, fmt.Errorf("unsupported remote architecture %q", info.Arch)
	}
	data, hash, err := probeassets.Find("linux", arch)
	if err != nil {
		return nil, err
	}
	uid := info.UID
	for _, r := range uid {
		if r < '0' || r > '9' {
			return nil, fmt.Errorf("unexpected remote uid %q", uid)
		}
	}
	if uid == "" {
		return nil, fmt.Errorf("could not determine remote uid")
	}
	temporaryDir := "/tmp/procexp-probe-" + uid
	cacheDir := ""
	if info.Home != "" && strings.HasPrefix(info.Home, "/") {
		cacheDir = strings.TrimRight(info.Home, "/") + "/.cache/procexp/probe"
	}
	fileName := fmt.Sprintf("probe-linux-%s-%s", arch, hash[:16])

	var lastErr error
	tryLocation := func(dir string) (*Client, error) {
		if dir == "" {
			return nil, fmt.Errorf("no remote directory available")
		}
		path := strings.TrimRight(dir, "/") + "/" + fileName
		// Reuse an already uploaded probe only if it identifies itself with
		// this exact build and protocol.
		if agent, reuseErr := tryStartAgent(ctx, transport, path, hash, interval, logger); reuseErr == nil {
			return agent, nil
		}
		if uploadErr := uploadProbe(ctx, client, dir, path, data); uploadErr != nil {
			return nil, uploadErr
		}
		return tryStartAgent(ctx, transport, path, hash, interval, logger)
	}

	agent, err := tryLocation(temporaryDir)
	if err == nil {
		return agent, nil
	}
	lastErr = err
	if cacheDir != "" {
		agent, err = tryLocation(cacheDir)
		if err == nil {
			return agent, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("cannot start remote probe: %w", lastErr)
}

func ensureLogging(logger *slog.Logger) *slog.Logger {
	if logger != nil {
		return logger
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}
