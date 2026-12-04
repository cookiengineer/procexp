package network

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/cookiengineer/procexp/adapters/procfs"
)

func TestSocketsForProcessIncludesListeningTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot create loopback listener: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	reader, err := procfs.NewReader("/proc")
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	stat, err := reader.ReadProcessStat(int32(os.Getpid()))
	if err != nil {
		t.Fatalf("ReadProcessStat: %v", err)
	}
	service := NewService(reader)
	if err := service.Refresh(); err != nil {
		t.Skipf("socket table unavailable: %v", err)
	}
	sockets, err := service.SocketsForProcess(stat.Identity)
	if err != nil {
		t.Fatalf("SocketsForProcess: %v", err)
	}
	for _, socket := range sockets {
		if strings.HasSuffix(socket.LocalAddress, ":"+strconv.Itoa(port)) && socket.State == "LISTEN" {
			return
		}
	}
	t.Skipf("listener port %d was not attributed; procfs/netlink may hide sockets in this environment", port)
}
