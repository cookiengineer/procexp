package procfs

import (
	"strings"
	"testing"
)

func TestParseProcessStatHandlesParenthesesInName(t *testing.T) {
	fields := []string{
		"1", "(worker (pool))", "S", "10", "1", "1", "0", "-1", "2097152",
		"0", "0", "0", "0", "100", "50", "0", "0", "20", "0", "24",
		"0", "1000", "123456", "42", "0", "0", "0", "0", "0", "0", "0",
		"0", "0", "0", "0", "0", "0", "0", "3", "0", "0", "0", "0", "0",
	}
	stat, err := parseProcessStat(1, strings.Join(fields, " "))
	if err != nil {
		t.Fatalf("parseProcessStat: %v", err)
	}
	if stat.Name != "worker (pool)" {
		t.Fatalf("name = %q", stat.Name)
	}
	if stat.Identity.PID != 1 || stat.Identity.StartTimeTicks != 1000 {
		t.Fatalf("identity = %+v", stat.Identity)
	}
	if stat.UserTicks != 100 || stat.SystemTicks != 50 {
		t.Fatalf("ticks = %d/%d", stat.UserTicks, stat.SystemTicks)
	}
	if !stat.IsKernelThread {
		t.Fatal("PF_KTHREAD was not detected")
	}
	if stat.VirtualBytes != 123456 || stat.ResidentPages != 42 {
		t.Fatalf("memory = %d/%d", stat.VirtualBytes, stat.ResidentPages)
	}
}

func TestParseProcessStatus(t *testing.T) {
	text := `Name:	demo
State:	S (sleeping)
Threads:	3
FDSize:	64
Uid:	1000	1001	1002	1003
Gid:	2000	2001	2002	2003
Groups:	2000 2001
CapEff:	0000000000000001
CapBnd:	000001ffffffffff
NoNewPrivs:	1
Seccomp:	2
Seccomp_filters:	1
TracerPid:	0
VmSize:	1024 kB
VmRSS:	512 kB
RssAnon:	128 kB
RssFile:	256 kB
RssShmem:	64 kB
VmSwap:	32 kB
`
	status, err := parseProcessStatus(text, 4096)
	if err != nil {
		t.Fatalf("parseProcessStatus: %v", err)
	}
	if status.UserID != 1000 || status.EffectiveUserID != 1001 || status.FilesystemUserID != 1003 {
		t.Fatalf("uids = %+v", status)
	}
	if status.CapabilityEffective != 1 {
		t.Fatalf("cap eff = %x", status.CapabilityEffective)
	}
	if !status.NoNewPrivileges || status.SeccompFilters != 1 {
		t.Fatalf("security flags = %+v", status)
	}
	if status.Memory.VirtualBytes != 1024*1024 || status.Memory.ResidentBytes != 512*1024 {
		t.Fatalf("memory = %+v", status.Memory)
	}
	if status.Memory.AnonymousBytes != 128*1024 || status.Memory.FileBackedBytes != 256*1024 {
		t.Fatalf("rss composition = %+v", status.Memory)
	}
}

func TestParseMaps(t *testing.T) {
	text := "00400000-00452000 r-xp 00000000 08:02 1234 /usr/bin/demo (deleted)\n" +
		"7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]\n"
	regions, err := parseMaps(text)
	if err != nil {
		t.Fatalf("parseMaps: %v", err)
	}
	if len(regions) != 2 {
		t.Fatalf("regions = %d", len(regions))
	}
	if !regions[0].Deleted || regions[0].Path != "/usr/bin/demo" {
		t.Fatalf("first region = %+v", regions[0])
	}
	if regions[1].Path != "[stack]" {
		t.Fatalf("second region = %+v", regions[1])
	}
}

func TestParseSmaps(t *testing.T) {
	text := `00400000-00401000 r-xp 00000000 08:02 1234 /usr/bin/demo
Size:                  4 kB
Rss:                   4 kB
Pss:                   2 kB
Shared_Clean:          1 kB
Private_Dirty:         1 kB
Anonymous:             1 kB
Swap:                  0 kB
`
	mappings, err := parseSmaps(text, 1024)
	if err != nil {
		t.Fatalf("parseSmaps: %v", err)
	}
	if len(mappings) != 1 {
		t.Fatalf("mappings = %d", len(mappings))
	}
	mapping := mappings[0]
	if mapping.PSSBytes != 2048 || mapping.ResidentBytes != 4096 {
		t.Fatalf("mapping = %+v", mapping)
	}
	if mapping.Path != "/usr/bin/demo" {
		t.Fatalf("path = %q", mapping.Path)
	}
}

func TestParseSocketTable(t *testing.T) {
	text := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
`
	records := parseSocketTable(text, "tcp")
	if len(records) != 1 {
		t.Fatalf("records = %d", len(records))
	}
	record := records[0]
	if record.LocalAddress != "127.0.0.1:8080" {
		t.Fatalf("local = %q", record.LocalAddress)
	}
	if record.State != "LISTEN" || record.Inode != 12345 || record.UserID != 1000 {
		t.Fatalf("record = %+v", record)
	}
}

func TestParseNetworkCounters(t *testing.T) {
	text := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
`
	interfaces := parseNetworkCounters(text)
	if len(interfaces) != 1 {
		t.Fatalf("interfaces = %d", len(interfaces))
	}
	if interfaces[0].Name != "lo" || interfaces[0].ReceiveBytes != 1000 || interfaces[0].SendBytes != 2000 {
		t.Fatalf("interface = %+v", interfaces[0])
	}
}

func TestParseEnvironment(t *testing.T) {
	entries := parseEnvironment("A=1\x00B=two=three\x00INVALID\x00")
	if len(entries) != 3 {
		t.Fatalf("entries = %d", len(entries))
	}
	if entries[0].Name != "A" || entries[0].Value != "1" {
		t.Fatalf("first = %+v", entries[0])
	}
	if entries[1].Name != "B" || entries[1].Value != "two=three" {
		t.Fatalf("second = %+v", entries[1])
	}
	if entries[2].Raw != "INVALID" {
		t.Fatalf("third = %+v", entries[2])
	}
}
