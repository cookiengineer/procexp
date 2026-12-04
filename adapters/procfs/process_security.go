package procfs

import (
	"os"
	"strconv"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

func (r *Reader) ReadSecurityDetails(pid int32, status ProcessStatus) models.SecurityDetails {
	details := models.SecurityDetails{
		RealUserID:            status.UserID,
		EffectiveUserID:       status.EffectiveUserID,
		SavedUserID:           status.SavedUserID,
		FilesystemUserID:      status.FilesystemUserID,
		RealGroupID:           status.GroupID,
		EffectiveGroupID:      status.EffectiveGroupID,
		SavedGroupID:          status.SavedGroupID,
		FilesystemGroupID:     status.FilesystemGroupID,
		Groups:                status.Groups,
		CapabilityInheritable: status.CapabilityInheritable,
		CapabilityPermitted:   status.CapabilityPermitted,
		CapabilityEffective:   status.CapabilityEffective,
		CapabilityBounding:    status.CapabilityBounding,
		CapabilityAmbient:     status.CapabilityAmbient,
		SeccompMode:           status.SeccompMode,
		SeccompFilters:        status.SeccompFilters,
		NoNewPrivileges:       status.NoNewPrivileges,
		TracerPID:             status.TracerPID,
		CoreDumping:           status.CoreDumping,
		Namespaces:            make(map[string]string),
		CPUsAllowed:           status.CPUsAllowed,
		MemsAllowed:           status.MemsAllowed,
		Available:             true,
	}
	details.CapabilityNames = decodeCapabilities(status.CapabilityEffective | status.CapabilityPermitted | status.CapabilityAmbient)
	details.SupplementaryGroups = joinUint32(details.Groups)

	if value, err := r.readProcessFile(pid, "attr/current", maxSmallFileSize); err == nil {
		details.LSMLabel = strings.TrimSpace(string(value))
	}
	if value, err := r.readProcessFile(pid, "loginuid", maxSmallFileSize); err == nil {
		parsed, parseErr := strconv.ParseUint(strings.TrimSpace(string(value)), 10, 32)
		if parseErr == nil {
			details.LoginUID = uint32(parsed)
		}
	}
	if value, err := r.readProcessFile(pid, "oom_score", maxSmallFileSize); err == nil {
		details.OOMScore = int(models.ParseInt(strings.TrimSpace(string(value))))
	}
	if value, err := r.readProcessFile(pid, "oom_score_adj", maxSmallFileSize); err == nil {
		details.OOMScoreAdjust = int(models.ParseInt(strings.TrimSpace(string(value))))
	}
	if value, err := r.readProcessFile(pid, "limits", maxSmallFileSize); err == nil {
		details.Limits = strings.TrimSpace(string(value))
	}
	if value, err := r.readProcessFile(pid, "cgroup", maxSmallFileSize); err == nil {
		details.CgroupPath = parseCgroupPath(string(value))
		details.SystemdUnit = systemdUnitFromCgroup(details.CgroupPath)
	}
	details.Namespaces = r.readNamespaces(pid)
	details.Container = namespacesDiffer(details.Namespaces)
	return details
}

func (r *Reader) readNamespaces(pid int32) map[string]string {
	namespaces := make(map[string]string)
	directory := r.path(strconv.FormatInt(int64(pid), 10), "ns")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return namespaces
	}
	selfNamespaces := make(map[string]string)
	selfDirectory := r.path("self", "ns")
	if selfEntries, selfErr := os.ReadDir(selfDirectory); selfErr == nil {
		for _, entry := range selfEntries {
			target, linkErr := os.Readlink(r.path("self", "ns", entry.Name()))
			if linkErr == nil {
				selfNamespaces[entry.Name()] = target
			}
		}
	}
	for _, entry := range entries {
		target, linkErr := os.Readlink(r.path(strconv.FormatInt(int64(pid), 10), "ns", entry.Name()))
		if linkErr != nil {
			continue
		}
		label := target
		if selfTarget, ok := selfNamespaces[entry.Name()]; ok && selfTarget != target {
			label = target + " (different)"
		}
		namespaces[entry.Name()] = label
	}
	return namespaces
}

func namespacesDiffer(namespaces map[string]string) bool {
	for _, value := range namespaces {
		if strings.HasSuffix(value, "(different)") {
			return true
		}
	}
	return false
}

func parseCgroupPath(text string) string {
	var unified string
	for _, line := range strings.Split(text, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}
		if fields[1] == "" {
			unified = fields[2]
		}
	}
	if unified != "" {
		return unified
	}
	return strings.TrimSpace(text)
}

func systemdUnitFromCgroup(path string) string {
	parts := strings.Split(path, "/")
	for index := len(parts) - 1; index >= 0; index-- {
		part := parts[index]
		if strings.HasSuffix(part, ".service") || strings.HasSuffix(part, ".scope") || strings.HasSuffix(part, ".slice") {
			return part
		}
	}
	return ""
}

func joinUint32(values []uint32) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, strconv.FormatUint(uint64(value), 10))
	}
	return strings.Join(parts, " ")
}

func decodeCapabilities(mask uint64) []string {
	names := []string{
		"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
		"setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
		"ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
		"sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
		"lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
		"wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
	}
	result := make([]string, 0)
	for index, name := range names {
		if mask&(1<<uint(index)) != 0 {
			result = append(result, name)
		}
	}
	return result
}
