# procfs sources

| Feature | File(s) |
|---|---|
| Process enumeration | `/proc/<pid>` |
| Identity, state, CPU ticks | `/proc/<pid>/stat` |
| Memory, threads, capabilities | `/proc/<pid>/status` |
| RSS/VSZ fast path | `/proc/<pid>/statm` |
| Disk I/O | `/proc/<pid>/io` |
| Command line | `/proc/<pid>/cmdline` |
| Executable, cwd, root | `/proc/<pid>/exe`, `cwd`, `root` |
| Open files | `/proc/<pid>/fd`, `fdinfo/<fd>` |
| Memory maps | `/proc/<pid>/maps`, `smaps`, `smaps_rollup` |
| Environment | `/proc/<pid>/environ` |
| Threads | `/proc/<pid>/task/*/stat`, `status` |
| Security | `/proc/<pid>/status`, `attr/current`, `ns/*`, `cgroup`, `limits` |
| System CPU | `/proc/stat`, `/proc/loadavg` |
| System memory | `/proc/meminfo` |
| Pressure | `/proc/pressure/*` |
| System disk | `/proc/diskstats` |
| System network | `/proc/net/dev` |
| Socket list | `/proc/net/tcp*`, `/proc/net/udp*` |
| TCP byte counters | netlink `SOCK_DIAG` + `INET_DIAG_INFO` |
| ELF metadata | `debug/elf` on mapped executable/library paths |

Clock ticks come from `AT_CLKTCK` in `/proc/self/auxv`. Page size comes from the
OS. Process start time is `btime + starttime / clockTicks`.
