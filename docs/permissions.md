# Permissions

`procexp` is designed to run as an unprivileged user. It does not install a
setuid helper and does not use `sudo`.

On Linux, procfs enforces per-file access checks. The following are normally
available for every process:

- `/proc/<pid>/stat`
- `/proc/<pid>/status`
- `/proc/<pid>/statm`
- `/proc/<pid>/cmdline`

The following are normally available only for processes owned by the current
user (or root, subject to ptrace restrictions):

- `/proc/<pid>/io`
- `/proc/<pid>/environ`
- `/proc/<pid>/fd` and `fdinfo`
- `/proc/<pid>/maps`, `smaps`, `smaps_rollup`
- `/proc/<pid>/attr/current`
- `/proc/<pid>/exe`, `cwd`, `root` in some configurations

Sockets can be listed from `/proc/net/*` for the current network namespace, but
mapping a socket to a process requires reading that process's fd table. Per
socket TCP byte counters come from `SOCK_DIAG`.

The UI marks unavailable fields as restricted and shows the underlying reason.
It never treats an unavailable counter as zero.

If `/proc` is mounted with `hidepid=2`, other users' processes may not be
visible at all. The application then simply shows the processes that procfs
exposes.
