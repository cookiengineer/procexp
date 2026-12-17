# procexp

A pentester's dead-simple Linux process explorer built with Go
and GTK4. It reads `/proc` and its values directly and does not
use external commands.

## Screenshots

![overview](./docs/screenshot-overview.png)

![process details](./docs/screenshot-process-details.png)

![process memory](./docs/screenshot-process-memory.png)

![process performance](./docs/screenshot-process-performance.png)

## Features

- Live process table in the main dialog.
- System summary graphs for CPU, memory, disk I/O, and network.
- Per-process details window with tabs:
  - Summary and process identity
  - Performance history
  - Memory composition and memory-map histogram
  - Threads
  - Open Files, including recently closed file descriptors
  - Shared Libraries, including declared `DT_NEEDED` dependencies
  - Environment, with suspicious-variable warnings and secret masking
  - Network sockets
  - Security attributes: capabilities, seccomp, namespaces, cgroups, LSM label
- Process actions from the details window: suspend, resume, and kill, with
  start-time verification to avoid signalling a reused PID.
- Runs without root. Fields that require privileges are shown as restricted.

## Remote hosts over SSH

`procexp` can inspect another Linux machine over SSH:

```sh
./build/procexp --ssh user@host;
./build/procexp --ssh user@host:2222 --identity ~/.ssh/id_ed25519;
```

Authentication uses ssh-agent and the usual `~/.ssh/id_*` keys first, then
prompts for a key passphrase or password if needed. Unknown host keys are
shown with their SHA-256 fingerprint and must be confirmed (changed host keys
are always rejected).

A statically linked `procexp-probe` binary for the remote architecture is
embedded in the client and uploaded to `/tmp/procexp-probe-<uid>/` only when
that exact build is not already present. The directory is private to the
remote user and files in `/tmp` disappear on reboot; the probe is reused while
it remains. If `/tmp` is mounted `noexec`, `procexp` falls back to
`~/.cache/procexp/probe`.

The probe reuses the same procfs, socket, details, and action code as local
mode. It runs with the SSH user's permissions, so restricted fields follow the
same rules as a local non-root session. Close the window to terminate the
probe process and the SSH connection.

`make probes` builds and embeds the probe binaries; `make build` does this
automatically.

## Requirements

- Linux with `/proc` mount
- Go 1.27 or later
- GTK4 development headers
- `pkg-config`

Arch Linux:

```sh
sudo pacman -S --needed base-devel go gtk4 pkgconf;
```

Debian/Ubuntu:

```sh
sudo apt install build-essential golang-go libgtk-4-dev pkg-config;
```

## Building

```sh
cd /path/to/procexp;

make build;

# Look ma, no sudo!
./build/procexp;
```

You can also change the sampling interval:

```sh
./build/procexp -interval 2s;
```

## Non-root Limitations

On a normal unprivileged Linux account, other users' processes expose basic
statistics but not their environment, fd table, memory maps, or process I/O.
The application marks those fields as restricted.

Per-process network attribution is best-effort. It uses socket inodes from
`/proc/<pid>/fd` and TCP byte counters from `SOCK_DIAG`. UDP and UNIX sockets
generally have no cumulative byte counters.

Short-lived file opens can be missed because procfs is sampled rather than
traced. File history is sampled in the background and at a faster cadence while
a details window is open.

## Testing

```sh
make test
make test-race
make vet
make fmt
```

The UI requires a display. For a headless smoke test, use Xvfb:

```sh
xvfb-run -a timeout 5s ./build/procexp;
```

## License

This project is released under the MIT license.
See [LICENSE.txt](./LICENSE.txt) for details.
