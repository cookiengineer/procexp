# Architecture

```text
              +-------------------+
              |   ui/mainwindow   |
              |   ui/processdetails
              +---------+---------+
                        |
                 models.Snapshot / ProcessDetails
                        |
              +---------+---------+
              |  services/monitor |
              |  services/details |
              |  services/network |
              |  services/filehistory
              +----+----+----+----+
                   |    |    |
        +----------+    |    +-----------+
        |               |                |
  adapters/procfs  adapters/elf   adapters/netlink
        |               |                |
      /proc          ELF files       SOCK_DIAG
```

The monitor samples procfs, derives CPU/disk/network rates from counter deltas,
keeps bounded histories, and publishes an immutable snapshot. The UI reads the
latest snapshot from the GTK main loop. Details are loaded lazily for the
selected process and never become part of the global sample loop.

Process identity is `(PID, starttime)`. PID reuse therefore cannot corrupt
history, selection, or actions.

Remote mode adds `adapters`-style packages under `services/remote`:

```text
ui -> services/source interfaces
       +-- local: monitor, details, actions -> procfs
       +-- remote: services/remote client
             -> SSH exec channel -> /tmp/procexp-probe-<uid>/probe-*-<hash> -agent
                  -> services/remote/agent -> monitor/details/actions -> remote /proc
```

`services/remote/protocol` defines length-prefixed gob frames. The agent
reports its build hash and protocol version in `Hello`; the client uploads its
embedded probe only if executing the existing path does not produce a matching
handshake. Histories are rebuilt on the client from streamed snapshots via
`services/history`. Detail requests and process actions are multiplexed with
request IDs over the same stdio channel; the agent re-verifies process start
time before signalling.

The GTK bridge is intentionally small. `bindings/gtk4/table.go` and
`bindings/gtk4/charts.go` add a virtualized table and Cairo chart widgets on top
of the existing widget wrappers. All GTK calls happen on the GTK main thread;
sampling runs in background goroutines.

## Permission model

Every process has an `AccessLevel`. A failed field read is retained as a reason
string and shown as restricted. The application never substitutes zero for an
unavailable counter. On Linux, `/proc/<pid>/io`, `environ`, `fd`, `maps`, and
`smaps` are normally limited to the process owner (or root).
