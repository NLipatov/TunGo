# TunGo as a Go library

`src/vpn` is the public client embedding API. The existing CLI/TUI and VPN
implementation remain in `src`; the graphical application is maintained in
[Tungo-UI](https://github.com/jsCommander/Tungo-UI).

The dependency direction is `application -> tungo/vpn -> internal VPN code`.
The library has no IPC server, HTTP handlers, profiles database, UI model,
installer, privilege prompt, Android Activity, or Godot dependency.

## Importing

The existing core module name is `tungo`. A consumer imports `tungo/vpn` and
selects its source through a Go module replacement. For local development,
point it at the `src` directory of a TunGo checkout:

```go
require tungo v0.0.0
replace tungo => ../TunGo/src
```

To pin a remote revision, use `go mod edit -replace` with the repository's
`src` module path and a Go module version or pseudo-version, as in
[Tungo-UI's go.mod](https://github.com/jsCommander/Tungo-UI/blob/main/go.mod).

## Configuration and session

```go
configuration, err := vpn.Decode(configurationJSON)
if err != nil {
    return err
}
session, err := vpn.New(configuration, vpn.Options{})
if err != nil {
    return err
}
if err := session.Start(ctx); err != nil {
    return err
}
// Read session.Snapshot() or session.PollEvent().
session.Stop()
return session.Wait(context.Background())
```

`Decode` uses the existing TunGo configuration format, defaults and validation.
It supports the core's TCP, UDP, WS and WSS transports. The configuration
contains private keys. Do not log it or include it in state events. Public
configuration aliases expose the existing format without requiring consumers
to import an `internal` package.

`New` takes a normalized private copy of the configuration. It does not store a
named profile or modify the network. A session is one-shot. The core handles
reconnection within that session; after completion, create another session.

`Start` returns when the session is accepted, not when it is connected.
`Run(ctx)` is the blocking equivalent of `Start` followed by `Wait`.

## State and diagnostics

Snapshots contain `state`, tunnel addresses, traffic statistics, elapsed time
and a safe terminal failure code/message. They contain no application profile
ID, user-facing name, private keys or full configuration.

States are `idle`, `connecting`, `connected`, `reconnecting`, `stopping`,
`stopped` and `error`. Snapshots are sampled every 250 ms, not an exhaustive
transition history. `PollEvent` is nonblocking and coalesces unread snapshots
to the latest one. The final snapshot remains readable after `Wait`.

`Statistics` exposes byte totals and rates. A custom `Options.LogHandler`
receives native Go log records. These are not a sanitized UI journal:
the application must filter sensitive attributes before exporting them.
`Wait` preserves the underlying Go error, including connection-stage errors;
do not blindly serialize its text to another process.

## Stop, cleanup and ownership

`Stop` and cancellation of the context request shutdown. Only completion of
`Wait` confirms that the core returned and attempted network cleanup.
`ErrCleanupFailed` means cleanup failed, not successful disconnection.
Applications must handle that failure before starting another VPN.

`Wait` may have its own timeout. That timeout does not stop or destroy the
session and does not permit releasing platform hooks. Keep the session alive
and wait again. `Wait` before a successful `Start` returns `ErrNotStarted`.

The current core has process-scoped statistics, socket protection and logging.
The public library explicitly allows one running embedded session per process;
another `Start` returns `ErrBusy`. Do not mix it with an independently running
internal client or mutate those global facilities while a session is active.

## Platform integration

Desktop callers must arrange suitable privileges themselves. The library does
not launch an elevated tunnel process or choose a process manager.

`Options.TunFactory` lets a host provide an unopened `TunManager`. The factory
prepares an adapter and runs again on reconnection. `Open(serverAddr)` creates
or opens the TUN after the server connection is established. `Close` releases
owned resources and finishes platform cleanup before reporting success, including
after a failed `Open`. The caller transfers the manager to the session and must
not close it concurrently.

Android hosts create the TUN through `VpnService` and provide
`Options.ProtectSocket`. Protection happens before transport sockets connect.
Callbacks may run on Go worker threads and must remain valid until `Wait`
finishes. Android permissions, foreground lifetime, app-routing choices and
notifications belong to the host application.

## Other languages and protocols

A Go application calls this API directly. An application can expose its own
WebSocket, HTTP or other IPC protocol without adding it to TunGo.

A C ABI can also be implemented as an adapter to this package when a native
consumer needs it. No C application API, compatibility layer, or Godot binding
is part of this public package.
