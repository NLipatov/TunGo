# Local API for application clients

The UI connects to a Go backend over a local byte stream. It sends commands and
receives replies and complete state snapshots. VPN packets stay in the Go client.

## Processes and entry points

- `src/internal/app/`: profiles, connection lifecycle, statistics, logs and Android
  app-routing settings. `Session` supplies the platform network implementation.
- `src/internal/localapi/`: MessagePack frames, command handling and state events.
- `src/cmd/ui-backend/`: desktop backend, running as the current user.
- `src/cmd/desktop-worker/`: elevated network process, without a profile-store API.
- `src/cmd/android-library/`: Go/JNI backend hosted by an Android `VpnService`.

Build the desktop executables from `src/`:

```sh
go build -o tungo-backend ./cmd/ui-backend
go build -o tungo-worker ./cmd/desktop-worker
```

Start `tungo-backend --runtime <absolute-private-directory> --worker <absolute-worker-path>`.
It takes a singleton lock before opening the store and publishes `runtime.json`
with `api_version` and `endpoint`. Connect to the endpoint and complete `Hello`;
the manifest alone does not establish that a backend is alive.

Desktop profile files are under the user's configuration directory,
`TunGo/profiles`. Unix directories are `0700`, files `0600`; Windows uses a
private directory DACL. Profiles contain private keys and are not encrypted
separately. Do not copy their contents into UI settings or logs.

For automated clients, `--test-profile --profiles <isolated-directory>` selects a
separate store and rejects real `Connect` and `ApplyRouting` operations.
`--test-app-routing` additionally exposes routing with a fixture platform.

The UI never runs elevated. Connect starts the worker through macOS authorization,
Linux polkit or Windows UAC. The worker channel is separate from the UI API: it
uses JSON and verifies the peer's OS credentials before accepting a configuration.
Linux requires a root-owned, non-group/world-writable worker and a polkit agent.
Windows requires Wintun at runtime. Installing those dependencies is not an API operation.

## Wire format

Unix platforms use a Unix-domain stream socket. Windows uses a local named pipe
restricted to the current user. The API has no TCP listener.

Each frame is a 16-byte big-endian header followed by one MessagePack object.
Map keys use the `json` field names of the Go structs.

| Offset | Size | Meaning |
|---|---|---|
| 0 | 4 | Payload length, 1 byte to 4 MiB |
| 4 | 1 | Kind: request `1`, response `2`, event `3` |
| 5 | 1 | Opcode |
| 6 | 1 | Status: OK `0`, Accepted `1`, Failed `2` |
| 7 | 1 | Reserved, must be zero |
| 8 | 8 | Request ID |

Requests have status zero and IDs from `1` to `2^63-1`. Responses repeat the
request's ID and opcode. Events have ID and status zero. Reads must handle
fragmented headers/payloads and multiple frames arriving together.

## Commands

The first request is `Hello`, body `{"api_version": 1}`.

| Opcode | Command | Request body |
|---|---|---|
| 0 | Hello | `api_version` |
| 1 | GetView | empty map |
| 2 | ImportProfile | `content`: JSON string; optional `name` |
| 3 | DeleteProfile | `profile_id` |
| 4 | Connect | `profile_id` |
| 5 | Disconnect | empty map |
| 6 | ClearLogs | empty map |
| 7 | Shutdown | empty map |
| 8 | SetRouting | `routing`; optional `reset_routing` |
| 9 | ApplyRouting | empty map |

Import accepts WSS profiles up to 1 MiB and validates the client key pair. A
successful import returns `profile_id`. The full configuration is never returned
by the view API. Failed commands return `{"code": "...", "message": "..."}`.

`Hello`, `GetView` and successful `SetRouting` return:

```json
{
  "api_version": 1,
  "instance_id": "backend-instance-id",
  "revision": 1,
  "view": {
    "version": "0.3.0",
    "profiles": [],
    "snapshot": {
      "state": "disconnected",
      "session_id": "",
      "active_profile_id": "",
      "tunnel_addresses": [],
      "stats": {
        "rx_bytes": 0,
        "tx_bytes": 0,
        "rx_bytes_per_second": 0,
        "tx_bytes_per_second": 0,
        "elapsed_seconds": 0
      },
      "last_error": null
    },
    "logs": [],
    "routing": {}
  }
}
```

This example shows field names, not JSON framing. The actual `routing` object is
`app.RoutingView`, including `supported`, `settings`, `preset`, `applied_revision`,
`pending` and `error`. Desktop reports routing as unsupported.

After Hello, the server sends `ViewChanged` events (opcode `128`) with the same
envelope. A client should have one reader dispatch replies by ID and apply newer
snapshots by `(instance_id, revision)`. A new instance resets revision tracking.

`Accepted` for Connect/Disconnect is not confirmation of the resulting state.
Wait for `connected` or `disconnected` in a snapshot. Other states are
`connecting`, `reconnecting`, `disconnecting` and `error`.

## Reconnection, shutdown and backpressure

Closing the UI's stream leaves the network session running. Reattach with Hello,
without repeating Connect. If a stream breaks before a modifying command's reply,
its result is unknown: fetch a new view rather than replaying the command.

Shutdown waits for network cleanup. A cleanup failure rejects Shutdown and blocks
another Connect. Lost worker communication also means unconfirmed cleanup, not
successful disconnection. Killing a worker cannot guarantee DNS recovery.

There are at most 32 pending requests per client and 64 attached clients.
Replies are queued separately from snapshots. Unsent snapshots may be replaced
by a newer complete view; replies are not silently dropped. A blocked writer is
disconnected after five seconds.

## Android host and routing

Build `cmd/android-library` as a C shared library with an Android NDK toolchain.
The host `io.tungo.vpn.TunGoVpnService` supplies `openTun(String): Int`,
`protectSocket(Int): Boolean`, `setActive(Boolean)` and `setState(String)`.
Native start receives an app-private backend directory. JNI provides start,
disconnect and stop. No UI engine is required by these Go/JNI sources.

`openTun` receives JSON containing MTU, addresses, DNS, routes and excluded package
IDs. It returns an owned TUN descriptor; negative values report failure (`-2` for
VPN permission, `-3` for invalid configuration). The host must exclude itself
from VPN routing so system name resolution can use the underlying network.

Routing updates contain the current revision, `ru_preset`, `bypass_packages` and
`vpn_packages`. Stale revisions are rejected. The effective exclusions are the
enabled preset plus bypass choices minus explicit VPN choices.
Changed exclusions restart an active session only after confirmed cleanup.
Saving settings never starts a disconnected VPN.

For new Android settings, the bundled Russian-app preset is enabled. Its exact
package IDs are in `src/internal/app/routing_preset.json`; toggling it does not
delete personal choices. Sources: [RuStore selections](https://www.rustore.ru/prostore/top20-besplatnyh-prilozhenij-dlya-android)
and [russia-apps-list](https://github.com/sh1shd/russia-apps-list/blob/af745b8728d9c892f3a28aaaae0d00d9c91073f6/data/apps.json).
Bypassing applies to an application's entire traffic, not only its own services.

The installed-app catalogue belongs to the Android host, not this IPC API. Do
not log or export it. Backend logs are limited to 500 records; exported core logs
allow known messages and error categories, not arbitrary attributes or error text.
