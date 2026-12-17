![Build](https://github.com/NLipatov/TunGo/actions/workflows/main.yml/badge.svg)
[![codecov](https://codecov.io/gh/NLipatov/TunGo/branch/main/graph/badge.svg)](https://codecov.io/gh/NLipatov/TunGo)
[![License](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg?style=plastic)](./LICENSE)
![Stars](https://img.shields.io/github/stars/nlipatov/tungo.svg)
![Forks](https://img.shields.io/github/forks/NLipatov/TunGo.svg)
![Issues](https://img.shields.io/github/issues/NLipatov/TunGo.svg)

# TunGo

<p align="center">
  <img alt="TunGo running on a retro CRT terminal" src="docs/TunGo/static/img/tungo-crt.svg" width="100%"/>
</p>

**TunGo** is a lightweight VPN designed for modern needs: **fast**, **secure**, and **open-source**.

<p align="center">
  <a href="https://tungo.ethacore.com/docs/QuickStart"><strong>Install and configure</strong></a>
  ·
  <a href="https://github.com/NLipatov/TunGo/releases/latest">Download binaries</a>
  ·
  <a href="https://tungo.ethacore.com">Documentation</a>
</p>

## Features

- **Post-quantum handshake**: ML-KEM-1024 key exchange (FIPS 203) and a preshared key per client
- UDP, TCP and WebSocket transports
- **0 allocs/packet** on the dataplane hot path
- Interactive TUI for Linux, macOS and Windows

## Embedding and graphical application

`src/` contains the VPN implementation and existing CLI/TUI.
[`src/vpn/`](src/vpn/) is the public Go client API for embedding TunGo:
configuration, session lifecycle, state, statistics and platform hooks.
See the [library contract](docs/VPN_LIBRARY.md).

The graphical application is developed separately in
[Tungo-UI](https://github.com/jsCommander/Tungo-UI).
