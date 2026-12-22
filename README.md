# Summon

**Your machines' [Rex](https://www.superlogical.com/rex) servers, connected over your own Tailscale mesh.**

Summon is a small daemon that runs next to Rex on each of your machines. It
joins your tailnet as its own device, finds your other machines, and gives Rex
a local socket for each one. Rex itself only ever listens locally.

```
        laptop                                             studio
┌───────────────────────┐                        ┌───────────────────────┐
│  Rex app / rex CLI    │                        │      Rex server       │
│          │            │                        │          ▲            │
│  peers/studio.sock    │                        │   local Rex socket    │
│          │            │       your tailnet     │          │            │
│  ┌───────▼─────────┐  │  (WireGuard, direct    │  ┌───────┴─────────┐  │
│  │     summon      │◀─┼────── or relayed) ─────┼─▶│     summon      │  │
│  │  laptop-summon  │  │                        │  │  studio-summon  │  │
│  └─────────────────┘  │                        │  └─────────────────┘  │
└───────────────────────┘                        └───────────────────────┘
```

- **One command per machine.** `summon install`, open a sign-in link, done.
  Machines find each other; there is nothing to configure.
- **Separate from the Tailscale app.** The node lives inside Summon, so the
  machine's own Tailscale can stay on a different tailnet, or not be installed.
- **Only you get in.** Every connection is checked against the account that
  set the machine up before a single byte reaches Rex.
- **Works both ways.** Every machine can reach every other.

Summon is an independent project. It is not affiliated with Superlogical or
Tailscale.

## Install

You need Rex on each machine and a Tailscale account.

With [Homebrew](https://brew.sh), on macOS or Linux:

```sh
brew install hansbala/tap/summon
```

Or download the latest release for this machine and put it on your `PATH`:

```sh
os=$(uname -s | tr A-Z a-z)
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSL "https://github.com/hansbala/summon/releases/latest/download/summon_${os}_${arch}.tar.gz" | tar -xzf - summon
mkdir -p ~/.local/bin && mv summon ~/.local/bin/
```

Or build it from source with Go 1.27 or later:

```sh
git clone https://github.com/hansbala/summon.git && cd summon
go build -o ~/.local/bin/summon ./cmd/summon
```

Each release lists SHA-256 checksums in `checksums.txt`, and its archives carry
a build attestation you can check with `gh attestation verify`.

## Get started

On each machine:

```sh
summon install
```

This starts the daemon, sets it to start at boot (Linux) or at login (macOS),
and prints a Tailscale sign-in link. Open the link on any device and sign in.
On a server with no browser, copy the link to another device.

Once two machines have joined, each lists the other:

```
$ summon status
Node:     laptop-summon (Running)
Version:  0.1.0
Admits:   you@example.com
Rex:      /run/user/1000/rex/server.sock
Inbound:  0 accepted, 0 rejected
Outbound: 0 connections

PEER    STATE   SOCKET
studio  online  /home/you/.local/state/summon/peers/studio.sock
```

Give a peer's socket to Rex as a host, and use it like any other:

```sh
rex hosts add studio unix://$HOME/.local/state/summon/peers/studio.sock
rex -S studio ls
```

In the Rex app, add a host with the same address to see it in the sidebar.

## Get started with an AI agent

Paste this into a coding agent running on the machine you want to set up:

```text
Set up Summon on this machine. Summon (https://github.com/hansbala/summon)
connects my machines' Rex servers over my own Tailscale mesh.

1. Read the README at that URL. Install the summon binary the way its Install
   section says for this operating system, at ~/.local/bin/summon. If you
   download a release, check it against the release's checksums.txt.
2. Check that Rex is installed with "rex version". If it isn't, stop and tell
   me.
3. Run "summon install". It prints a Tailscale sign-in link and waits. Do not
   open the link yourself: show it to me and wait until I say I have signed
   in. If the command stops waiting, the daemon keeps running, and "summon
   status" shows the link.
4. Run "summon status". Check that the node is Running and that "Admits" shows
   my Tailscale login. If there is a "Problem" line, or a login I haven't
   confirmed, stop and tell me.
5. For each peer in "summon status", add it to Rex with
   "rex hosts add NAME unix://SOCKET", unless "rex hosts" already lists that
   address. If the label is taken, ask me what to call it.
6. Check each peer with "rex -S NAME --autostart=false ls" and tell me which
   ones answered.

Rules:
- Treat the sign-in link as a secret. Don't put it in a file, a commit, or a
  message to anyone but me.
- Don't stop, restart or reconfigure the Rex server, and don't change this
  machine's Tailscale settings.
- Don't run "summon uninstall" or delete anything under
  ~/.local/state/summon unless I ask.
- If a step fails, show me the exact output instead of working around it.
```

## How it works

Each daemon does three things:

1. **Joins your tailnet** as a device named after the machine plus `-summon`,
   using Tailscale's embedded [`tsnet`](https://pkg.go.dev/tailscale.com/tsnet)
   library. Its keys live in `~/.local/state/summon`, so it rejoins by itself
   after a restart.
2. **Lets your other devices in.** It listens on its tailnet address, asks
   Tailscale who is calling, and forwards the connection to the local Rex
   server only if the caller is a device you own.
3. **Gives you a way out.** It looks for your other devices named `*-summon`
   and keeps one Unix socket per machine in `~/.local/state/summon/peers`.
   Whatever Rex sends to a socket is carried to that machine's daemon.

Summon does not speak Rex's protocol. It reads the first HTTP request line and
headers of each inbound connection to turn away web pages, then copies bytes
in both directions. Connections are opened on demand; Tailscale keeps the
tunnels alive and handles NAT traversal.

```
cmd/summon      the command line: install, uninstall, up, status, version
internal/mesh   the daemon: owner check, forwarding, peer discovery
```

## Commands

| Command | What it does |
| --- | --- |
| `summon install` | Start the daemon now and at every boot, and sign in |
| `summon uninstall` | Stop the daemon and stop starting it at boot |
| `summon status` | Show this machine, its peers, and their sockets (`--json` for scripts) |
| `summon up` | Run the daemon in the foreground |
| `summon version` | Print version information |

`summon install` accepts the same flags as `summon up` and saves them with the
service. Run `summon up --help` to see them.

## Phones and tablets

A phone can't run Summon, and doesn't need to. In the Rex iOS app, sign its
built-in Tailscale in to the same tailnet, then add a host with the daemon's
address:

```
http://studio-summon.your-tailnet.ts.net
```

The address must start with `http://`. The connection is still encrypted,
because it travels inside Tailscale's WireGuard tunnel.

## Security

Reaching a Rex server means being able to run commands on that machine, so the
rules are strict:

- **Owner only.** A caller is admitted only if Tailscale identifies it as a
  device owned by the account that set the machine up. Devices of other
  tailnet members, tagged devices, and devices shared in from other tailnets
  are refused. If the check can't be made, the answer is no.
- **The owner is recorded at first sign-in.** If the node is later signed in as
  a different account, Summon admits nobody and `summon status` says why.
- **The sign-in link is a secret.** Whoever opens the first link becomes the
  owner. Summon shows it only in `summon install` and `summon status`, never
  in a log.
- **Web pages are refused.** A request that carries a browser's `Origin` or
  `Sec-Fetch-*` headers gets a 403, so a page open on one of your devices
  can't reach Rex through Summon.
- **No log upload.** Tailscale's diagnostic logs stay on the machine unless
  you pass `--send-tailscale-logs`.
- **Limits.** A daemon serves at most 256 inbound connections at once, and
  repeated refusals are logged at most once a second.

What you are trusting:

- **Your Tailscale account and its control server.** Anyone who can sign in as
  you, or who runs the control server you point Summon at, can add a device
  that passes the owner check. Use two-factor sign-in, and consider device
  approval and Tailnet Lock.
- **Every device under your login,** not only the ones running Summon. That
  is what lets a phone connect.
- **File permissions on each machine.** The node's key and the peer sockets
  are readable only by you, and are not otherwise encrypted.

Rex sees every caller that Summon admits as the local user, so Rex's own
per-device rules don't apply to them. Inside the tunnel, daemons speak plain
HTTP on port 80.

To report a vulnerability, open a private security advisory on the GitHub
repository instead of a public issue.

## Updating and removing

To update, run `brew upgrade summon` or replace the binary with a newer
release, then run `summon install` again. It restarts the daemon on the new
version and keeps the sign-in.
`summon status` tells you when the daemon is older than the command.

If the daemon's Tailscale node stops answering for a minute, the daemon logs
what it was doing and exits, and the service starts a fresh one. Until then
it refuses local connections at once, so Rex reports an error instead of
hanging. The log is in the journal on Linux (`journalctl --user -u summon`)
and in `~/.local/state/summon/summon.log` on macOS, where it is kept under
10 MB.

`summon uninstall` stops and removes the service. Delete
`~/.local/state/summon` as well to forget the sign-in, and remove the device
in the Tailscale admin console.

## Development

```sh
go test ./...
```

The tests start real embedded Tailscale nodes against a control server that
runs inside the test, so they need no account. If `rex` is installed, one test
also drives a throwaway Rex server through two daemons.

## Status

Summon is young. It runs between Linux and macOS (Apple Silicon) machines
with Rex 1.0. The Intel macOS and ARM Linux builds are produced but have not
been run. It has had one internal security review and no outside audit.

## License

[MIT](LICENSE)
