# FreeBSD

Install pig on FreeBSD.

## Prerequisites

- Root privileges. Creating the tunnel interface needs them. 
- FreeBSD does **not** ship `sudo` by default; use a root login or `su` (install `sudo` from packages only if you want it).

## Download a release

1. Open the [latest release](https://github.com/riraccuia/pig/releases) page.
2. Download the freebsd archive for amd64 (`freebsd-amd64`). Arm64 has not been tested, so there is no release binary yet.
3. Extract the binary and make it executable. Then move it somewhere on your `PATH` if you want.

As root:

```bash
chmod +x ./pig
mv ./pig /usr/local/bin/pig
```

## Build from source

You need:

1. [Git](https://git-scm.com/) 
2. [Go](https://go.dev/dl/) 1.27 or later
3. Make

```bash
git clone https://github.com/riraccuia/pig
cd pig
gmake pig
```

The binary is written to `bin/pig`. Building from source on arm64 should work even though no release binary is provided.

## Run

```bash
./pig -h
```

Start tunnels as root (or via `su`).

Next: [Quick start](../getting-started/quick-start.md).
