# Nabto Edge Tunnel CLI
Tunnelling client application for Nabto Edge

## Building

```
mkdir _build
cd _build
cmake -DCMAKE_INSTALL_PREFIX=../_install ..
cmake --build . --config Release --target install
../_install/edge_tunnel_client --help
```

Note: The client libraries checked in under `lib/` do not have UDP tunnels
yet, so the build above fails when linking. See
[UDP Tunnels (experimental)](#udp-tunnels-experimental) for how to build
with another client library.

The Nabto Client Edge Tunnel is now ready to pair with a TCP Tunnel
Device. For a step-by-step guide on how to pair with a device see
our
[TCP Tunnelling Quick Start](https://docs.nabto.com/developer/guides/get-started/tunnels/quickstart.html).


## Nabto Edge Client Libraries

The tunnel client application depends on the Nabto Edge Client
libraries. These consist of some headers and some libraries copied
into this repository from the
[nabto-client-sdk-releases](https://github.com/nabto/nabto-client-sdk-releases)
repo. The directory layout mirrors that release repo:

  * linux x86-64 `lib/linux-x86_64/libnabto_client.so`
  * mac universal `lib/macos-universal/libnabto_client.dylib`
  * windows x86-64 `lib/windows-x86_64/nabto_client.lib` `lib/windows-x86_64/nabto_client.dll`
  * common headers `include/nabto/nabto_client.h` `include/nabto/nabto_client_experimental.h`

The directory the library is taken from can be overridden with the CMake
cache variable `NABTO_CLIENT_LIB_DIR`. The default is the directory
checked in for the platform, listed above. The headers in `include/nabto`
have to match the library.

## UDP Tunnels (experimental)

Nabto Edge UDP tunnels and the `--experimental-udp` option of this client
are experimental: The option, its behavior and the protocol behind it can
change or be removed in a future release without notice.

With `--experimental-udp` the client tunnels UDP instead of TCP. It is used
with a UDP tunnel device, a device application which offers UDP services
through the experimental UDP tunnel feature of the Nabto Edge Embedded SDK.

```
edge_tunnel_client --pair-local --experimental-udp
edge_tunnel_client --experimental-udp --services
edge_tunnel_client --experimental-udp --service <service>:<port>
```

  * `--pair-local --experimental-udp` scans the local network for UDP
    tunnel devices (mDNS subtype `udptunnel`) instead of TCP tunnel devices.
    The other pairing modes are the same with and without
    `--experimental-udp`.
  * `--experimental-udp --services` lists the UDP services of the device.
  * `--experimental-udp --service <service>:<port>` opens a UDP tunnel to the service
    and prints the local UDP endpoint. UDP packets sent to
    `127.0.0.1:<port>` reach the service on the device side and the
    replies come back to the sender. Without `:<port>` an ephemeral port
    is used. The option can be given several times.

Without `--experimental-udp` the client works as before.

The client libraries checked in under `lib/` are older than UDP tunnels
and do not have the UDP tunnel functions, so this version of the client
does not link with them. Build with a Nabto Edge Client library which has
UDP tunnels:

```
mkdir _build
cd _build
cmake -DCMAKE_INSTALL_PREFIX=../_install -DNABTO_CLIENT_LIB_DIR=<directory with the client library> ..
cmake --build . --config Release --target install
../_install/edge_tunnel_client --help
```
