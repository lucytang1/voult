# iroh over mDNS with no relay: notes for `voult-sync`

iroh 1.7.0, iroh-mdns-address-lookup 0.6.1, swarm-discovery 0.6.6. Working code:
`src/main.rs`. Measurements: `measure.py` (guests from `scripts/test-lan/lan.py`).
Paths below are relative to `~/.cargo/registry/src/*/`.

## Verdict

Passes on a network where the LAN interface holds the default route: connected
in 0.83-0.96 s (median 0.87 s, 10 runs), nothing sent off the link.

**Fails, with `iroh-mdns-address-lookup` as published, in two setups:**

1. Default route on another interface (Ethernet to the other computer while
   Wi-Fi is the default, a full-tunnel VPN): mDNS goes only to that interface
   and neither side is found.
2. No default route (two computers and a cable, offline access point): not found.

Cause: swarm-discovery joins and sends IPv4 multicast on the default-route
interface unless given a list (`swarm-discovery-0.6.6/src/socket.rs:174`), and
the iroh wrapper never passes one (`iroh-mdns-address-lookup-0.6.1/src/lib.rs:525`)
and has no builder option for it.

The same setups also multicast our endpoint id and addresses onto that other
(internet-side) network.

**Fix, verified wired into an iroh `AddressLookup`** (throwaway crate outside the
repo, `--lan` binding): `Discoverer` with
`.with_multicast_interfaces_v4(lan_addrs)` (`lib.rs:370`) **and
`.with_ip_class(IpClass::V4Only)`**, following address changes with
`add_interface_v4`/`remove_interface_v4` (`lib.rs:479`).

| 40 dials, no default route | median | p90 | max | IPv6 mDNS packets |
|---|---|---|---|---|
| `IpClass::Auto` (default) | 917 ms | 3.0 s | 4.6 s | 185 |
| `IpClass::V4Only` | 891 ms | 923 ms | 930 ms | 0 |

`V4Only` is required: with an interface list, `Auto` also sends every query over
IPv6 on whatever interface the kernel picks (its `socket.rs`, `send_msg`), and the
connect time grows a long tail close to the 5 s target. With `V4Only`, the
second-NIC-default setup also passed (10/10, max 973 ms, no mDNS on that NIC).

So `voult-sync` should implement `AddressLookup` itself on `swarm-discovery`
(a direct dependency) or get both options upstream. The lookup is small: spawn a
`Discoverer` with the bound LAN address and port, keep peers from its callback in
a `watch` channel, and have `resolve` return an `Item` built with
`EndpointInfo::from_parts`. `<peer id>-<port>` must fit one DNS label (the wrapper uses
base32 of the key, 52 characters); a longer one panics in a background task.

## Builder calls

```rust
Endpoint::builder(presets::Minimal)          // crypto provider only; endpoint.rs:194 is the base
    .secret_key(SecretKey::from_bytes(&net_key))
    .alpns(vec![b"voult/sync/1".to_vec()])    // needed to accept; endpoint.set_alpns() later
    .relay_mode(RelayMode::Disabled)
    .portmapper_config(PortmapperConfig::Disabled)     // UPnP/PCP/NAT-PMP, endpoint.rs:856
    .net_report_config(NetReportConfig::minimal())     // HTTPS probes, captive portal, :868
    .hooks(members)                                    // :846
    .bind().await?
```

Cargo: `default-features = false, features = ["tls-ring"]`. That leaves out the
`portmapper` feature (`portmapper.rs:41`) and metrics.

`Minimal` adds no address lookup and no relay, so there is no DNS or pkarr
publishing. With no relays, net report has no probe targets and the captive
portal check returns early (`net_report/reportgen.rs:593`). The two config calls
are there in case a feature or default changes. Captures showed no DNS, HTTP or
gateway traffic.

mDNS, added after bind so that we keep a handle:

```rust
let mdns = MdnsAddressLookup::builder()
    .service_name("voult")          // default "irohv1" mixes us with every iroh app
    .advertise(true)                // false: look up without announcing, lib.rs:182
    .build(ep.id())?;
ep.address_lookup()?.add(mdns.clone());        // address_lookup.rs:495
let conn = ep.connect(peer_id, ALPN).await?;   // resolves over mDNS itself
```

## Only allowed endpoint ids, and the remote id

`EndpointHooks::after_handshake` runs for both incoming and outgoing
connections; `conn.remote_id()` (`endpoint/connection.rs:1183`) is the key proven
in TLS. Return `AfterHandshakeOutcome::Reject { error_code, reason }`. See
`Members` in `src/main.rs`; the real one reads the current member set from a
shared lock so removals apply at once. Hooks do not close connections that are
already open: on removal, keep the `Connection`s and `close()` them.

A rejected dialer still sees `connect()` succeed (in TLS 1.3 the client finishes
first) and fails at the first read with `closed by peer: not a member (code 1)`.
Do not report "connected" until the peer has answered.

## Turning discovery on and off at runtime

Off: `ep.address_lookup()?.clear()` **and** drop every clone of the
`MdnsAddressLookup`. The service holds its own task; a surviving clone keeps
announcing. On: build a new one and `add` it (current addresses are published to
it at once). Measured: 0 mDNS packets while off, no goodbye record sent, dial
fails while off and works again after on. Existing connections are unaffected.
`clear()` removes every lookup service, which is fine while mDNS is the only one.

## Traffic that leaves the link

iroh advertises every local address (mDNS, then again inside the QUIC connection
for NAT traversal) and probes all of the peer's. A peer's VPN, Docker or second
NIC address is not on our link, so the probe follows the default route. Seen: UDP
from each guest to the other's internet-NIC address. `addr_filter` only covers
what lookup services publish, and NAT traversal cannot be turned off
(`endpoint/quic.rs:542` enforces a minimum).

What works (`--lan ip/prefix` in the spike):

```rust
builder.clear_ip_transports().bind_addr_with_opts(      // endpoint.rs:451
    "10.77.0.1:0",
    BindOpts::default().set_prefix_len(24).set_is_default_route(false),
)?
```

Only that address is advertised and datagrams for other subnets are dropped:
zero iroh packets on the other NIC, also over a connection held for 90 s
(`measure.py soak`). Cost: the socket is tied to the address, so
the endpoint must be rebuilt when the LAN address changes. Bind one per LAN
interface (skip VPN/container ones). Not verified: several bound interfaces at
once, IPv6.

## Timing and lifecycle

- Discovery dominates: ~0.7-0.9 s to an address, handshake a few ms more.
- Lookup gives up after 10 s (`lib.rs:95`, `:555`) with "No addressing
  information available". A dialer started 2 s or 8 s before the listener
  connected 0.4-0.6 s after it appeared; 15 s before, it had already failed.
  Retry in a loop, or `subscribe()` (`lib.rs:486`) and dial on `Discovered`
  (needs `n0-future` for `StreamExt`). `subscribe` does not report peers that an
  in-flight `connect` is already resolving.
- A listener restarted on a new port is found by a new dial (0.7 s) and by a
  dialer process that stayed up.
- `ep.close().await` tells peers immediately. After `kill -9` or a pulled cable
  the peer notices in 33 s (`connection.closed()`, "timed out"); path idle is
  15 s (iroh `socket.rs:117`), connection idle 30 s. With
  `QuicTransportConfig::builder().max_idle_timeout(10 s)` on one side: 13 s.
  Keep-alives every 5 s are on by default.

## Other pitfalls

- IPv6: the published wrapper (no interface list) queries over IPv6 only when it
  has no IPv4 socket, and no IPv6 mDNS was captured. With an interface list it
  does send over IPv6 unless `V4Only`. IPv6-only links are not covered.
- The announcement carries the endpoint id and every local address, visible to
  the whole network (plan 8.1 already says presence is revealed).
- `bind_addr("0.0.0.0:P")` pins the IPv4 port only; IPv6 stays random.
- Guests join over loopback-like latency; real Wi-Fi with multicast filtering or
  client isolation was not tested.
