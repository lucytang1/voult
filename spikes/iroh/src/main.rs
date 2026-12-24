//! M0 prototype: two computers find each other over mDNS and talk over iroh with
//! nothing outside the local link involved. Throwaway; see ../NOTES.md.

use std::{collections::BTreeSet, time::Instant};

use anyhow::{Context, Result, bail};
use iroh::{
    Endpoint, EndpointId, RelayMode, SecretKey,
    endpoint::{
        AfterHandshakeOutcome, BindOpts, Connection, EndpointHooks, NetReportConfig, PortmapperConfig,
        QuicTransportConfig, presets,
    },
};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Duration, sleep, timeout},
};

const ALPN: &[u8] = b"voult/spike/1";
const MESSAGE: &[u8] = b"hello from the other computer";
const USAGE: &str = "spike-iroh id <secret hex>
spike-iroh listen <secret hex> [--port N] [--lan ip/prefix] [--allow <endpoint id>]...
spike-iroh dial <endpoint id> [<secret hex>] [--lan ip/prefix] [--hold]
  both modes: [--idle secs]";

/// Rejects every handshake whose authenticated remote key is not listed. Runs
/// for incoming and outgoing connections alike.
#[derive(Debug)]
struct Members(BTreeSet<EndpointId>);

impl EndpointHooks for Members {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        if self.0.contains(&conn.remote_id()) {
            AfterHandshakeOutcome::Accept
        } else {
            println!("rejected {}", conn.remote_id());
            AfterHandshakeOutcome::Reject {
                error_code: 1u8.into(),
                reason: b"not a member".to_vec(),
            }
        }
    }
}

fn secret(hex_key: &str) -> Result<SecretKey> {
    let bytes: [u8; 32] = hex::decode(hex_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("secret key must be 32 bytes"))?;
    Ok(SecretKey::from_bytes(&bytes))
}

/// `lan` is this computer's address on the shared network, as `ip/prefix`.
async fn endpoint(
    key: SecretKey,
    port: u16,
    lan: Option<&str>,
    idle: Option<u64>,
    members: Option<Members>,
) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![ALPN.to_vec()])
        // Minimal already leaves relays and lookup services off. The rest keeps
        // iroh from contacting a gateway or a well-known host even if a later
        // feature flag turns those components on.
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal());
    if let Some(lan) = lan {
        // One socket on the LAN address that is nobody's default route: only
        // this address is advertised, and packets for any destination outside
        // the subnet are dropped instead of following the gateway.
        let (ip, prefix) = lan.split_once('/').context("--lan wants ip/prefix")?;
        let opts = BindOpts::default()
            .set_prefix_len(prefix.parse()?)
            .set_is_default_route(false);
        builder = builder
            .clear_ip_transports()
            .bind_addr_with_opts(format!("{ip}:{port}"), opts)?;
    } else if port != 0 {
        // Replaces only the IPv4 wildcard socket; IPv6 keeps a random port.
        builder = builder.bind_addr(format!("0.0.0.0:{port}"))?;
    }
    if let Some(secs) = idle {
        // How long silence lasts before the peer counts as gone (default 30 s).
        // The smaller value of the two sides wins; keep-alives go every 5 s.
        let limit = Duration::from_secs(secs).try_into()?;
        let transport = QuicTransportConfig::builder().max_idle_timeout(Some(limit));
        builder = builder.transport_config(transport.build());
    }
    if let Some(members) = members {
        builder = builder.hooks(members);
    }
    Ok(builder.bind().await?)
}

/// Adds mDNS to a bound endpoint. The handle must be dropped together with
/// `address_lookup().clear()` to really stop advertising.
fn discovery(ep: &Endpoint, advertise: bool) -> Result<MdnsAddressLookup> {
    let mdns = MdnsAddressLookup::builder()
        .service_name("voult-spike")
        .advertise(advertise)
        .build(ep.id())?;
    ep.address_lookup()?.add(mdns.clone());
    Ok(mdns)
}

async fn echo(conn: Connection) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    let data = recv.read_to_end(1024).await?;
    send.write_all(&data).await?;
    send.finish()?;
    let reason = conn.closed().await;
    println!("closed {}: {reason}", conn.remote_id());
    Ok(())
}

/// Runs until SIGINT/SIGTERM. SIGUSR1 stops discovery, SIGUSR2 restarts it.
async fn listen(ep: Endpoint) -> Result<()> {
    let mut mdns = Some(discovery(&ep, true)?);
    let mut off = signal(SignalKind::user_defined1())?;
    let mut on = signal(SignalKind::user_defined2())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    println!("listening {} {:?}", ep.id(), ep.bound_sockets());
    loop {
        tokio::select! {
            incoming = ep.accept() => {
                let Some(incoming) = incoming else { break };
                tokio::spawn(async move {
                    let result = async { echo(incoming.await?).await }.await;
                    if let Err(err) = result {
                        println!("connection failed: {err:#}");
                    }
                });
            }
            _ = off.recv() => {
                ep.address_lookup()?.clear();
                mdns = None;
                println!("discovery off");
            }
            _ = on.recv() => {
                if mdns.is_none() {
                    mdns = Some(discovery(&ep, true)?);
                    println!("discovery on");
                }
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    // Sends CONNECTION_CLOSE, so peers learn immediately.
    ep.close().await;
    Ok(())
}

fn uptime() -> String {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split(' ').next().map(str::to_owned))
        .unwrap_or_default()
}

async fn dial(ep: Endpoint, target: EndpointId, hold: bool, start: Instant) -> Result<()> {
    let ms = || start.elapsed().as_millis();
    let _mdns = discovery(&ep, true)?;
    println!("start {} ms", ms());
    // connect() does the mDNS lookup itself. It runs as a task so that the
    // moment an address becomes known can be timed separately.
    let connecting = tokio::spawn({
        let ep = ep.clone();
        async move { ep.connect(target, ALPN).await }
    });
    timeout(Duration::from_secs(30), async {
        loop {
            if let Some(info) = ep.remote_info(target).await {
                let addrs: Vec<_> = info.addrs().map(|a| a.addr().clone()).collect();
                if !addrs.is_empty() {
                    println!("discovered {} ms {addrs:?}", ms());
                    break;
                }
            }
            if connecting.is_finished() {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("not discovered within 30 s")?;

    let conn = timeout(Duration::from_secs(30), connecting)
        .await
        .context("not connected within 30 s")???;
    println!("connected {} ms remote_id={}", ms(), conn.remote_id());

    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(MESSAGE).await?;
    send.finish()?;
    let reply = recv.read_to_end(1024).await?;
    if reply != MESSAGE {
        bail!("echo mismatch");
    }
    println!("echoed {} ms", ms());
    for path in conn.paths().iter() {
        println!("path {:?} selected={}", path.remote_addr(), path.is_selected());
    }

    if hold {
        let reason = conn.closed().await;
        println!("lost uptime={} reason={reason}", uptime());
        while ep.connect(target, ALPN).await.is_err() {
            sleep(Duration::from_secs(1)).await;
        }
        println!("reconnected uptime={}", uptime());
    } else {
        conn.close(0u8.into(), b"done");
    }
    ep.close().await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let start = Instant::now();
    let mut args = std::env::args().skip(1);
    let (mode, subject) = (args.next(), args.next());
    let (mut port, mut hold, mut members, mut key) = (0, false, BTreeSet::new(), None);
    let (mut lan, mut idle) = (None, None);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = args.next().context(USAGE)?.parse()?,
            "--allow" => {
                members.insert(args.next().context(USAGE)?.parse::<EndpointId>()?);
            }
            "--lan" => lan = Some(args.next().context(USAGE)?),
            "--idle" => idle = Some(args.next().context(USAGE)?.parse()?),
            "--hold" => hold = true,
            other => key = Some(secret(other)?),
        }
    }

    match (mode.as_deref(), subject) {
        (Some("id"), Some(k)) => println!("{}", secret(&k)?.public()),
        (Some("listen"), Some(k)) => {
            let members = (!members.is_empty()).then_some(Members(members));
            listen(endpoint(secret(&k)?, port, lan.as_deref(), idle, members).await?).await?;
        }
        (Some("dial"), Some(id)) => {
            let target: EndpointId = id.parse()?;
            let key = key.unwrap_or_else(SecretKey::generate);
            // A dialer only ever expects the computer it asked for.
            let members = Members(BTreeSet::from([target]));
            let ep = endpoint(key, port, lan.as_deref(), idle, Some(members)).await?;
            dial(ep, target, hold, start).await?;
        }
        _ => bail!(USAGE),
    }
    Ok(())
}
