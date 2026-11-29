//! Data-channel throughput as RustDesk uses it: two peer connections in one process over
//! host candidates, a detached ordered/reliable channel, SCTP congestion control off (the
//! client default), messages just under the 64 KiB max message size written back to back.
//!
//! Prints wall time, MB/s and the process CPU time spent (user + system, from
//! /proc/self/stat, Linux and Android only, assuming 100 clock ticks per second; elsewhere
//! it prints 0), so CPU per byte can be compared between builds.
//!
//! usage: cargo run --release --example rd-throughput -- [MiB=128] [workers=2] [cc=0]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use tokio::sync::Notify;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice::mdns::MulticastDnsMode;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::RTCPeerConnection;

/// Just under the 65535-byte data-channel message limit, leaving a byte for RustDesk's header.
const MSG: usize = 65535 - 1;

/// utime + stime of this process, in seconds.
fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // Fields after the ")" that ends the command name: state is field 3, utime 14, stime 15.
    let rest = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    // rest starts at field 3, so field n is f[n - 3].
    (ticks(14 - 3) + ticks(15 - 3)) / 100.0
}

async fn new_pc() -> Result<Arc<RTCPeerConnection>> {
    let mut s = SettingEngine::default();
    s.detach_data_channels();
    s.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
    let api = APIBuilder::new().with_setting_engine(s).build();
    Ok(Arc::new(api.new_peer_connection(RTCConfiguration::default()).await?))
}

async fn run(total: usize) -> Result<()> {
    let offerer = new_pc().await?;
    let answerer = new_pc().await?;

    let received = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(Notify::new());
    {
        let received = Arc::clone(&received);
        let done = Arc::clone(&done);
        answerer.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let received = Arc::clone(&received);
            let done = Arc::clone(&done);
            Box::pin(async move {
                let dc2 = Arc::clone(&dc);
                dc.on_open(Box::new(move || {
                    Box::pin(async move {
                        let raw = match dc2.detach().await {
                            Ok(raw) => raw,
                            Err(e) => {
                                eprintln!("detach (answerer): {e}");
                                return;
                            }
                        };
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 65536];
                            loop {
                                match raw.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if received.fetch_add(n, Ordering::Relaxed) + n >= total {
                                            done.notify_one();
                                        }
                                    }
                                }
                            }
                        });
                    })
                }));
            })
        }));
    }

    let opened = Arc::new(Notify::new());
    let dc = offerer
        .create_data_channel(
            "bench",
            Some(RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            }),
        )
        .await?;
    {
        let opened = Arc::clone(&opened);
        dc.on_open(Box::new(move || {
            opened.notify_one();
            Box::pin(async {})
        }));
    }

    // Non-trickle signalling: exchange full SDPs once gathering is complete.
    let offer = offerer.create_offer(None).await?;
    let mut gathered = offerer.gathering_complete_promise().await;
    offerer.set_local_description(offer).await?;
    let _ = gathered.recv().await;
    let offer = offerer.local_description().await.ok_or_else(|| anyhow::anyhow!("no offer"))?;
    answerer.set_remote_description(offer).await?;
    let answer = answerer.create_answer(None).await?;
    let mut gathered = answerer.gathering_complete_promise().await;
    answerer.set_local_description(answer).await?;
    let _ = gathered.recv().await;
    let answer = answerer.local_description().await.ok_or_else(|| anyhow::anyhow!("no answer"))?;
    offerer.set_remote_description(answer).await?;

    tokio::time::timeout(Duration::from_secs(20), opened.notified()).await?;
    let raw = dc.detach().await?;

    let payload = Bytes::from(vec![0x5a; MSG]);
    let cpu0 = cpu_seconds();
    let t0 = Instant::now();
    let mut sent = 0;
    while sent < total {
        let n = MSG.min(total - sent);
        raw.write(&payload.slice(..n)).await?;
        sent += n;
    }
    tokio::time::timeout(Duration::from_secs(300), done.notified()).await?;
    let secs = t0.elapsed().as_secs_f64();
    let cpu = cpu_seconds() - cpu0;
    let mb = total as f64 / 1e6;
    println!(
        "{:.1} MB in {:.2} s = {:.1} MB/s, CPU {:.2} s ({:.1} ms per MB)",
        mb,
        secs,
        mb / secs,
        cpu,
        cpu * 1000.0 / mb
    );
    offerer.close().await?;
    answerer.close().await?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mib: usize = args.get(1).and_then(|v| v.parse().ok()).unwrap_or(128);
    let workers: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(2);
    let cc = args.get(3).map(|v| v == "1").unwrap_or(false);
    webrtc::sctp::association::set_no_congestion_control(!cc);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(run(mib * 1024 * 1024))
}
