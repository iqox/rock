#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod bedrock;
mod config;
mod engine;
mod net;
mod nethernet;
mod peer;
mod raknet;
mod wire;
mod world;

use tokio::sync::{mpsc, watch};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::engine::Engine;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = Config::default();
    let catalog = bedrock::catalog::Catalog::embedded()?;
    let cap = config.channel_capacity.get();
    let bind_addr = config.bind_addr;
    let udp_socket = net::bind(bind_addr).await?;
    let tcp_listener = nethernet::edge::bind(bind_addr).await?;
    let udp_addr = udp_socket.local_addr()?;
    let tcp_addr = tcp_listener.local_addr()?;

    let (to_engine_tx, to_engine_rx) = mpsc::channel(cap);
    let (from_engine_tx, from_engine_rx) = mpsc::channel(cap);
    let (online_tx, online_rx) = watch::channel(0usize);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    info!(raknet_udp = %udp_addr, nethernet_http = %tcp_addr, protocol = config.protocol_version, "rock listening");

    let engine_task = tokio::spawn(engine::run(
        Engine::new(config.clone(), catalog),
        to_engine_rx,
        from_engine_tx,
        online_tx,
        shutdown_rx.clone(),
    ));
    let udp_task = tokio::spawn(net::serve(
        udp_socket,
        to_engine_tx.clone(),
        from_engine_rx,
        shutdown_rx.clone(),
    ));
    let http_task = tokio::spawn(nethernet::edge::serve(
        tcp_listener,
        config,
        online_rx,
        to_engine_tx,
        shutdown_rx,
    ));

    tokio::signal::ctrl_c().await?;
    info!("shutdown signal received, draining sessions");
    let _ = shutdown_tx.send(true);

    let _ = tokio::join!(engine_task, udp_task, http_task);
    Ok(())
}
