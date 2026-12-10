#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod config;
mod engine;
mod net;
mod peer;
mod raknet;
mod wire;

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
    let cap = config.channel_capacity.get();
    let bind_addr = config.bind_addr;
    let socket = net::bind(bind_addr).await?;
    let local_addr = socket.local_addr()?;

    let (to_engine_tx, to_engine_rx) = mpsc::channel(cap);
    let (from_engine_tx, from_engine_rx) = mpsc::channel(cap);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    info!(addr = %local_addr, protocol = config.protocol_version, "rock listening");

    let engine_task = tokio::spawn(engine::run(
        Engine::new(config),
        to_engine_rx,
        from_engine_tx,
        shutdown_rx.clone(),
    ));
    let net_task = tokio::spawn(net::serve(socket, to_engine_tx, from_engine_rx, shutdown_rx));

    tokio::signal::ctrl_c().await?;
    info!("shutdown signal received, draining sessions");
    let _ = shutdown_tx.send(true);

    let _ = engine_task.await;
    let _ = net_task.await;
    Ok(())
}
