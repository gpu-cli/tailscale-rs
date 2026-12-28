#![doc = include_str!("../README.md")]

extern crate ts_netstack_smoltcp as netstack;

use std::sync::Arc;

use kameo::message::Context;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{
    control_runner::ControlRunner, dataplane::DataplaneActor, env::RegForwarded,
    multiderp::Multiderp, netstack_actor::NetstackActor, peer_tracker::PeerTracker,
    route_updater::RouteUpdater,
};

/// Control runner.
pub mod control_runner;
mod dataplane;
mod derp_latency;
mod direct;
mod disco;
mod env;
mod error;
mod multiderp;
mod netmon;
mod netstack_actor;
mod packetfilter;
mod path_discoverer;
pub mod peer_tracker;
mod registry;
mod retained_bus;
mod route_updater;
mod src_filter;
mod stunner;
mod task;

pub(crate) use env::Env;
pub use error::{Error, ErrorKind};
pub use kameo::actor::{ActorRef, Spawn};
pub use registry::Registry;
pub use route_updater::PathKind;
pub use task::{ErasedTask, Task};

/// The runtime for a tailscale device.
pub struct Runtime {
    env: Env,
}

/// Configuration for starting a [`Runtime`].
#[derive(Debug, Clone)]
pub struct Config {
    /// The control configuration to use.
    pub control_config: ts_control::Config,
    /// The auth key to use to connect to the control server.
    pub auth_key: Option<String>,
    /// The keys to use.
    pub keys: ts_keys::NodeState,
    /// The size in bytes of the receive buffer of each UDP socket the netstack makes.
    pub udp_buffer_size: usize,
    /// The number of datagrams each UDP socket's receive buffer holds at most.
    pub udp_message_count: usize,
    /// The size in bytes of each TCP socket's send and receive buffers.
    pub tcp_buffer_size: usize,
    /// Whether TCP sockets send each write and acknowledge each segment at once.
    pub tcp_nodelay: bool,
}

/// A runtime that is starting. Dropped with it, the start is given up.
struct Starting {
    runtime: Option<ActorRef<Runtime>>,
    given_up: CancellationToken,
}

impl Drop for Starting {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            self.given_up.cancel();
            // A kill waits until the start ends, which the line above sees to.
            runtime.kill();
        }
    }
}

impl Runtime {
    /// Start a runtime, wait until it is up, and get its netstack's channel.
    ///
    /// This has no limit of its own: it doesn't return while the control server can't be reached.
    /// A runtime that fails to start, or whose start is dropped, stops with all its actors and
    /// connections.
    pub async fn start(
        config: Config,
    ) -> Result<(ActorRef<Self>, netstack::netcore::Channel), Error> {
        let given_up = CancellationToken::new();
        let runtime = Self::spawn((config, given_up.clone()));
        let mut starting = Starting {
            runtime: Some(runtime.clone()),
            given_up,
        };
        runtime.wait_for_startup_result().await?;
        let (channel,) = runtime.ask(GetChannel).await?;

        starting.runtime = None;
        Ok((runtime, channel))
    }
}

impl kameo::Actor for Runtime {
    type Error = Error;
    type Args = (Config, CancellationToken);

    async fn on_start(
        (config, given_up): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        let env = Env {
            given_up,
            ..Env::new(config.keys)
        };

        env.bus.link(&slf).await;
        env.scheduler.link(&slf).await;
        env.registry.link(&slf).await;

        #[cfg(feature = "console")]
        {
            // Runs detached.
            if let Err(e) =
                kameo::console::serve((core::net::Ipv4Addr::new(127, 0, 0, 1), 9999)).await
            {
                tracing::error!(error = %e, "console died");
            };
        }

        DataplaneActor::supervise(&slf, env.clone()).spawn().await;

        let (netstack_id, netstack_up, netstack_down) = env
            .ask::<DataplaneActor, _>(None, dataplane::NewOverlayTransport, true)
            .await?;

        disco::Disco::supervise(&slf, env.clone()).spawn().await;

        Multiderp::supervise(&slf, env.clone()).spawn().await;
        direct::DirectActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        route_updater::RouteUpdater::supervise(&slf, (env.clone(), netstack_id))
            .spawn()
            .await;
        packetfilter::PacketfilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        src_filter::SourceFilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        stunner::Stunner::supervise(&slf, env.clone()).spawn().await;
        path_discoverer::PathDiscoverer::supervise(&slf, env.clone())
            .spawn()
            .await;

        if let Some(mon) = ts_netmon::platform_mon() {
            netmon::NetmonActor::supervise(&slf, (env.clone(), Arc::new(mon)))
                .spawn()
                .await;
        }

        PeerTracker::supervise(&slf, env.clone()).spawn().await;

        NetstackActor::supervise(
            &slf,
            (
                env.clone(),
                netstack::netcore::Config {
                    tcp_buffer_size: config.tcp_buffer_size,
                    tcp_nodelay: config.tcp_nodelay,
                    command_channel_capacity: Some(128),
                    udp_buffer_size: config.udp_buffer_size,
                    udp_message_count: config.udp_message_count,
                    ..Default::default()
                },
                netstack_id,
                netstack_up,
                Arc::new(Mutex::new(netstack_down)),
            ),
        )
        .spawn()
        .await;

        control_runner::DialerActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        ControlRunner::supervise(
            &slf,
            control_runner::Params {
                config: config.control_config,
                auth_key: config.auth_key,
                env: env.clone(),
            },
        )
        .spawn()
        .await;

        // Actors we forward messages for:
        env.wait::<ControlRunner>(None).await?;
        env.wait::<NetstackActor>(None).await?;
        env.wait::<PeerTracker>(None).await?;

        Ok(Self { env })
    }
}

macro_rules! forward {
    ($actor:ty, $($msg:ty),* $(,)?) => {
        $(
            pub use $msg;

            impl kameo::message::Message<$msg> for Runtime {
                type Reply = RegForwarded<$actor, $msg>;

                async fn handle(
                    &mut self,
                    msg: $msg,
                    ctx: &mut Context<Self, Self::Reply>,
                ) -> RegForwarded<$actor, $msg> {
                    self.env.forward(ctx, None, msg).await
                }
            }
        )*
    };
}

forward!(NetstackActor, netstack_actor::GetChannel);
forward!(
    ControlRunner,
    control_runner::Ipv4,
    control_runner::Ipv6,
    control_runner::SelfNode,
    control_runner::AuthUrl,
);
forward!(RouteUpdater, route_updater::PeerPath);
forward!(
    PeerTracker,
    peer_tracker::PeerByName,
    peer_tracker::PeerByTailnetIp,
    peer_tracker::PeerByAcceptedRoute,
    peer_tracker::AllPeers
);
