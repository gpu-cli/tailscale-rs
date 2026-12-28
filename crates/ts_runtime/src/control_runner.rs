use core::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use futures::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, StreamMessage},
    prelude::{Message, ReplySender},
    reply::DelegatedReply,
    supervision::RestartPolicy,
};
use ts_control::{
    ControlDialer, DialPlan, Endpoint, Error as ControlError, Node, RegistrationError, StateUpdate,
    client::{HttpConn, handle_ping, map_stream, send_map_request},
};

use crate::{
    Task,
    derp_latency::{DerpLatencyMeasurement, DerpLatencyMeasurer},
    direct,
    env::Env,
};

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    params: Params,
    state: RegState,

    derp_latency_measurement: Option<DerpLatencyMeasurement>,

    endpoints: Vec<Endpoint>,

    self_node: Option<Node>,
    pending_node_requests: Vec<PendingNodeRequest>,
}

/// The response to [`AuthUrl`]: what the state of control server auth is.
#[derive(Debug, Clone, PartialEq, Eq, kameo::Reply)]
pub enum AuthResponse {
    /// The device is authorized.
    Authorized,
    /// The device is not authorized and an interactive auth URL is provided.
    InteractiveAuthRequired(url::Url),
    /// The device is not authorized because the key was rejected.
    ///
    /// Interactive auth is impossible (control server doesn't supply a URL in this case).
    KeyRejected,
}

enum RegState {
    NotRegistered {
        pending_auth_requests: Vec<ReplySender<AuthResponse>>,
    },
    AuthRequired(url::Url),
    Registered(HttpConn),
    AuthKeyRejected,
}

impl RegState {
    /// Update this to `new_state`, sending `value_for_pending` to any pending auth
    /// requests.
    fn update(&mut self, new_state: Self, value_for_pending: AuthResponse) {
        let old_state = core::mem::replace(self, new_state);

        if let RegState::NotRegistered {
            pending_auth_requests,
        } = old_state
        {
            for req in pending_auth_requests {
                req.send(value_for_pending.clone());
            }
        }
    }
}

/// How long a request to control may take before the runner gives up on its connection.
///
/// Control answers these in well under a second; a request still open after this is on a
/// connection that has died without closing.
const CONTROL_REQUEST_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(30);

/// How long the map stream may go without a message before the runner reconnects.
///
/// Control sends a keepalive on the stream about once a minute.
const MAP_STREAM_SILENCE_LIMIT: core::time::Duration = core::time::Duration::from_secs(180);

/// Control runner args.
#[derive(Clone)]
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// The [`Env`] for this actor.
    pub(crate) env: Env,
}

#[doc(hidden)]
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

#[derive(Clone)]
struct AuthRequired(url::Url);

struct RegisterResult(Result<HttpConn, RegistrationError>);

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let client = params
            .env
            .ask::<DialerActor, _>(
                None,
                DialNext {
                    url: params.config.server_url.clone(),
                },
                true,
            )
            .await?;

        Task::supervise_with(&slf, {
            let aref = slf.downgrade();
            let client = client.clone();
            let params = params.clone();

            move || {
                let aref = aref.clone();
                let client = client.clone();
                let params = params.clone();

                async move {
                    let mut followup = None;

                    loop {
                        let result = ts_control::register(
                            &params.config,
                            &params.config.server_url,
                            params.auth_key.as_deref(),
                            followup,
                            &params.env.keys,
                            &client,
                        )
                        .await;

                        if let Err(RegistrationError::MachineNotAuthorized(Some(u))) = result {
                            tracing::warn!(auth_url = %u, "machine not authorized");
                            followup = Some(u.clone());

                            let Some(aref) = aref.upgrade() else {
                                // if the control runner is dead, we should die shortly, no reason
                                // to keep running.
                                return;
                            };

                            if let Err(e) = aref.tell(AuthRequired(u)).await {
                                tracing::error!(error = %e, "failed to tell control runner required auth");
                            }

                            continue;
                        }

                        let Some(aref) = aref.upgrade() else {
                            return;
                        };
                        drop(aref.tell(RegisterResult(result.map(|_| client))).await);

                        break;
                    }
                }
            }
        })
        .restart_policy(RestartPolicy::Transient)
        .spawn()
        .await;

        params.env.subscribe::<DerpLatencyMeasurement>(&slf).await?;
        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;

        DerpLatencyMeasurer::supervise(&slf, params.env.clone())
            .spawn()
            .await;

        params.env.register(None, &slf).await?;

        Ok(Self {
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            params,
            derp_latency_measurement: None,
            endpoints: Default::default(),
            self_node: None,
            pending_node_requests: Default::default(),
        })
    }
}

#[kameo::messages]
impl ControlRunner {
    /// Fetch the IPv4 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv4(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv4.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv4(replier));
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv6(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv6.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv6(replier));
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    #[message(ctx)]
    pub fn self_node(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.clone()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::SelfNode(replier));
        }

        deleg
    }

    /// Wait for a report of whether interactive auth is needed, and if so, what the URL is.
    #[message(ctx)]
    pub fn auth_url(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<AuthResponse>>,
    ) -> DelegatedReply<AuthResponse> {
        match &mut self.state {
            RegState::Registered(..) => ctx.reply(AuthResponse::Authorized),
            RegState::AuthRequired(u) => {
                ctx.reply(AuthResponse::InteractiveAuthRequired(u.clone()))
            }
            RegState::NotRegistered {
                pending_auth_requests,
            } => {
                let (deleg, replier) = ctx.reply_sender();
                if let Some(replier) = replier {
                    pending_auth_requests.push(replier);
                }

                deleg
            }
            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
        }
    }
}

impl ControlRunner {
    /// Call `f` with a map request built from the current control actor state.
    ///
    /// `stream` dictates whether the request is built for a streaming netmap response or as a
    /// request to update to this node's fields in control.
    ///
    /// This takes a closure rather than returning the built request for lifetime reasons.
    async fn with_map_request<T>(
        &self,
        stream: bool,
        f: impl AsyncFnOnce(ts_control::MapRequest) -> T,
    ) -> T {
        let mut mrb = ts_control::MapRequestBuilder::new(&self.params.env.keys);

        mrb = if stream {
            mrb.as_stream()
        } else {
            mrb.as_request()
        };

        mrb = mrb.endpoints(self.endpoints.clone());

        if let Some(hostname) = self.params.config.hostname.as_deref() {
            mrb = mrb.hostname(hostname);
        }

        if let Some(latency) = &self.derp_latency_measurement {
            if let Some(result) = latency.measurement.first() {
                mrb = mrb.preferred_derp(result.id);
            };

            let iter = latency.measurement.iter().map(|result| {
                (
                    result.latency_map_key.as_str(),
                    result.latency.as_secs_f64(),
                )
            });

            mrb = mrb.derp_latencies(iter);
        }

        let client_name = self.params.config.format_client_name();

        let mut request = mrb.build();
        let host_info = request.host_info.get_or_insert_default();
        host_info.app = &client_name;
        host_info.ipn_version = ts_control::PKG_VERSION;

        f(request).await
    }

    /// Sends control this node's current fields.
    ///
    /// On an error or a stalled request the runner stops, so its supervisor restarts it on a
    /// fresh connection: this actor handles one message at a time, and a request left waiting on
    /// a dead connection would hold back every netmap update and address lookup behind it.
    async fn update_map_request(&self, ctx: &mut Context<Self, ()>) {
        let RegState::Registered(conn) = &self.state else {
            tracing::debug!("attempt to update map request while not registered");
            return;
        };

        let sent = self
            .with_map_request(false, async |req| {
                tokio::time::timeout(
                    CONTROL_REQUEST_TIMEOUT,
                    send_map_request(
                        req,
                        &self.params.config.server_url.join("machine/map").unwrap(),
                        conn,
                    ),
                )
                .await
            })
            .await;

        match sent {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "map update failed; reconnecting to control");
                ctx.stop();
            }
            Err(_) => {
                tracing::warn!("map update stalled; reconnecting to control");
                ctx.stop();
            }
        }
    }
}

impl Message<AuthRequired> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        AuthRequired(auth_url): AuthRequired,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let RegState::NotRegistered {
            pending_auth_requests,
        } = core::mem::replace(&mut self.state, RegState::AuthRequired(auth_url.clone()))
        else {
            tracing::warn!("got duplicate authrequired message");
            return;
        };

        for req in pending_auth_requests.into_iter() {
            req.send(AuthResponse::InteractiveAuthRequired(auth_url.clone()));
        }
    }
}

impl Message<RegisterResult> for ControlRunner {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(result = ?msg.0))]
    async fn handle(&mut self, msg: RegisterResult, ctx: &mut Context<Self, Self::Reply>) {
        if matches!(self.state, RegState::Registered(..)) {
            tracing::warn!("got register result after already in registered state");
            return;
        }

        let conn = match msg.0 {
            Ok(conn) => conn,
            Err(RegistrationError::MachineNotAuthorized(None)) => {
                tracing::error!("auth key rejected");
                self.state
                    .update(RegState::AuthKeyRejected, AuthResponse::KeyRejected);

                return;
            }
            Err(e) => {
                tracing::error!(error = %e, "unable to register with control server");
                ctx.stop();
                return;
            }
        };

        self.state
            .update(RegState::Registered(conn.clone()), AuthResponse::Authorized);

        let reader = self
            .with_map_request(true, async |req| {
                let map_url = self.params.config.server_url.join("machine/map").unwrap();

                tokio::time::timeout(
                    CONTROL_REQUEST_TIMEOUT,
                    send_map_request(req, &map_url, &conn),
                )
                .await
            })
            .await;

        let reader = match reader {
            Ok(Ok(reader)) => reader,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "map stream request failed; reconnecting to control");
                ctx.stop();
                return;
            }
            Err(_) => {
                tracing::warn!("map stream request stalled; reconnecting to control");
                ctx.stop();
                return;
            }
        };

        // A stream that goes silent ends, which restarts the runner on a fresh connection.
        let stream = tokio_stream::StreamExt::map_while(
            tokio_stream::StreamExt::timeout(map_stream(reader), MAP_STREAM_SILENCE_LIMIT),
            |update| {
                update
                    .inspect_err(|_| tracing::warn!("map stream went silent; reconnecting"))
                    .ok()
            },
        )
        .map(Arc::new);

        ctx.actor_ref().attach_stream(stream.boxed(), (), ());
    }
}

enum PendingNodeRequest {
    Ipv4(ReplySender<Option<Ipv4Addr>>),
    Ipv6(ReplySender<Option<Ipv6Addr>>),
    SelfNode(ReplySender<Option<Node>>),
}

impl Message<StreamMessage<Arc<StateUpdate>, (), ()>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<Arc<StateUpdate>, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let msg = match msg {
            StreamMessage::Started(_) => {
                tracing::trace!("started listening to state updates");
                return;
            }

            StreamMessage::Next(msg) => msg,

            StreamMessage::Finished(_) => {
                tracing::error!("state update stream terminated");
                ctx.stop();
                return;
            }
        };

        if let RegState::Registered(conn) = &self.state {
            // A ping control can't get an answer to costs it a probe; one that stalls here would
            // hold back the netmap update it came with.
            let _ = tokio::time::timeout(
                CONTROL_REQUEST_TIMEOUT,
                handle_ping(&msg, &self.params.config.server_url, conn),
            )
            .await;
        }

        if let Some(dial_plan) = &msg.dial_plan {
            // The plan only steers the next dial; the netmap update it came with matters more.
            match self
                .params
                .env
                .ask::<DialerActor, _>(
                    None,
                    UpdateDialPlan {
                        dial_plan: dial_plan.clone(),
                    },
                    true,
                )
                .await
            {
                Ok(true) => tracing::trace!(new_dial_plan = ?dial_plan),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "updating the control dial plan"),
            }
        }

        if let Some(node) = msg.node.as_ref() {
            self.self_node = Some(node.clone());
        }

        if let Some(derp) = &msg.derp
            && let Err(e) = self
                .params
                .env
                .publish(DerpMapUpdate(Arc::new(derp.clone())))
                .await
        {
            tracing::error!(error = %e, "publishing derp map");
        }

        // Ordered: a netmap update can be a delta, so none may be skipped. The wait is the map
        // stream's backpressure; no subscriber of it waits on this actor.
        if let Err(e) = self.params.env.publish_ordered(msg).await {
            tracing::error!(error = %e, "publishing netmap update");
        }

        if let Some(node) = &self.self_node {
            for req in self.pending_node_requests.drain(..) {
                match req {
                    PendingNodeRequest::Ipv4(sender) => {
                        sender.send(Some(node.tailnet_address.ipv4.addr()));
                    }
                    PendingNodeRequest::Ipv6(sender) => {
                        sender.send(Some(node.tailnet_address.ipv6.addr()));
                    }
                    PendingNodeRequest::SelfNode(sender) => {
                        sender.send(Some(node.clone()));
                    }
                }
            }
        }
    }
}

impl Message<direct::NewEndpoints> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: direct::NewEndpoints, ctx: &mut Context<Self, Self::Reply>) {
        if self.endpoints == msg.0.as_ref() {
            return;
        }

        self.endpoints = msg.0.to_vec();
        self.update_map_request(ctx).await;
    }
}

impl Message<DerpLatencyMeasurement> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: DerpLatencyMeasurement, ctx: &mut Context<Self, Self::Reply>) {
        if self.derp_latency_measurement.as_ref() == Some(&msg) {
            return;
        }

        self.derp_latency_measurement = Some(msg);
        self.update_map_request(ctx).await;
    }
}

/// The newest DERP map from control, for actors that probe the network with it. They take it
/// as a snapshot rather than from the ordered netmap updates, so a slow probe never holds those up.
#[derive(Debug, Clone)]
pub struct DerpMapUpdate(pub Arc<ts_control::DerpMap>);

/// Control server dialer.
pub struct DialerActor {
    dialer: ControlDialer,
    env: Env,
}

impl kameo::Actor for DialerActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            dialer: Default::default(),
            env,
        })
    }
}

#[kameo::messages]
impl DialerActor {
    #[message]
    async fn dial_next(&mut self, url: url::Url) -> Result<HttpConn, ts_control::Error> {
        self.env
            .given_up
            .run_until_cancelled(
                self.dialer
                    .full_connect_next(&url, &self.env.keys.machine_keys),
            )
            .await
            .unwrap_or(Err(ControlError::Internal(
                ts_control::InternalErrorKind::Io,
                ts_control::Operation::ConnectToControlServer,
            )))
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}
