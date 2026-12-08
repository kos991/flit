use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use honk_config::node::{Node, VlessMultiplex, VlessUdpMux};

use super::{CMD_MUX, NonceDrain, Session, VmessHandler, VmessStream, uuid};
use crate::proxy::vless::cool::{self, VlessCoolPool, VlessCoolSession};
use crate::proxy::{
    AsyncReadWrite, MuxSession, PacketTransport, PreparedUdpTransport, ProxyStream, transport,
};
use crate::runtime::NodeRuntime;
use crate::session::{OpenError, SpeculativeCheckout};

impl VmessStream {
    pub(super) fn start_mux(
        stream: Box<dyn AsyncReadWrite>,
        request: (Vec<u8>, Session),
        nonce_drain: NonceDrain,
    ) -> anyhow::Result<Self> {
        Self::spawn(stream, request, Some(Box::default()), None, Some(nonce_drain))
    }
}

impl VmessHandler {
    pub(super) fn mux_header(node: &Node) -> anyhow::Result<(Vec<u8>, Session)> {
        Self::request_header_cmd(uuid(node)?.as_bytes(), CMD_MUX, None, false)
    }

    pub(super) fn cool_limit(node: &Node, separate: bool) -> anyhow::Result<usize> {
        let VlessMultiplex::Xray { tcp, udp, .. } = &node.vmess().unwrap().multiplex else {
            anyhow::bail!("VMess Cool path has no Xray multiplex settings");
        };
        if separate {
            let VlessUdpMux::Separate(limit) = udp else {
                anyhow::bail!("VMess separate Cool path has no concurrency");
            };
            Ok(limit.get() as usize)
        } else {
            Ok(tcp
                .ok_or_else(|| anyhow::anyhow!("VMess shared Cool path has no concurrency"))?
                .get() as usize)
        }
    }

    pub(super) async fn prepare_cool_session(
        runtime: Arc<NodeRuntime>,
        active_limit: usize,
        timeout: Duration,
    ) -> anyhow::Result<(Arc<VlessCoolSession>, transport::TransportPreparation)> {
        runtime
            .scope_tasks(Box::pin(async {
                let header = Self::mux_header(&runtime.node)?;
                let (carrier, preparation) =
                    transport::prepare_transport(&runtime.node, Some(&runtime), None, timeout)
                        .await?;
                let (drain_tx, drain_rx) = NonceDrain::channel();
                let stream = VmessStream::start_mux(carrier, header, drain_tx)?;
                let session = cool::connect(Box::new(stream), active_limit);
                session.drain_on(drain_rx);
                Ok((session, preparation))
            }))
            .await
    }

    pub(super) async fn dial_cool_session(
        runtime: Arc<NodeRuntime>,
        active_limit: usize,
        timeout: Duration,
    ) -> anyhow::Result<Arc<VlessCoolSession>> {
        let (session, preparation) =
            Self::prepare_cool_session(runtime, active_limit, timeout).await?;
        preparation.commit()?;
        Ok(session)
    }

    pub(super) async fn open_cool_tcp(
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let pool = runtime.vmess_shared_cool_pool()?;
        let active_limit = Self::cool_limit(&runtime.node, false)?;
        let dial_runtime = Arc::clone(&runtime);
        let domain = target_domain.map(str::to_string);
        let stream = pool
            .open_with(
                move || Self::dial_cool_session(dial_runtime, active_limit, connect_timeout),
                move |session, permit| {
                    let domain = domain.clone();
                    async move { session.open_stream(permit, target, domain.as_deref()).await }
                },
            )
            .await?;
        Ok(ProxyStream {
            stream: Box::new(stream),
            target_addr: target,
            target_domain: target_domain.map(str::to_string),
        })
    }

    pub(super) async fn prepare_cool_udp(
        runtime: Arc<NodeRuntime>,
        separate: bool,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let pool = if separate {
            runtime.vmess_separate_cool_pool()?
        } else {
            runtime.vmess_shared_cool_pool()?
        };
        let active_limit = Self::cool_limit(&runtime.node, separate)?;
        let dial_runtime = Arc::clone(&runtime);
        let retired_error = if separate {
            "VMess separate Cool pool retired during speculative dial"
        } else {
            "VMess shared Cool pool retired during speculative dial"
        };
        Self::prepare_mux_udp(
            pool,
            move || Self::prepare_cool_session(dial_runtime, active_limit, connect_timeout),
            move |session, permit| async move {
                let transport: Arc<dyn PacketTransport> =
                    session.open_packet(permit, target, target_domain).await?;
                Ok(transport)
            },
            retired_error,
        )
        .await
    }

    pub(super) async fn warm_cool(
        runtime: Arc<NodeRuntime>,
        separate: bool,
        connect_timeout: Duration,
    ) -> anyhow::Result<()> {
        let pool = if separate {
            runtime.vmess_separate_cool_pool()?
        } else {
            runtime.vmess_shared_cool_pool()?
        };
        let active_limit = Self::cool_limit(&runtime.node, separate)?;
        let retired_error = if separate {
            "VMess separate Cool pool retired during warm-up"
        } else {
            "VMess shared Cool pool retired during warm-up"
        };
        let janitor_runtime = Arc::clone(&runtime);
        let min_idle = pool.warm_floor().clamp(2, 6);
        pool.ensure_janitor(min_idle, Duration::from_secs(180), move || {
            let rt = Arc::clone(&janitor_runtime);
            async move { Self::dial_cool_session(rt, active_limit, connect_timeout).await }
        });
        let target = pool.warm_floor().max(1);
        if target <= 1 {
            let dial_runtime = Arc::clone(&runtime);
            return Self::warm_mux_pool(
                pool,
                move || Self::dial_cool_session(dial_runtime, active_limit, connect_timeout),
                retired_error,
            )
            .await;
        }
        let active = pool.active_session_count();
        if active >= target {
            return Ok(());
        }
        let needed = target - active;
        let futs = (0..needed).map(|_| {
            let rt = Arc::clone(&runtime);
            let pool = Arc::clone(&pool);
            async move {
                let session = Self::dial_cool_session(rt, active_limit, connect_timeout).await?;
                session
                    .clone()
                    .check_ready()
                    .await
                    .map_err(Self::open_error)?;
                if !pool.deposit_warm(session) {
                    anyhow::bail!(retired_error);
                }
                Ok::<(), anyhow::Error>(())
            }
        });
        let mut ok = 0usize;
        let mut last_err = None;
        for res in futures_util::future::join_all(futs).await {
            match res {
                Ok(()) => ok += 1,
                Err(err) => last_err = Some(err),
            }
        }
        if ok > 0 || pool.active_session_count() > 0 {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!(retired_error)))
        }
    }

    async fn prepare_mux_udp<Dial, DialFuture, Open, OpenFuture>(
        pool: Arc<VlessCoolPool>,
        dial: Dial,
        open: Open,
        retired_error: &'static str,
    ) -> anyhow::Result<PreparedUdpTransport>
    where
        Dial: FnOnce() -> DialFuture + Send,
        DialFuture: Future<Output = anyhow::Result<(Arc<VlessCoolSession>, transport::TransportPreparation)>>
            + Send,
        Open: Fn(Arc<VlessCoolSession>, crate::session::SessionPermit<VlessCoolSession>) -> OpenFuture
            + Send,
        OpenFuture: Future<Output = Result<Arc<dyn PacketTransport>, OpenError>> + Send,
    {
        let mut dial = Some(dial);
        let mut last_error = None;
        for _ in 0..2 {
            match pool.checkout_speculative().await? {
                SpeculativeCheckout::Shared { session, permit } => {
                    let observation = crate::session::ObservedSessionOpen::start();
                    let result = open(Arc::clone(&session), permit).await;
                    observation.finish_open(&result);
                    match result {
                        Ok(transport) => return Ok(PreparedUdpTransport::ready(transport)),
                        Err(OpenError::Refused(error)) => return Err(error),
                        Err(OpenError::Draining(error)) => {
                            crate::session::ManagedSession::begin_drain(session.as_ref());
                            last_error = Some(error);
                        }
                        Err(OpenError::Session(error)) => {
                            pool.invalidate(&session);
                            last_error = Some(error);
                        }
                    }
                }
                SpeculativeCheckout::Detached(mut reservation) => {
                    let dial = dial.take().expect("speculative dial runs at most once");
                    let (session, preparation) = tokio::select! {
                        result = dial() => result?,
                        _ = reservation.cancelled() => anyhow::bail!(retired_error),
                    };
                    let permit = reservation.attach(&session)?;
                    let observation = crate::session::ObservedSessionOpen::start();
                    let result = open(session, permit).await;
                    observation.finish_open(&result);
                    let transport = result.map_err(Self::open_error)?;
                    return Ok(PreparedUdpTransport::new(async move {
                        preparation.commit()?;
                        reservation.commit()?;
                        Ok(transport)
                    }));
                }
            }
        }
        Err(last_error.expect("shared mux open attempts record an error"))
    }

    async fn warm_mux_pool<Dial, DialFuture>(
        pool: Arc<VlessCoolPool>,
        dial: Dial,
        retired_error: &'static str,
    ) -> anyhow::Result<()>
    where
        Dial: FnOnce() -> DialFuture + Send,
        DialFuture: Future<Output = anyhow::Result<Arc<VlessCoolSession>>> + Send,
    {
        let mut last_error = None;
        for _ in 0..2 {
            match pool.checkout_speculative().await? {
                SpeculativeCheckout::Shared { session, .. } => {
                    match session.clone().check_ready().await {
                        Ok(()) => return Ok(()),
                        Err(OpenError::Refused(error)) => return Err(error),
                        Err(OpenError::Draining(error)) => {
                            crate::session::ManagedSession::begin_drain(session.as_ref());
                            last_error = Some(error);
                        }
                        Err(OpenError::Session(error)) => {
                            pool.invalidate(&session);
                            last_error = Some(error);
                        }
                    }
                }
                SpeculativeCheckout::Detached(mut reservation) => {
                    let session = tokio::select! {
                        result = dial() => result?,
                        _ = reservation.cancelled() => anyhow::bail!(retired_error),
                    };
                    let _permit = reservation.attach(&session)?;
                    session
                        .clone()
                        .check_ready()
                        .await
                        .map_err(Self::open_error)?;
                    reservation.commit()?;
                    return Ok(());
                }
            }
        }
        Err(last_error.expect("shared mux readiness attempts record an error"))
    }

    fn open_error(error: OpenError) -> anyhow::Error {
        match error {
            OpenError::Session(error) | OpenError::Draining(error) | OpenError::Refused(error) => {
                error
            }
        }
    }
}
