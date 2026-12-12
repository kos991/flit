use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::serve::Listener;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, rustls, server::TlsStream};

pub fn credentials() -> Result<Option<TlsAcceptor>> {
    let Some(directory) = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from) else {
        return Ok(None);
    };
    let cert = directory.join("panel.crt");
    let key = directory.join("panel.key");
    if !cert.try_exists()? && !key.try_exists()? {
        return Ok(None);
    }
    let chain = CertificateDer::pem_file_iter(cert)
        .context("read Flit panel certificate chain")?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key).context("read Flit panel private key")?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .context("configure Flit panel TLS")?;
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

pub struct HttpsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    handshakes: JoinSet<Option<(TlsStream<TcpStream>, SocketAddr)>>,
}

impl HttpsListener {
    pub fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            tcp,
            acceptor,
            handshakes: JoinSet::new(),
        }
    }
}

impl Listener for HttpsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        loop {
            tokio::select! {
                (socket, peer) = Listener::accept(&mut self.tcp), if self.handshakes.len() < 64 => {
                    let acceptor = self.acceptor.clone();
                    self.handshakes.spawn(async move {
                        let tls = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(socket)).await.ok()?.ok()?;
                        Some((tls, peer))
                    });
                }
                completed = self.handshakes.join_next(), if !self.handshakes.is_empty() => {
                    if let Some(Ok(Some(connection))) = completed {
                        return connection;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}
