//! Replacing the server certificate while the server runs.

use std::{
    io::{self, Write},
    sync::mpsc,
    time::Instant,
};

use axum::body::{Body, BodyDataStream, Bytes};
use hyper::client::conn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{
    HandshakeKind,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tracing_subscriber::fmt::MakeWriter;

use super::*;

const RELOADED: &str = "The web server now uses the new certificate";
const RELOAD_FAILED: &str = "Failed to reload the certificate";
const RELOAD_BLOCKED: &str = "A certificate reload is still blocked at shutdown";
/// How long a test waits for something that is certain to happen.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long a shutdown may take: its limit of one second, and time to spare
/// for a busy machine.
const SHUTDOWN_PATIENCE: Duration = Duration::from_secs(5);
/// The pause of a slow client between two parts of a body. A body has enough
/// parts for the pauses to add up to more than the second a restart would
/// leave to a request.
const PAUSE: Duration = Duration::from_millis(500);
const SLOW_PARTS: usize = 4;
/// Larger than what the sockets and the HTTP/2 windows between the server and
/// a client that does not read can hold.
const LARGE_ANSWER_MIN_BYTES: usize = 15_000_000;

/// The captured log lines of one test.
#[derive(Clone)]
struct Logs(watch::Sender<Vec<String>>);

impl Logs {
    /// Captures every event on the current thread, which runs the whole test
    /// and its server, for as long as the returned guard lives.
    fn capture(level: tracing::Level) -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self(watch::Sender::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(level)
            .with_ansi(false)
            .without_time()
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (logs, guard)
    }

    fn matching(&self, text: &str) -> Vec<String> {
        self.0
            .borrow()
            .iter()
            .filter(|line| line.contains(text))
            .cloned()
            .collect()
    }

    fn count(&self, text: &str) -> usize {
        self.matching(text).len()
    }

    /// Waits until `count` lines contain `text`, and returns them.
    async fn wait_for(&self, text: &str, count: usize) -> anyhow::Result<Vec<String>> {
        let mut lines = self.0.subscribe();
        let enough = lines
            .wait_for(|lines| lines.iter().filter(|line| line.contains(text)).count() >= count);
        timeout(PATIENCE, enough)
            .await
            .with_context(|| format!("waiting for {count} lines with {text:?}"))??;
        let found = self.matching(text);
        assert_eq!(found.len(), count, "{found:?}");
        Ok(found)
    }
}

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let line = String::from_utf8_lossy(buf).into_owned();
        self.0.send_modify(|lines| lines.push(line));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Logs {
    type Writer = Self;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Http1,
    Http2,
}

impl Protocol {
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Http1 => b"http/1.1",
            Self::Http2 => b"h2",
        }
    }
}

/// A client certificate and what a client needs to use it. Connections of one
/// client share its TLS session store, so a later one tries to resume.
struct Client {
    tls: Arc<rustls::ClientConfig>,
    token: String,
}

impl Client {
    fn new(
        server: &TestServer,
        issuer: &Issuer<'_, KeyPair>,
        protocol: Protocol,
    ) -> anyhow::Result<Self> {
        let (cert, key) = build_client_cert(issuer, SERVICE_DNS)?;
        let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
        let mut tls = client_tls_builder(server, rustls::crypto::aws_lc_rs::default_provider())?
            .with_client_auth_cert(vec![cert.der().clone()], key_der.into())?;
        tls.alpn_protocols = vec![protocol.alpn().to_vec()];
        Ok(Self {
            tls: Arc::new(tls),
            token: sign_context_jwt(&key.serialize_der())?,
        })
    }

    async fn connect(&self, server: &TestServer) -> anyhow::Result<Connection> {
        let tls = tls_connect(server, Arc::clone(&self.tls)).await?;
        let session = tls.get_ref().1;
        let leaf = session
            .peer_certificates()
            .and_then(|certs| certs.first())
            .context("the server presents a certificate")?
            .clone()
            .into_owned();
        let handshake = session.handshake_kind().context("the handshake is done")?;
        let alpn = session.alpn_protocol().map(<[u8]>::to_vec);

        let io = TokioIo::new(tls);
        let mut driver = JoinSet::new();
        let sender = if alpn.as_deref() == Some(Protocol::Http2.alpn()) {
            let (sender, connection) = conn::http2::handshake(TokioExecutor::new(), io).await?;
            driver.spawn(connection);
            Sender::Http2(sender)
        } else {
            let (sender, connection) = conn::http1::handshake(io).await?;
            driver.spawn(connection);
            Sender::Http1(sender)
        };
        Ok(Connection {
            sender,
            token: self.token.clone(),
            served: leaf,
            handshake,
            _driver: driver,
        })
    }

    /// Connects and has a small request answered. With TLS 1.3 a client learns
    /// only from the answer whether the server accepts its certificate.
    async fn exchange(&self, server: &TestServer) -> anyhow::Result<Connection> {
        let mut connection = self.connect(server).await?;
        connection.ping(server).await?;
        Ok(connection)
    }
}

fn client_tls_builder(
    server: &TestServer,
    provider: rustls::crypto::CryptoProvider,
) -> anyhow::Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server.ca_cert.der().clone())?;
    Ok(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots),
    )
}

async fn tls_connect(
    server: &TestServer,
    config: Arc<rustls::ClientConfig>,
) -> anyhow::Result<TlsStream<TcpStream>> {
    let socket = TcpSocket::new_v4()?;
    // Keeps what a slow client has not read yet on the server's side.
    socket.set_recv_buffer_size(64 * 1024)?;
    let tcp = socket.connect(address(server)?).await.context("connect")?;
    TlsConnector::from(config)
        .connect(ServerName::IpAddress(LOCALHOST_IP.into()), tcp)
        .await
        .context("TLS handshake")
}

fn address(server: &TestServer) -> anyhow::Result<SocketAddr> {
    let url: http::Uri = server.url.parse()?;
    Ok(url
        .authority()
        .context("read authority")?
        .as_str()
        .parse()?)
}

enum Sender {
    Http1(conn::http1::SendRequest<Body>),
    Http2(conn::http2::SendRequest<Body>),
}

struct Connection {
    sender: Sender,
    token: String,
    served: CertificateDer<'static>,
    handshake: HandshakeKind,
    _driver: JoinSet<hyper::Result<()>>,
}

impl Connection {
    async fn post(
        &mut self,
        url: &str,
        content_type: &str,
        body: Body,
    ) -> anyhow::Result<http::Response<Body>> {
        let uri: http::Uri = url.parse()?;
        let host = uri.authority().context("read authority")?.to_string();
        let request = http::Request::post(uri)
            .header(http::header::HOST, host)
            .header(http::header::CONTENT_TYPE, content_type)
            .header(
                http::header::AUTHORIZATION,
                format!("Bearer {}", self.token),
            )
            .body(body)?;
        let response = match &mut self.sender {
            Sender::Http1(sender) => {
                sender.ready().await?;
                sender.send_request(request).await?
            }
            Sender::Http2(sender) => {
                sender.ready().await?;
                sender.send_request(request).await?
            }
        };
        Ok(response.map(Body::new))
    }

    async fn query(&mut self, server: &TestServer, query: &str) -> anyhow::Result<BodyDataStream> {
        let body = serde_json::to_vec(&json!({ "query": query }))?;
        let response = self
            .post(&server.url, "application/json", body.into())
            .await?;
        assert_eq!(response.status(), http::StatusCode::OK);
        Ok(response.into_body().into_data_stream())
    }

    async fn ping(&mut self, server: &TestServer) -> anyhow::Result<()> {
        let mut answer = Vec::new();
        let mut body = self.query(server, GRAPHQL_QUERY).await?;
        read_rest(&mut body, &mut answer).await?;
        assert_eq!(answer, br#"{"data":{"__typename":"Query"}}"#);
        Ok(())
    }
}

/// Appends the next part of `body` to `read`. Returns `false` at its end.
async fn read_part(body: &mut BodyDataStream, read: &mut Vec<u8>) -> anyhow::Result<bool> {
    let Some(part) = body.next().await else {
        return Ok(false);
    };
    read.extend_from_slice(&part?);
    Ok(true)
}

async fn read_rest(body: &mut BodyDataStream, read: &mut Vec<u8>) -> anyhow::Result<()> {
    while read_part(body, read).await? {}
    Ok(())
}

/// A query whose answer has more than [`LARGE_ANSWER_MIN_BYTES`] bytes: the
/// description of the whole schema, many times over.
fn large_query() -> String {
    const COPIES: usize = 24;

    const SCHEMA: &str = "__schema { types { \
         name description \
         fields { name description args { name description } \
         type { name kind ofType { name kind } } } \
         inputFields { name description } \
         enumValues { name description } } }";

    let copies: Vec<String> = (0..COPIES).map(|n| format!("c{n}: {SCHEMA}")).collect();
    format!("{{ {} }}", copies.join(" "))
}

/// Accepts every package, and shows how much of it has arrived.
struct RecordingPackageStore(watch::Sender<Vec<u8>>);

#[async_trait]
impl PackageStoreReceiver for RecordingPackageStore {
    async fn accept_package(
        &self,
        _permitted_package_ids: &[&str],
        mut body: IngressStream,
    ) -> Result<AcceptedPackage, PackageIngestError> {
        while let Some(item) = body.next().await {
            let part = item.map_err(|error| match error {
                IngressStreamError::TooLarge { .. } => PackageIngestError::TooLarge,
                IngressStreamError::Transport(_) => PackageIngestError::Transport,
            })?;
            self.0.send_modify(|all| all.extend_from_slice(&part));
        }
        Ok(AcceptedPackage {
            package_id: "a-package".to_string(),
            build: BuildId {
                version: "1.0.0".to_string(),
                commit: "0".repeat(40),
            },
        })
    }
}

/// Hands out the paths it was last given, and can hold one reload up between
/// the moment it learned the paths and the moment it reads the files.
struct GatedCertManager {
    files: Mutex<(PathBuf, PathBuf)>,
    gate: Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>>,
}

impl GatedCertManager {
    fn new(files: (PathBuf, PathBuf)) -> Self {
        Self {
            files: Mutex::new(files),
            gate: Mutex::new(None),
        }
    }

    fn set_files(&self, files: (PathBuf, PathBuf)) {
        *self.files.lock().unwrap() = files;
    }

    /// Holds up the next reload. The receiver tells when it has begun, and it
    /// goes on when the sender is used or dropped, or after [`PATIENCE`].
    fn hold_next_reload(&self) -> (oneshot::Receiver<()>, mpsc::Sender<()>) {
        let (begun, has_begun) = oneshot::channel();
        let (release, released) = mpsc::channel();
        *self.gate.lock().unwrap() = Some((begun, released));
        (has_begun, release)
    }
}

impl CertManager for GatedCertManager {
    fn cert_path(&self) -> Result<PathBuf, anyhow::Error> {
        Ok(self.files.lock().unwrap().0.clone())
    }

    fn key_path(&self) -> Result<PathBuf, anyhow::Error> {
        let path = self.files.lock().unwrap().1.clone();
        let gate = self.gate.lock().unwrap().take();
        if let Some((begun, released)) = gate {
            let _ = begun.send(());
            let _ = released.recv_timeout(PATIENCE);
        }
        Ok(path)
    }

    fn update_certificate(
        &self,
        _cert: String,
        _key: String,
    ) -> Result<Vec<review_web::graphql::ParsedCertificate>, anyhow::Error> {
        Ok(Vec::new())
    }
}

fn pem_files(server: &TestServer, name: &str) -> (PathBuf, PathBuf) {
    let dir = server.cert_dir.path();
    (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    )
}

/// Writes a new server certificate and its key, and returns both.
fn write_server_cert(
    server: &TestServer,
    name: &str,
) -> anyhow::Result<(CertificateDer<'static>, KeyPair)> {
    let (cert, key) = build_server_cert(&server.issuer, LOCALHOST_IP)?;
    let (cert_path, key_path) = pem_files(server, name);
    std::fs::write(cert_path, cert.pem())?;
    std::fs::write(key_path, key.serialize_pem())?;
    Ok((cert.der().clone(), key))
}

/// Replaces the files the server reads at a reload.
fn renew_server_cert(server: &TestServer) -> anyhow::Result<CertificateDer<'static>> {
    Ok(write_server_cert(server, "server")?.0)
}

/// Waits until `server` answers `client`.
async fn wait_until_ready(server: &TestServer, client: &Client) -> anyhow::Result<Connection> {
    for _ in 0..400 {
        if let Ok(connection) = client.exchange(server).await {
            return Ok(connection);
        }
        sleep(Duration::from_millis(20)).await;
    }
    anyhow::bail!("the server does not answer")
}

/// Shuts `server` down and checks that it takes no longer than it may.
async fn shut_down(server: &TestServer) -> anyhow::Result<()> {
    let started = Instant::now();
    server.shutdown.notify_one();
    timeout(PATIENCE, server.shutdown.notified())
        .await
        .context("the server shuts down")?;
    assert!(
        started.elapsed() < SHUTDOWN_PATIENCE,
        "{:?}",
        started.elapsed()
    );
    assert!(TcpStream::connect(address(server)?).await.is_err());
    Ok(())
}

async fn a_slow_answer_outlives_a_reload(protocol: Protocol) -> anyhow::Result<()> {
    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let server = start_test_server()?;
    let client = Client::new(&server, &server.issuer, protocol)?;
    let query = large_query();

    let mut undisturbed = wait_until_ready(&server, &client).await?;
    let mut expected = Vec::new();
    let mut body = undisturbed.query(&server, &query).await?;
    read_rest(&mut body, &mut expected).await?;
    assert!(
        expected.len() > LARGE_ANSWER_MIN_BYTES,
        "{}",
        expected.len()
    );

    let mut connection = client.connect(&server).await?;
    let mut answer = Vec::new();
    let mut body = connection.query(&server, &query).await?;
    assert!(read_part(&mut body, &mut answer).await?);

    let renewed = renew_server_cert(&server)?;
    server.tls_reload.notify_waiters();
    logs.wait_for(RELOADED, 1).await?;
    for _ in 0..SLOW_PARTS {
        sleep(PAUSE).await;
        assert!(read_part(&mut body, &mut answer).await?);
    }
    read_rest(&mut body, &mut answer).await?;
    assert!(
        answer == expected,
        "{} of {} bytes",
        answer.len(),
        expected.len()
    );

    // The connection itself stays in use too.
    connection.ping(&server).await?;
    assert_ne!(connection.served, renewed);
    assert_eq!(client.exchange(&server).await?.served, renewed);
    shut_down(&server).await
}

#[tokio::test]
async fn a_slow_http1_answer_outlives_a_reload() -> anyhow::Result<()> {
    a_slow_answer_outlives_a_reload(Protocol::Http1).await
}

#[tokio::test]
async fn a_slow_http2_answer_outlives_a_reload() -> anyhow::Result<()> {
    a_slow_answer_outlives_a_reload(Protocol::Http2).await
}

async fn a_slow_upload_outlives_a_reload(protocol: Protocol) -> anyhow::Result<()> {
    const PART: &[u8] = b"part of a package ";

    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let received = watch::Sender::new(Vec::new());
    let mut arrived = received.subscribe();
    let server = start_configured_test_server(StubHostOnboarder, |config| {
        config.package_store = Arc::new(RecordingPackageStore(received));
        Ok(())
    })?;
    let client = Client::new(&server, &server.issuer, protocol)?;
    let mut connection = wait_until_ready(&server, &client).await?;

    let (parts, body) = futures::channel::mpsc::unbounded::<Result<Bytes, io::Error>>();
    parts.unbounded_send(Ok(Bytes::from_static(PART)))?;
    let upload = connection.post(
        &server.upload_url,
        "application/octet-stream",
        Body::from_stream(body),
    );
    let disturb = async {
        timeout(PATIENCE, arrived.wait_for(|all| !all.is_empty())).await??;
        let renewed = renew_server_cert(&server)?;
        server.tls_reload.notify_waiters();
        logs.wait_for(RELOADED, 1).await?;
        for _ in 0..SLOW_PARTS {
            sleep(PAUSE).await;
            parts.unbounded_send(Ok(Bytes::from_static(PART)))?;
        }
        drop(parts);
        anyhow::Ok(renewed)
    };
    let (response, renewed) = tokio::join!(upload, disturb);

    let renewed = renewed?;
    assert_eq!(response?.status(), http::StatusCode::OK);
    assert_eq!(*arrived.borrow(), PART.repeat(1 + SLOW_PARTS));
    assert_eq!(client.exchange(&server).await?.served, renewed);
    shut_down(&server).await
}

#[tokio::test]
async fn a_slow_http1_upload_outlives_a_reload() -> anyhow::Result<()> {
    a_slow_upload_outlives_a_reload(Protocol::Http1).await
}

#[tokio::test]
async fn a_slow_http2_upload_outlives_a_reload() -> anyhow::Result<()> {
    a_slow_upload_outlives_a_reload(Protocol::Http2).await
}

#[tokio::test]
async fn no_connection_is_refused_across_reloads() -> anyhow::Result<()> {
    const RELOADS: usize = 5;

    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let server = start_test_server()?;
    // Its certificate is from before every reload.
    let client = Client::new(&server, &server.issuer, Protocol::Http1)?;
    let mut current = wait_until_ready(&server, &client).await?.served;

    for reload in 1..=RELOADS {
        let renewed = renew_server_cert(&server)?;
        server.tls_reload.notify_waiters();
        loop {
            let done = logs.count(RELOADED) == reload;
            let leaf = client.exchange(&server).await?.served;
            if done {
                assert_eq!(leaf, renewed);
                break;
            }
            assert!(leaf == current || leaf == renewed);
        }
        current = renewed;
    }
    assert_eq!(logs.count("ERROR"), 0);

    // What the server accepts is the same as before.
    let http2 = Client::new(&server, &server.issuer, Protocol::Http2)?;
    let connection = http2.exchange(&server).await?;
    assert!(matches!(connection.sender, Sender::Http2(_)));
    let x25519_only = build_x25519_only_client(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
    let refused = x25519_only.get(&server.url).send().await;
    assert!(refused.is_err_and(|e| e.is_connect()));
    let without_certificate = build_client_without_identity(&server.ca_cert)?;
    assert!(without_certificate.get(&server.url).send().await.is_err());

    shut_down(&server).await
}

#[tokio::test]
async fn a_reload_replaces_the_trusted_cas() -> anyhow::Result<()> {
    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let server = start_test_server()?;
    let (added_ca, added_issuer) = build_ca()?;
    let ca_path = server.cert_dir.path().join("ca.pem");
    let first = Client::new(&server, &server.issuer, Protocol::Http1)?;
    let added = Client::new(&server, &added_issuer, Protocol::Http1)?;
    wait_until_ready(&server, &first).await?;
    assert!(added.exchange(&server).await.is_err());

    std::fs::write(
        &ca_path,
        format!("{}{}", server.ca_cert.pem(), added_ca.pem()),
    )?;
    server.tls_reload.notify_waiters();
    logs.wait_for(RELOADED, 1).await?;
    added.exchange(&server).await?;
    first.exchange(&server).await?;
    // The client holds a session that the server would resume without looking
    // at the certificate again.
    let mut open = first.exchange(&server).await?;
    assert_eq!(open.handshake, HandshakeKind::Resumed);

    std::fs::write(&ca_path, added_ca.pem())?;
    server.tls_reload.notify_waiters();
    logs.wait_for(RELOADED, 2).await?;
    assert!(first.exchange(&server).await.is_err());
    added.exchange(&server).await?;
    open.ping(&server).await?;

    shut_down(&server).await
}

/// Makes the files of a running server unusable. Returns what the error says.
type Break = fn(&TestServer) -> anyhow::Result<&'static str>;

#[tokio::test]
async fn unusable_files_leave_the_previous_certificate_in_use() -> anyhow::Result<()> {
    const BREAKS: [Break; 10] = [
        |server| {
            std::fs::remove_file(pem_files(server, "server").0)?;
            Ok("server.pem")
        },
        |server| {
            std::fs::remove_file(pem_files(server, "server").1)?;
            Ok("server.key")
        },
        |server| {
            std::fs::write(pem_files(server, "server").0, "not a certificate")?;
            Ok("no certificate found in ")
        },
        |server| {
            std::fs::write(pem_files(server, "server").1, "not a key")?;
            Ok("no supported private key found in ")
        },
        |server| {
            let (_, other_key) = build_server_cert(&server.issuer, LOCALHOST_IP)?;
            std::fs::write(pem_files(server, "server").1, other_key.serialize_pem())?;
            Ok("KeyMismatch")
        },
        |server| {
            // A key beside the certificate, in a file that lost its line
            // breaks: the PEM parser quotes the whole line.
            let (cert_path, key_path) = pem_files(server, "server");
            let key = std::fs::read_to_string(key_path)?.replace('\n', "");
            std::fs::write(cert_path, key)?;
            Ok("is not valid PEM")
        },
        |server| {
            std::fs::remove_file(server.cert_dir.path().join("ca.pem"))?;
            Ok("ca.pem")
        },
        |server| {
            std::fs::write(server.cert_dir.path().join("ca.pem"), "not a CA")?;
            Ok("no CA certificate found in ")
        },
        |server| {
            std::fs::write(server.cert_dir.path().join("second-ca.pem"), "not a CA")?;
            Ok("second-ca.pem")
        },
        |server| {
            // Valid PEM around something that is no certificate.
            let pem = "-----BEGIN CERTIFICATE-----\nbm90IGEgQ0E=\n-----END CERTIFICATE-----\n";
            std::fs::write(server.cert_dir.path().join("second-ca.pem"), pem)?;
            Ok("unusable CA certificate in ")
        },
    ];

    let (logs, _guard) = Logs::capture(tracing::Level::TRACE);
    let (second_ca, _) = build_ca()?;
    let server = start_configured_test_server(StubHostOnboarder, |config| {
        let first = config.ca_certs.first().context("the suite's CA")?;
        let second = first.with_file_name("second-ca.pem");
        std::fs::write(&second, second_ca.pem())?;
        config.ca_certs.push(second);
        Ok(())
    })?;
    let client = Client::new(&server, &server.issuer, Protocol::Http1)?;
    let mut current = wait_until_ready(&server, &client).await?.served;

    let mut keys = Vec::new();
    for (n, break_files) in (1..).zip(BREAKS) {
        let (_, key) = write_server_cert(&server, "server")?;
        keys.push(key);
        let reason = break_files(&server)?;
        server.tls_reload.notify_waiters();
        let errors = logs.wait_for(RELOAD_FAILED, n).await?;
        let error = errors.last().context("the error of this reload")?;
        assert!(error.trim_start().starts_with("ERROR"), "{error}");
        assert!(error.contains(reason), "{error}");
        assert_eq!(client.exchange(&server).await?.served, current);

        std::fs::write(server.cert_dir.path().join("ca.pem"), server.ca_cert.pem())?;
        std::fs::write(
            server.cert_dir.path().join("second-ca.pem"),
            second_ca.pem(),
        )?;
        let (repaired, key) = write_server_cert(&server, "server")?;
        keys.push(key);
        server.tls_reload.notify_waiters();
        logs.wait_for(RELOADED, n).await?;
        assert_eq!(client.exchange(&server).await?.served, repaired);
        current = repaired;
    }

    for key in keys {
        let pem = key.serialize_pem();
        for line in pem.lines().filter(|line| !line.starts_with("-----")) {
            assert_eq!(logs.count(line), 0, "a key is in the log");
        }
    }
    shut_down(&server).await
}

/// Starts a server with a [`GatedCertManager`].
fn start_gated_server() -> anyhow::Result<(TestServer, Arc<GatedCertManager>)> {
    let mut gated = None;
    let server = start_configured_test_server(StubHostOnboarder, |config| {
        let files = (
            config.cert_manager.cert_path()?,
            config.cert_manager.key_path()?,
        );
        let manager = Arc::new(GatedCertManager::new(files));
        config.cert_manager = manager.clone();
        gated = Some(manager);
        Ok(())
    })?;
    Ok((server, gated.context("the server was configured")?))
}

#[tokio::test]
async fn a_signal_during_a_reload_leads_to_another() -> anyhow::Result<()> {
    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let (server, manager) = start_gated_server()?;
    let client = Client::new(&server, &server.issuer, Protocol::Http1)?;
    let first = wait_until_ready(&server, &client).await?.served;
    write_server_cert(&server, "second")?;
    let (third, _) = write_server_cert(&server, "third")?;

    manager.set_files(pem_files(&server, "second"));
    let (begun, release) = manager.hold_next_reload();
    server.tls_reload.notify_waiters();
    timeout(PATIENCE, begun).await??;
    // This reload has already been told to read the second certificate.
    manager.set_files(pem_files(&server, "third"));
    server.tls_reload.notify_waiters();
    // The server goes on answering in the meantime.
    assert_eq!(client.exchange(&server).await?.served, first);
    assert_eq!(logs.count(RELOADED), 0);

    release.send(())?;
    logs.wait_for(RELOADED, 2).await?;
    assert_eq!(client.exchange(&server).await?.served, third);
    shut_down(&server).await
}

/// Starts a server and signals it to shut down while a reload is blocked. The
/// reload stays so until the returned sender is used or dropped.
async fn shut_down_during_a_reload(logs: &Logs) -> anyhow::Result<mpsc::Sender<()>> {
    let (server, manager) = start_gated_server()?;
    let client = Client::new(&server, &server.issuer, Protocol::Http1)?;
    wait_until_ready(&server, &client).await?;

    let (begun, release) = manager.hold_next_reload();
    server.tls_reload.notify_waiters();
    timeout(PATIENCE, begun).await??;
    shut_down(&server).await?;
    logs.wait_for(RELOAD_BLOCKED, 1).await?;
    Ok(release)
}

#[test]
fn a_blocked_reload_holds_up_neither_the_shutdown_nor_the_runtime() -> anyhow::Result<()> {
    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let release = runtime.block_on(shut_down_during_a_reload(&logs))?;

    // Waits for every task of the runtime, blocking ones included.
    let started = Instant::now();
    drop(runtime);
    assert!(
        started.elapsed() < SHUTDOWN_PATIENCE,
        "{:?}",
        started.elapsed()
    );
    // The reload was blocked until here.
    release.send(())?;
    Ok(())
}

async fn a_shutdown_ends_with_a_request_open(reload: bool) -> anyhow::Result<()> {
    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let server = start_test_server()?;
    let client = Client::new(&server, &server.issuer, Protocol::Http1)?;
    let mut connection = wait_until_ready(&server, &client).await?;
    let mut answer = Vec::new();
    let mut body = connection.query(&server, &large_query()).await?;
    assert!(read_part(&mut body, &mut answer).await?);

    if reload {
        renew_server_cert(&server)?;
        server.tls_reload.notify_waiters();
        logs.wait_for(RELOADED, 1).await?;
    }
    shut_down(&server).await?;
    // The request was still open: its answer is cut off.
    assert!(read_rest(&mut body, &mut answer).await.is_err());
    Ok(())
}

#[tokio::test]
async fn a_shutdown_ends_with_a_request_open_without_a_reload() -> anyhow::Result<()> {
    a_shutdown_ends_with_a_request_open(false).await
}

#[tokio::test]
async fn a_shutdown_ends_with_a_request_open_after_a_reload() -> anyhow::Result<()> {
    a_shutdown_ends_with_a_request_open(true).await
}

#[tokio::test]
async fn unusable_files_at_the_start_end_the_server() -> anyhow::Result<()> {
    let (logs, _guard) = Logs::capture(tracing::Level::INFO);
    let server = start_configured_test_server(StubHostOnboarder, |config| {
        std::fs::remove_file(config.cert_manager.key_path()?)?;
        Ok(())
    })?;
    let died = logs.wait_for("Web server died", 1).await?;
    assert!(
        died.iter().all(|line| line.contains("server.key")),
        "{died:?}"
    );
    assert!(TcpStream::connect(address(&server)?).await.is_err());
    Ok(())
}
