use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

struct CertificateFixture(PathBuf);

impl CertificateFixture {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "vectis-tls-provider-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let fixture = Self(path);
        std::fs::write(
            fixture.0.join("openssl.cnf"),
            concat!(
                "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=server\n",
                "[subject]\nCN=localhost\n[server]\nsubjectAltName=DNS:localhost\n",
                "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n",
                "keyUsage=critical,digitalSignature,keyEncipherment\n",
            ),
        )
        .unwrap();
        let output = Command::new("openssl")
            .current_dir(&fixture.0)
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "3650",
                "-config",
                "openssl.cnf",
                "-extensions",
                "server",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ])
            .output()
            .expect("OpenSSL is required by the TLS laboratory");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture
    }

    fn certificate(&self) -> CertificateDer<'static> {
        CertificateDer::from_pem_file(self.0.join("cert.pem")).unwrap()
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate()).unwrap();
        roots
    }

    fn server_config(
        &self,
        classical_only: bool,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> ServerConfig {
        let mut provider = (**rustls::crypto::CryptoProvider::get_default().unwrap()).clone();
        if classical_only {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        }
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.certificate()],
                PrivateKeyDer::from_pem_file(self.0.join("key.pem")).unwrap(),
            )
            .unwrap()
    }

    fn client_config(
        &self,
        trusted: bool,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> ClientConfig {
        ClientConfig::builder_with_provider(Arc::clone(
            rustls::crypto::CryptoProvider::get_default().unwrap(),
        ))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(if trusted {
            self.roots()
        } else {
            RootCertStore::empty()
        })
        .with_no_client_auth()
    }
}

impl Drop for CertificateFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct ExpiredClock;

impl rustls::time_provider::TimeProvider for ExpiredClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            4_102_444_800,
        )))
    }
}

fn handshake(
    client: ClientConfig,
    server: ServerConfig,
    hostname: &'static str,
) -> Result<(rustls::ProtocolVersion, NamedGroup), rustls::Error> {
    let mut client =
        ClientConnection::new(Arc::new(client), ServerName::try_from(hostname).unwrap()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    for _ in 0..16 {
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        server.read_tls(&mut std::io::Cursor::new(bytes)).unwrap();
        server.process_new_packets()?;
        let mut bytes = Vec::new();
        server.write_tls(&mut bytes).unwrap();
        client.read_tls(&mut std::io::Cursor::new(bytes)).unwrap();
        client.process_new_packets()?;
        if !client.is_handshaking() && !server.is_handshaking() {
            assert_eq!(client.protocol_version(), server.protocol_version());
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                server.negotiated_key_exchange_group().unwrap().name()
            );
            return Ok((
                client.protocol_version().unwrap(),
                client.negotiated_key_exchange_group().unwrap().name(),
            ));
        }
    }
    panic!("local handshake failed to complete");
}

async fn https_interoperability(fixture: &CertificateFixture) {
    let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(
        fixture.server_config(false, &rustls::version::TLS13),
    ));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = axum_server::Handle::new();
    let server_handle = handle.clone();
    let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let received = Arc::clone(&requests);
    let app = axum::Router::new().fallback(move || {
        received.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { axum::Json(serde_json::json!({"status":"ok", "keys":{}})) }
    });
    let server = tokio::spawn(async move {
        axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .handle(server_handle)
            .serve(app.into_make_service())
            .await
            .unwrap();
    });
    let trusted = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .tls_certs_only([reqwest::Certificate::from_der(fixture.certificate().as_ref()).unwrap()])
        .build()
        .unwrap();
    for (method, path) in [
        (reqwest::Method::GET, "/healthz/ready"),
        (reqwest::Method::POST, "/message"),
        (reqwest::Method::GET, "/pub/test"),
    ] {
        let response = trusted
            .request(method, format!("https://localhost:{port}{path}"))
            .json(&serde_json::json!({"synthetic":"test"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }
    let untrusted = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .tls_certs_only(std::iter::empty())
        .build()
        .unwrap();
    assert!(
        untrusted
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .unwrap_err()
            .is_connect()
    );
    assert!(
        trusted
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap_err()
            .is_connect()
    );
    let mut expired = fixture.client_config(true, &rustls::version::TLS13);
    expired.time_provider = Arc::new(ExpiredClock);
    let expired = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .use_preconfigured_tls(expired)
        .build()
        .unwrap();
    assert!(
        expired
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .unwrap_err()
            .is_connect()
    );
    let loader = vectis::core::config_loader::ConfigLoader::from_sources("", |name| match name {
        "VECTIS_MODE" => Some("prod".into()),
        "VECTIS_TLS_SKIP_VERIFY" => Some("false".into()),
        _ => None,
    })
    .unwrap();
    vectis::core::http_client::init(vectis::core::config::http_client_config(&loader).unwrap())
        .unwrap();
    let host = format!("localhost:{port}");
    assert!(
        vectis::core::http_client::post_remote_json::<_, serde_json::Value>(
            &host,
            "/message",
            &serde_json::json!({})
        )
        .await
        .is_err()
    );
    assert!(
        vectis::core::http_client::post_final_app_json::<_, serde_json::Value>(
            &host,
            "/delivery",
            &serde_json::json!({})
        )
        .await
        .is_err()
    );
    let command = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vectis"));
        command
            .env_clear()
            .current_dir(&fixture.0)
            .args(args)
            .env("VECTIS_MODE", "prod")
            .env("VECTIS_TLS_SKIP_VERIFY", "false")
            .env("VECTIS_API_URL", format!("https://{host}"))
            .env("VECTIS_LOG_TARGET", "file")
            .env("VECTIS_LOG_DIR", fixture.0.join("logs"))
            .env("VECTIS_CONFIG_PATH", fixture.0.join("config.json"));
        command
    };
    let mut health = command(&["health", "live", "--output", "json"]);
    let output = tokio::task::spawn_blocking(move || health.output().unwrap())
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot reach Vectis"));
    let mut init = command(&["config", "init"]);
    let output = tokio::task::spawn_blocking(move || init.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let kid = "a".repeat(64);
    let mut fetch = command(&[
        "config",
        "remote-routes",
        "add",
        "--name",
        "test-peer",
        "--remote-kid",
        &kid,
        "--remote-addr",
        &host,
        "--allowed-local-kid",
        "*",
    ]);
    let output = tokio::task::spawn_blocking(move || fetch.output().unwrap())
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("error sending request"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 3);
    handle.shutdown();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn aws_lc_provider_and_tls_interoperability_in_isolated_process() {
    const CHILD: &str = "VECTIS_TEST_TLS_PROVIDER_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "aws_lc_provider_and_tls_interoperability_in_isolated_process",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    vectis::core::tls::ensure_crypto_provider();
    vectis::core::tls::ensure_crypto_provider();
    let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
    assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    let fixture = CertificateFixture::new();
    for (version, classical_only, expected) in [
        (&rustls::version::TLS13, false, NamedGroup::X25519MLKEM768),
        (&rustls::version::TLS13, true, NamedGroup::X25519),
        (&rustls::version::TLS12, true, NamedGroup::X25519),
    ] {
        assert_eq!(
            handshake(
                fixture.client_config(true, version),
                fixture.server_config(classical_only, version),
                "localhost"
            )
            .unwrap(),
            (version.version, expected)
        );
    }
    for (trusted, hostname, expired) in [
        (false, "localhost", false),
        (true, "wrong.invalid", false),
        (true, "localhost", true),
    ] {
        let mut client = fixture.client_config(trusted, &rustls::version::TLS13);
        if expired {
            client.time_provider = Arc::new(ExpiredClock);
        }
        assert!(matches!(
            handshake(
                client,
                fixture.server_config(false, &rustls::version::TLS13),
                hostname
            ),
            Err(rustls::Error::InvalidCertificate(_))
        ));
    }
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(https_interoperability(&fixture));
}
