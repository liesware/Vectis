use super::*;
use crate::core::audit_chain::TestAudit;
use axum::http::Method;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::{Notify, oneshot};

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    state: HttpState,
    audit: TestAudit,
    _dir: TestDir,
}

impl Fixture {
    async fn new() -> Self {
        let dir = TestDir(std::env::temp_dir().join(format!(
            "vectis-audit-http-{}",
            hex::encode(crate::core::crypto::random_bytes(16).unwrap()),
        )));
        std::fs::create_dir(&dir.0).unwrap();
        let mut config = crate::core::config::test_app_config();
        config.sqlite_path = dir.0.join("test.db");
        let pool = sqlx::sqlite::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&config.sqlite_path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
        sqlx::raw_sql(include_str!("../../db/sqlite_schema.sql"))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let output =
            crate::ops::init::create_encrypted_init_output_json(&config.bootstrap_settings())
                .unwrap();
        let init_state = crate::ops::init::load_validated_init_state(
            &config.bootstrap_settings(),
            &output.json,
            &output.encryption_key_hex,
        )
        .unwrap();
        let internal_keys = Arc::new(Zeroizing::new(
            InternalDerivedKeysState::from_init_state(&init_state).unwrap(),
        ));
        config.api_key_hash = Zeroizing::new(internal_keys.api_key_hash(&"a".repeat(64)).unwrap());
        let storage = StorageState::new(&config).await.unwrap();
        let audit = TestAudit::new();
        let mut config_state = super::tests::test_config_state("127.0.0.1:1");
        config_state.tokenization_profiles =
            crate::core::tokenization::validate_tokenization_profiles(
                serde_json::from_value(json!([{
                    "name": "one-time", "kid": "b".repeat(64), "token_prefix": "tok_test",
                    "token_len": 32, "max_plaintext_len": 128, "one_time": true,
                }]))
                .unwrap(),
                |_| true,
                |_| {
                    Ok(crate::core::tokenization::DerivedTokenizationKeys {
                        hash_key: Zeroizing::new(vec![7; 32]),
                        data_key: Zeroizing::new(vec![9; 32]),
                        cipher_algorithm: "AES-256/GCM".into(),
                    })
                },
            )
            .unwrap();
        let state = HttpState::new(HttpStateInput {
            auth_state: auth::HttpAuthState::from_config(&config).unwrap(),
            config: Arc::new(config),
            init_state,
            internal_keys,
            storage,
            keys_db_state: Zeroizing::new(crate::ops::keys::test_keys_state_with_lifecycle(
                &"b".repeat(64),
                "active",
            )),
            config_state,
            started_at: "1782058090".into(),
            metrics_handle: None,
            audit_runtime: audit.runtime.clone(),
        });
        Self {
            state,
            audit,
            _dir: dir,
        }
    }

    async fn token(&self) -> (String, Value) {
        let config = self.state.config_snapshot().await;
        let profile = config
            .tokenization_profiles
            .get("one-time")
            .unwrap()
            .clone();
        let input = crate::ops::tokenization::validate_encode_input(
            crate::ops::tokenization::parse_encode_input(json!({
                "ref": "test", "profile": "one-time", "plaintext": "synthetic-plaintext",
            }))
            .unwrap(),
        )
        .unwrap();
        let record = self
            .state
            .with_keys_db_state(|keys| {
                crate::ops::tokenization::encode(crate::ops::tokenization::prepare_encode(
                    keys,
                    &"b".repeat(64),
                    profile,
                    input,
                )?)
            })
            .await
            .unwrap();
        self.state
            .storage()
            .save_token(&record.kid, &record.hashid, &record.data)
            .await
            .unwrap();
        let output = serde_json::to_value(record.output).unwrap();
        (
            record.hashid,
            json!({
                "ref": "decode", "kid": record.kid, "profile": "one-time", "token": output["token"],
            }),
        )
    }
}

struct Server {
    url: String,
    client: reqwest::Client,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Server {
    async fn new(app: Router) -> Self {
        crate::core::tls::ensure_crypto_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (shutdown, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        Self {
            url,
            client,
            shutdown,
            task,
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.url))
            .header("X-API-Key", "a".repeat(64))
    }

    async fn stop(self) {
        drop(self.client);
        self.shutdown.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

async fn assert_unavailable(response: reqwest::Response) {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-request-id"].len(), 32);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"error": "service unavailable"})
    );
}

#[tokio::test]
async fn metrics_contract_preserves_authorization_disabled_state_and_samples() {
    let recorder = crate::core::metrics::test_recorder();
    let handle = recorder.handle();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    for enabled in [true, false] {
        let mut fixture = Fixture::new().await;
        Arc::get_mut(&mut fixture.state.config)
            .unwrap()
            .metrics_enabled = enabled;
        if enabled {
            fixture.state.metrics_handle = Some(Arc::new(handle.clone()));
        }
        let hash = fixture
            .state
            .internal_keys
            .api_key_hash(&"c".repeat(64))
            .unwrap();
        let permissions = crate::core::permissions::validate_permission_clients(
            serde_json::from_value(json!([{
                "client": "without-metrics", "apikey_hash": hash, "status": "active",
                "permissions": [{"kid": "b".repeat(64), "actions": ["sign"]}],
            }]))
            .unwrap(),
            |_| true,
        )
        .unwrap();
        let mut config = super::tests::test_config_state("127.0.0.1:1");
        config.permissions = permissions;
        *fixture.state.config_state.write().await = Arc::new(Zeroizing::new(config));
        let server = Server::new(router(fixture.state.clone())).await;
        let path = format!("{}/metrics", server.url);
        assert_eq!(
            server.client.get(&path).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            server
                .client
                .get(&path)
                .header("X-API-Key", "c".repeat(64))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let response = server
            .request(Method::GET, "/metrics")
            .send()
            .await
            .unwrap();
        if enabled {
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()["content-type"],
                "text/plain; version=0.0.4"
            );
            let text = response.text().await.unwrap();
            assert!(text.lines().any(|line| line.starts_with("auth_total{")
                && line.contains("outcome=\"allow\"")
                && !line.starts_with('#')));
        } else {
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert!(response.bytes().await.unwrap().is_empty());
        }
        server.stop().await;
        fixture.audit.runtime.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn failed_audit_blocks_audited_routes_and_keeps_public_reads() {
    let recorder = crate::core::metrics::test_recorder();
    let handle = recorder.handle();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let fixture = Fixture::new().await;
    let (hashid, decode) = fixture.token().await;
    let server = Server::new(router(fixture.state.clone())).await;
    let mut public = Vec::new();
    for path in [
        "/healthz/live",
        "/healthz/startup",
        "/keys",
        &format!("/pub/{}", "b".repeat(64)),
    ] {
        let response = server.request(Method::GET, path).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        public.push((path.to_string(), response.json::<Value>().await.unwrap()));
    }
    let ready = server
        .request(Method::GET, "/healthz/ready")
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(ready.json::<Value>().await.unwrap()["status"], "ready");
    fixture.audit.poison().await;
    assert_unavailable(
        server
            .request(Method::GET, "/healthz/ready")
            .send()
            .await
            .unwrap(),
    )
    .await;

    let spec: Value = yaml_serde::from_str(include_str!("../../../doc/openapi.yaml")).unwrap();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in ["get", "post", "delete"] {
            if item.get(method).is_none()
                || (method == "get"
                    && (path.starts_with("/healthz/") || path == "/keys" || path == "/pub/{kid}"))
            {
                continue;
            }
            let path = path
                .replace("{kid}", &"b".repeat(64))
                .replace("{sender_kid}", &"b".repeat(64))
                .replace("{subject}", &"c".repeat(64));
            let response = server
                .request(
                    Method::from_bytes(method.to_uppercase().as_bytes()).unwrap(),
                    &path,
                )
                .header("Content-Type", "application/json")
                .body("{")
                .send()
                .await
                .unwrap();
            assert_unavailable(response).await;
        }
    }
    assert_unavailable(
        server
            .request(Method::POST, "/token/decode")
            .json(&decode)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert!(
        fixture
            .state
            .storage()
            .get_token(&"b".repeat(64), &hashid)
            .await
            .is_ok()
    );
    assert!(
        fixture
            .state
            .storage()
            .list_ops_keys()
            .await
            .unwrap()
            .is_empty()
    );
    for (path, expected) in public {
        let response = server.request(Method::GET, &path).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.json::<Value>().await.unwrap(), expected);
    }
    let metrics = handle.render();
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("http_requests_total{")
                && line.contains("endpoint=\"/token/decode\"")
                && line.contains("status=\"503\"")),
        "{metrics}"
    );
    assert!(
        !metrics.contains("auth_total"),
        "admission must precede authentication"
    );
    server.stop().await;
    assert!(fixture.audit.runtime.shutdown().await.is_err());
}

#[tokio::test]
async fn healthy_audit_keeps_one_time_decode_successful() {
    let fixture = Fixture::new().await;
    let (hashid, decode) = fixture.token().await;
    let server = Server::new(router(fixture.state.clone())).await;
    let response = server
        .request(Method::POST, "/token/decode")
        .json(&decode)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap()["plaintext"],
        "synthetic-plaintext"
    );
    assert!(
        fixture
            .state
            .storage()
            .get_token(&"b".repeat(64), &hashid)
            .await
            .is_err()
    );
    assert!(fixture.audit.runtime.is_available());
    server.stop().await;
    fixture.audit.runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn admitted_one_time_decode_can_commit_before_audit_failure_response() {
    let fixture = Fixture::new().await;
    let (hashid, decode) = fixture.token().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let pause = axum::middleware::from_fn({
        let entered = entered.clone();
        let release = release.clone();
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let entered = entered.clone();
            let release = release.clone();
            async move {
                entered.notify_one();
                release.notified().await;
                next.run(request).await
            }
        }
    });
    let app = Router::new()
        .route("/token/decode", post(token::decode_endpoint))
        .route_layer(pause)
        .route_layer(axum::middleware::from_fn_with_state(
            fixture.state.clone(),
            middleware::audit_admission,
        ))
        .layer(axum::middleware::from_fn_with_state(
            fixture.state.clone(),
            middleware::request_context,
        ))
        .with_state(fixture.state.clone());
    let server = Server::new(app).await;
    let request = server.request(Method::POST, "/token/decode").json(&decode);
    let response = tokio::spawn(async move { request.send().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    fixture.audit.poison().await;
    release.notify_one();
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"error": "internal server error"})
    );
    assert!(
        fixture
            .state
            .storage()
            .get_token(&"b".repeat(64), &hashid)
            .await
            .is_err()
    );
    server.stop().await;
    assert!(fixture.audit.runtime.shutdown().await.is_err());
}
