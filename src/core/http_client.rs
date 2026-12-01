use crate::core::{config, validation};
use crate::error::DynError;
use reqwest::StatusCode;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::warn;

struct HttpClientState {
    client: reqwest::Client,
    config: config::HttpClientConfig,
}

static HTTP_CLIENT: OnceLock<HttpClientState> = OnceLock::new();

pub async fn post_remote_json<TRequest, TResponse>(
    host: &str,
    path: &str,
    body: &TRequest,
) -> Result<TResponse, DynError>
where
    TRequest: Serialize,
    TResponse: DeserializeOwned,
{
    let state = client_state()?;
    let url = http_url(&state.config.remote_scheme, host, path)?;
    let response = state.client.post(url).json(body).send().await?;
    let response = ensure_success(host, response).await?;

    read_bounded_json(response).await
}

pub async fn post_final_app_json<TRequest, TResponse>(
    host: &str,
    path: &str,
    body: &TRequest,
) -> Result<TResponse, DynError>
where
    TRequest: Serialize,
    TResponse: DeserializeOwned,
{
    let state = client_state()?;
    let url = http_url(&state.config.final_app_scheme, host, path)?;
    let response = state.client.post(url).json(body).send().await?;
    let response = ensure_success(host, response).await?;

    read_bounded_json(response).await
}

async fn read_bounded_json<T: DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, DynError> {
    let limit = config::INTERNAL_HTTP_MAX_SIZE;
    let too_large = || crate::error::internal("remote HTTP response exceeds maximum allowed size");
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(too_large());
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|err| {
        crate::error::internal(format!(
            "invalid remote JSON response at line {} column {}",
            err.line(),
            err.column()
        ))
    })
}

fn client_state() -> Result<&'static HttpClientState, DynError> {
    HTTP_CLIENT
        .get()
        .ok_or_else(|| crate::error::internal("HTTP client not initialized"))
}

pub fn init(config: config::HttpClientConfig) -> Result<(), DynError> {
    if config.mode == "prod" && config.tls_skip_verify {
        warn!("VECTIS_TLS_SKIP_VERIFY=true; outbound TLS certificate verification is disabled");
    }

    let client = build_runtime_http_client(runtime_http_timeout(), config.tls_skip_verify)?;
    let _ = HTTP_CLIENT.set(HttpClientState { client, config });

    Ok(())
}

fn runtime_http_timeout() -> Duration {
    Duration::from_secs(config::INTERNAL_HTTP_TIMEOUT_SEC)
}

fn build_runtime_http_client(
    timeout: Duration,
    tls_skip_verify: bool,
) -> Result<reqwest::Client, DynError> {
    crate::core::tls::ensure_crypto_provider();
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .tls_danger_accept_invalid_certs(tls_skip_verify)
        .build()?)
}

fn http_url(scheme: &str, host: &str, path: &str) -> Result<String, DynError> {
    config::validate_http_scheme(scheme)?;
    validation::validate_host_port("http_host", host)?;
    config::validate_http_path_field("http_path", path)?;

    Ok(format!("{scheme}://{host}{path}"))
}

async fn ensure_success(
    host: &str,
    response: reqwest::Response,
) -> Result<reqwest::Response, DynError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }

    warn!(
        host = %host,
        status_code = status.as_u16(),
        "remote HTTP request returned non-success status"
    );

    Err(error_for_status(status))
}

fn error_for_status(status: StatusCode) -> DynError {
    let message = format!("remote HTTP request failed with status {}", status.as_u16());
    match status.as_u16() {
        400 => crate::error::invalid_input(message),
        401 | 403 => crate::error::forbidden(message),
        404 => crate::error::not_found(message),
        _ => crate::error::internal(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use std::net::SocketAddr;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    async fn start_test_server() -> (
        axum_server::Handle<SocketAddr>,
        JoinHandle<std::io::Result<()>>,
        SocketAddr,
    ) {
        let app = Router::new().route("/fast", get(|| async { "ok" })).route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                "late"
            }),
        );
        start_test_server_with_app(app).await
    }

    async fn start_test_server_with_app(
        app: Router,
    ) -> (
        axum_server::Handle<SocketAddr>,
        JoinHandle<std::io::Result<()>>,
        SocketAddr,
    ) {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("test server listener must bind");
        listener
            .set_nonblocking(true)
            .expect("test server listener must be nonblocking");
        let addr = listener
            .local_addr()
            .expect("test server listener must report its address");
        let handle = axum_server::Handle::new();
        let server_handle = handle.clone();
        let server_task = tokio::spawn(async move {
            axum_server::from_tcp(listener)?
                .handle(server_handle)
                .serve(app.into_make_service())
                .await
        });

        (handle, server_task, addr)
    }

    async fn start_response_server(
        status: StatusCode,
        body: axum::body::Body,
        advertised_length: Option<usize>,
    ) -> (
        axum_server::Handle<SocketAddr>,
        JoinHandle<std::io::Result<()>>,
        SocketAddr,
    ) {
        let body = std::sync::Arc::new(std::sync::Mutex::new(Some(body)));
        let app = Router::new().fallback(move || {
            let body = body.lock().unwrap().take().expect("one request per server");
            async move {
                let mut response = axum::http::Response::builder().status(status);
                if let Some(length) = advertised_length {
                    response = response.header(axum::http::header::CONTENT_LENGTH, length);
                }
                response.body(body).unwrap()
            }
        });
        start_test_server_with_app(app).await
    }

    fn peer_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "status": "accepted", "sender_kid": "a".repeat(64), "recipient_kid": "b".repeat(64),
            "local_cipher": {"alg": "AES-256/GCM", "nonce": "00", "aad": "test", "ct": "sensitive-canary"},
        })).unwrap()
    }

    async fn read_peer_or_final_app(
        peer: bool,
        response: reqwest::Response,
    ) -> Result<(), DynError> {
        if peer {
            let output: crate::ops::message::ReceiveMessageOutput =
                read_bounded_json(response).await?;
            assert_eq!(output.status, "accepted");
            assert_eq!(output.local_cipher.ct, "sensitive-canary");
        } else {
            let output: serde_json::Value = read_bounded_json(response).await?;
            assert_eq!(output["status"], "accepted");
            assert_eq!(output["local_cipher"]["ct"], "sensitive-canary");
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_deliveries_never_follow_redirects() {
        use axum::routing::{any, post};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let forwarded = Arc::new(AtomicUsize::new(0));
        let target_requests = Arc::clone(&forwarded);
        let target_app = Router::new().fallback(move || {
            target_requests.fetch_add(1, Ordering::SeqCst);
            async { peer_json() }
        });
        let (target_handle, target_task, target_addr) =
            start_test_server_with_app(target_app).await;
        let client = build_runtime_http_client(Duration::from_secs(5), false).unwrap();
        for peer in [true, false] {
            let request_body = if peer {
                serde_json::json!({"signature": "synthetic-envelope", "message": "sensitive-envelope-canary"})
            } else {
                serde_json::json!({"message": {"ctx": "sensitive-ciphertext-canary", "nonce": "00", "aad": "test", "variant": "AES-256/GCM"}})
            };
            for code in [200, 301, 302, 303, 307, 308] {
                // Test relative same-origin, absolute cross-origin and absent Location.
                let locations = if code == 200 {
                    vec![None]
                } else {
                    vec![
                        Some("/redirect-target".to_owned()),
                        Some(format!("http://{target_addr}/redirect-target")),
                        None,
                    ]
                };
                for location in locations {
                    let same_origin_requests = Arc::new(AtomicUsize::new(0));
                    let redirected = Arc::clone(&same_origin_requests);
                    let (received, requests) = tokio::sync::mpsc::unbounded_channel();
                    let mut requests = requests;
                    let app = Router::new()
                        .route(
                            "/redirect-target",
                            any(move || {
                                redirected.fetch_add(1, Ordering::SeqCst);
                                async { peer_json() }
                            }),
                        )
                        .route(
                            "/delivery",
                            post(move |method: axum::http::Method, body: axum::body::Bytes| {
                                received.send((method, body)).unwrap();
                                let location = location.clone();
                                async move {
                                    let mut response = axum::http::Response::builder().status(code);
                                    if let Some(location) = location {
                                        response =
                                            response.header(axum::http::header::LOCATION, location);
                                    }
                                    let body = if code == 200 {
                                        peer_json()
                                    } else {
                                        b"redirect-body-canary".to_vec()
                                    };
                                    response.body(axum::body::Body::from(body)).unwrap()
                                }
                            }),
                        );
                    let (handle, task, addr) = start_test_server_with_app(app).await;
                    let url = http_url("http", &addr.to_string(), "/delivery").unwrap();
                    let response = client.post(&url).json(&request_body).send().await.unwrap();
                    assert_eq!(response.status().as_u16(), code);
                    assert_eq!(response.url().as_str(), url);
                    let (method, body) = requests
                        .try_recv()
                        .expect("original destination receives request");
                    assert_eq!(method, axum::http::Method::POST);
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                        request_body
                    );
                    assert!(requests.try_recv().is_err());
                    let result = ensure_success("test", response).await;
                    if code == 200 {
                        read_peer_or_final_app(peer, result.unwrap()).await.unwrap();
                    } else {
                        let error = result.unwrap_err();
                        assert!(matches!(
                            error.downcast_ref(),
                            Some(crate::error::VectisError::Internal(_))
                        ));
                        assert_eq!(
                            error.to_string(),
                            format!("remote HTTP request failed with status {code}")
                        );
                        assert!(!error.to_string().contains("canary"));
                    }
                    stop_test_server(handle, task).await;
                    assert_eq!(same_origin_requests.load(Ordering::SeqCst), 0);
                    assert_eq!(forwarded.load(Ordering::SeqCst), 0);
                }
            }
        }
        stop_test_server(target_handle, target_task).await;
        assert_eq!(forwarded.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn response_limit_covers_peer_and_final_app_with_known_or_chunked_lengths() {
        let limit = config::INTERNAL_HTTP_MAX_SIZE;
        let client = build_runtime_http_client(Duration::from_secs(5), false).unwrap();
        for peer in [true, false] {
            for chunked in [true, false] {
                for length in [peer_json().len(), limit, limit + 1] {
                    let mut bytes = peer_json();
                    bytes.resize(length, b' ');
                    let body = if chunked {
                        let chunks: Vec<_> = bytes
                            .chunks(4096)
                            .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
                            .collect();
                        axum::body::Body::from_stream(futures_util::stream::iter(chunks))
                    } else {
                        axum::body::Body::from(bytes)
                    };
                    let (handle, task, addr) =
                        start_response_server(StatusCode::OK, body, None).await;
                    let path = if peer { "/message" } else { "/delivery" };
                    let response = client
                        .post(format!("http://{addr}{path}"))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(
                        response.content_length(),
                        if chunked { None } else { Some(length as u64) }
                    );
                    let response = ensure_success("test", response).await.unwrap();
                    let result = read_peer_or_final_app(peer, response).await;
                    if length <= limit {
                        result.unwrap();
                    } else {
                        let error = result.unwrap_err();
                        assert!(matches!(
                            error.downcast_ref(),
                            Some(crate::error::VectisError::Internal(_))
                        ));
                        assert_eq!(
                            error.to_string(),
                            "remote HTTP response exceeds maximum allowed size"
                        );
                        assert!(!error.to_string().contains("sensitive-canary"));
                    }
                    stop_test_server(handle, task).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn excessive_announced_length_is_rejected_without_waiting_for_body() {
        let body = axum::body::Body::from_stream(futures_util::stream::pending::<
            Result<Vec<u8>, std::io::Error>,
        >());
        let (handle, task, addr) = start_response_server(
            StatusCode::OK,
            body,
            Some(config::INTERNAL_HTTP_MAX_SIZE + 1),
        )
        .await;
        let client = build_runtime_http_client(Duration::from_secs(5), false).unwrap();
        let response = client
            .post(format!("http://{addr}/message"))
            .send()
            .await
            .unwrap();
        let result = timeout(
            Duration::from_secs(1),
            read_bounded_json::<serde_json::Value>(response),
        )
        .await
        .expect("oversized headers must be rejected before the pending body");
        assert_eq!(
            result.unwrap_err().to_string(),
            "remote HTTP response exceeds maximum allowed size"
        );
        stop_test_server(handle, task).await;
    }

    #[tokio::test]
    async fn non_success_status_keeps_its_classification_without_reading_body() {
        for code in [301, 302, 303, 307, 308, 400, 401, 403, 404, 500] {
            let status = StatusCode::from_u16(code).unwrap();
            let body = axum::body::Body::from_stream(futures_util::stream::pending::<
                Result<Vec<u8>, std::io::Error>,
            >());
            let (handle, task, addr) =
                start_response_server(status, body, Some(config::INTERNAL_HTTP_MAX_SIZE + 1)).await;
            let client = build_runtime_http_client(Duration::from_secs(5), false).unwrap();
            let response = client
                .post(format!("http://{addr}/delivery"))
                .send()
                .await
                .unwrap();
            let error = ensure_success("test", response).await.unwrap_err();
            let expected = error_for_status(status);
            assert_eq!(error.to_string(), expected.to_string());
            assert_eq!(
                std::mem::discriminant(error.downcast_ref::<crate::error::VectisError>().unwrap()),
                std::mem::discriminant(
                    expected
                        .downcast_ref::<crate::error::VectisError>()
                        .unwrap()
                )
            );
            stop_test_server(handle, task).await;
        }
    }

    #[tokio::test]
    async fn bounded_reader_keeps_empty_and_invalid_json_as_errors() {
        let client = build_runtime_http_client(Duration::from_secs(5), false).unwrap();
        for bytes in [Vec::new(), b"not-json".to_vec()] {
            let (handle, task, addr) =
                start_response_server(StatusCode::OK, axum::body::Body::from(bytes), None).await;
            let response = client
                .post(format!("http://{addr}/delivery"))
                .send()
                .await
                .unwrap();
            let error = read_bounded_json::<serde_json::Value>(response)
                .await
                .unwrap_err();
            assert!(matches!(
                error.downcast_ref(),
                Some(crate::error::VectisError::Internal(_))
            ));
            assert!(
                error
                    .to_string()
                    .starts_with("invalid remote JSON response at line ")
            );
            stop_test_server(handle, task).await;
        }
    }

    async fn assert_remote_json_error_redacted<T: DeserializeOwned>(bytes: Vec<u8>) {
        let (handle, task, addr) =
            start_response_server(StatusCode::OK, axum::body::Body::from(bytes), None).await;
        let client = build_runtime_http_client(Duration::from_secs(5), false).unwrap();
        let response = client
            .post(format!("http://{addr}/message"))
            .send()
            .await
            .unwrap();
        let response = ensure_success("test", response).await.unwrap();
        let error = read_bounded_json::<T>(response)
            .await
            .err()
            .expect("invalid JSON must fail");
        assert!(matches!(
            error.downcast_ref(),
            Some(crate::error::VectisError::Internal(_))
        ));
        assert!(
            error
                .to_string()
                .starts_with("invalid remote JSON response at line ")
        );
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error.as_ref());
        while let Some(current) = cause {
            assert!(!current.to_string().contains("remote-secret-canary"));
            assert!(!current.to_string().chars().any(char::is_control));
            assert!(current.downcast_ref::<serde_json::Error>().is_none());
            cause = current.source();
        }
        stop_test_server(handle, task).await;
    }

    #[tokio::test]
    async fn bounded_reader_redacts_remote_values_and_discards_parser_causes() {
        let mut peer: serde_json::Value = serde_json::from_slice(&peer_json()).unwrap();
        peer["local_cipher"] = serde_json::json!("remote-secret-canary\n\"quoted\" `value`");
        assert_remote_json_error_redacted::<crate::ops::message::ReceiveMessageOutput>(
            serde_json::to_vec(&peer).unwrap(),
        )
        .await;
        assert_remote_json_error_redacted::<u64>(
            serde_json::to_vec("remote-secret-canary").unwrap(),
        )
        .await;
        assert_remote_json_error_redacted::<serde_json::Value>(
            b"{\"remote-secret-canary\": }".to_vec(),
        )
        .await;
        #[derive(serde::Deserialize)]
        enum Expected {
            Accepted,
        }
        assert_remote_json_error_redacted::<Expected>(
            serde_json::to_vec("remote-secret-canary").unwrap(),
        )
        .await;
    }

    #[tokio::test]
    async fn bounded_reader_preserves_body_transport_errors_and_timeout() {
        use futures_util::StreamExt;
        for transport_failure in [true, false] {
            let (release, blocked) = tokio::sync::oneshot::channel();
            let stream = futures_util::stream::once(async { Ok(vec![b'{']) }).chain(
                futures_util::stream::once(async move {
                    let _ = blocked.await;
                    Err::<Vec<u8>, _>(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "injected body failure",
                    ))
                }),
            );
            let (handle, task, addr) =
                start_response_server(StatusCode::OK, axum::body::Body::from_stream(stream), None)
                    .await;
            let client = build_runtime_http_client(Duration::from_millis(250), false).unwrap();
            let response = client
                .post(format!("http://{addr}/message"))
                .send()
                .await
                .unwrap();
            if transport_failure {
                release.send(()).unwrap();
            }
            let error = read_bounded_json::<serde_json::Value>(response)
                .await
                .unwrap_err();
            let error = error.downcast_ref::<reqwest::Error>().unwrap();
            assert_eq!(error.is_timeout(), !transport_failure);
            stop_test_server(handle, task).await;
        }
    }

    async fn stop_test_server(
        handle: axum_server::Handle<SocketAddr>,
        server_task: JoinHandle<std::io::Result<()>>,
    ) {
        handle.shutdown();
        timeout(Duration::from_secs(1), server_task)
            .await
            .expect("test server must stop within one second")
            .expect("test server task must not panic")
            .expect("test server must stop cleanly");
    }

    #[test]
    fn runtime_timeout_uses_internal_constant() {
        assert_eq!(
            runtime_http_timeout(),
            Duration::from_secs(config::INTERNAL_HTTP_TIMEOUT_SEC)
        );
        assert_eq!(runtime_http_timeout(), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn runtime_client_completes_response_within_timeout() {
        let (handle, server_task, addr) = start_test_server().await;
        let client = build_runtime_http_client(Duration::from_millis(500), false)
            .expect("test client must build");

        let response = client
            .get(format!("http://{addr}/fast"))
            .send()
            .await
            .expect("fast response must complete");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.text().await.expect("response body must read"),
            "ok"
        );

        stop_test_server(handle, server_task).await;
    }

    #[tokio::test]
    async fn runtime_client_times_out_slow_response() {
        let (handle, server_task, addr) = start_test_server().await;
        let client = build_runtime_http_client(Duration::from_millis(25), false)
            .expect("test client must build");

        let err = client
            .get(format!("http://{addr}/slow"))
            .send()
            .await
            .expect_err("slow response must exceed the client timeout");
        assert!(err.is_timeout());

        stop_test_server(handle, server_task).await;
    }
}
