use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "vectis-cli-preparation-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vectis"));
        command
            .current_dir(&self.0)
            .env_clear()
            .args(args)
            .env("VECTIS_LOG_TARGET", "file")
            .env("VECTIS_LOG_DIR", self.0.join("logs"))
            .env("VECTIS_API_URL", "invalid-unused-url")
            .env("VECTIS_STORAGE", "sqlite")
            .env("VECTIS_SQLITE_PATH", self.0.join("missing.db"))
            .env("VECTIS_INIT_KEYS_FILE", self.0.join("missing-init.json"))
            .env("VECTIS_CONFIG_PATH", self.0.join("missing-config.json"));
        command
    }

    fn assert_no_side_effects(&self, output: &Output) {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!self.0.join("logs").exists());
        assert!(!self.0.join("missing.db").exists());
        assert!(!self.0.join("missing-init.json").exists());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn oversized_http_responses_never_print_partial_cli_output() {
    for status in [200, 500] {
        for format in ["json", "yaml"] {
            for excessive in [false, true] {
                let fixture = Fixture::new();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let mut bytes = br#"{"status":"ok"}"#.to_vec();
                if excessive {
                    bytes = b"secret-response-canary".to_vec();
                    bytes.resize(vectis::core::config::INTERNAL_HTTP_MAX_SIZE + 1, b'x');
                }
                let app = axum::Router::new().fallback(move || {
                    let chunks: Vec<_> = bytes
                        .chunks(4096)
                        .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
                        .collect();
                    async move {
                        axum::http::Response::builder()
                            .status(status)
                            .body(axum::body::Body::from_stream(futures_util::stream::iter(
                                chunks,
                            )))
                            .unwrap()
                    }
                });
                let (shutdown, stopped) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    axum::serve(listener, app)
                        .with_graceful_shutdown(async {
                            let _ = stopped.await;
                        })
                        .await
                        .unwrap();
                });
                let mut command = fixture.command(&["keys", "list", "--output", format]);
                command
                    .env("VECTIS_API_URL", url)
                    .env("VECTIS_APIKEY", "a".repeat(64))
                    .env("VECTIS_TIMEOUT_SECONDS", "5");
                let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                    .await
                    .unwrap();
                shutdown.send(()).unwrap();
                tokio::time::timeout(std::time::Duration::from_secs(2), server)
                    .await
                    .unwrap()
                    .unwrap();
                if excessive {
                    assert!(!output.status.success());
                    assert!(output.stdout.is_empty());
                    let error = String::from_utf8(output.stderr).unwrap();
                    assert!(error.contains("Vectis response exceeds maximum allowed size"));
                    assert!(!error.contains("secret-response-canary"));
                } else if status == 200 {
                    assert!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    assert!(String::from_utf8(output.stdout).unwrap().contains("ok"));
                } else {
                    assert!(!output.status.success());
                    assert!(output.stdout.is_empty());
                    assert!(
                        String::from_utf8(output.stderr)
                            .unwrap()
                            .contains("HTTP 500")
                    );
                }
            }
        }
    }
}

#[test]
fn common_help_precedes_invalid_output_without_purge_or_client_setup() {
    for subcommand in ["drop", "create"] {
        let fixture = Fixture::new();
        let output = fixture
            .command(&["keys", subcommand, "--output", "bogus", "--help"])
            .env("VECTIS_STORAGE", "postgres")
            .env("VECTIS_POSTGRES_DSN", "invalid-unused-dsn")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains(&format!("vectis keys {subcommand}"))
        );
        assert!(!fixture.0.join("missing.db").exists());
        assert!(!fixture.0.join("missing-init.json").exists());
    }
}

#[test]
fn prepared_errors_precede_log_creation_and_storage_access() {
    let kid = "a".repeat(64);
    for args in [
        vec!["keys", "drop"],
        vec!["keys", "drop", "invalid"],
        vec!["keys", "drop", &kid, "--yes"],
        vec!["keys", "drop", &kid, "--output"],
        vec!["keys", "drop", &kid, "--", "--help"],
        vec!["keys", "create", "--output", "bogus"],
    ] {
        let fixture = Fixture::new();
        let output = fixture.command(&args).output().unwrap();
        fixture.assert_no_side_effects(&output);
    }
}

#[test]
fn valid_purge_still_requires_terminal_before_logging() {
    let fixture = Fixture::new();
    let output = fixture
        .command(&["keys", "drop", &"a".repeat(64)])
        .output()
        .unwrap();
    fixture.assert_no_side_effects(&output);
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("terminal stdin and stderr")
    );
}

#[test]
fn prepared_errors_preserve_bootstrap_json_format() {
    let fixture = Fixture::new();
    let output = fixture
        .command(&["keys", "drop", "invalid", "--output", "json"])
        .output()
        .unwrap();
    fixture.assert_no_side_effects(&output);
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let expected = vectis::ops::keys::validate_key_id("invalid")
        .unwrap_err()
        .to_string();
    assert_eq!(error["error"], expected);
}

#[test]
fn help_still_validates_logging_and_values_do_not_activate_purge() {
    let fixture = Fixture::new();
    let output = fixture
        .command(&["keys", "drop", "--help"])
        .env("VECTIS_LOG_LEVEL", "invalid-canary")
        .output()
        .unwrap();
    fixture.assert_no_side_effects(&output);
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("VECTIS_LOG_LEVEL")
    );

    let output = fixture
        .command(&["keys", "create", "--tag", "drop"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("VECTIS_API_URL"), "{error}");
    assert!(!error.contains("terminal stdin and stderr"));
}
