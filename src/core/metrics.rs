use metrics::{counter, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};

const HTTP_REQUESTS_TOTAL: &str = "http_requests_total";
const HTTP_REQUEST_DURATION_SECONDS: &str = "http_request_duration_seconds";
const AUTH_TOTAL: &str = "auth_total";
const VECTIS_PERMISSION_TOTAL: &str = "vectis_permission_total";
const VECTIS_CONFIG_RELOAD_TOTAL: &str = "vectis_config_reload_total";
const VECTIS_CONFIG_LAST_RELOAD_TIMESTAMP_SECONDS: &str =
    "vectis_config_last_reload_timestamp_seconds";
const VECTIS_KEYS_RELOAD_TOTAL: &str = "vectis_keys_reload_total";
const VECTIS_KEY_LOAD_FAILURES_TOTAL: &str = "vectis_key_load_failures_total";
const VECTIS_KEYS_LOAD_SKIPPED: &str = "vectis_keys_load_skipped";
const VECTIS_MESSAGE_TOTAL: &str = "vectis_message_total";
const VECTIS_CRYPTO_OPERATION_TOTAL: &str = "vectis_crypto_operation_total";
const CRYPTO_QUEUE_PENDING: &str = "vectis_crypto_queue_pending";
const CRYPTO_QUEUE_WAIT_SECONDS: &str = "vectis_crypto_queue_wait_seconds";
const CRYPTO_REJECTIONS_TOTAL: &str = "vectis_crypto_rejections_total";
const CRYPTO_WAIT_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

const DURATION_BUCKETS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

fn builder() -> Result<PrometheusBuilder, crate::error::DynError> {
    Ok(PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full(HTTP_REQUEST_DURATION_SECONDS.to_string()),
            DURATION_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full(CRYPTO_QUEUE_WAIT_SECONDS.to_string()),
            CRYPTO_WAIT_BUCKETS,
        )?)
}

pub fn init() -> Result<PrometheusHandle, crate::error::DynError> {
    Ok(builder()?.install_recorder()?)
}

#[cfg(test)]
pub(crate) fn test_recorder() -> metrics_exporter_prometheus::PrometheusRecorder {
    builder().unwrap().build_recorder()
}

pub(crate) enum CryptoRejection {
    Full,
    Timeout,
}

pub(crate) fn record_crypto_rejection(reason: CryptoRejection) {
    let reason = match reason {
        CryptoRejection::Full => "full",
        CryptoRejection::Timeout => "timeout",
    };
    counter!(CRYPTO_REJECTIONS_TOTAL, "reason" => reason).increment(1);
}

pub(crate) struct CryptoQueueWait {
    pending: metrics::Gauge,
    wait: metrics::Histogram,
    started: tokio::time::Instant,
}

impl CryptoQueueWait {
    pub(crate) fn new(started: tokio::time::Instant) -> Self {
        let pending = gauge!(CRYPTO_QUEUE_PENDING);
        pending.increment(1.0);
        Self {
            pending,
            wait: histogram!(CRYPTO_QUEUE_WAIT_SECONDS),
            started,
        }
    }

    pub(crate) fn completed(&self) {
        self.wait.record(self.started.elapsed().as_secs_f64());
    }
}

impl Drop for CryptoQueueWait {
    fn drop(&mut self) {
        self.pending.decrement(1.0);
    }
}

pub fn record_http_request(method: &str, endpoint: &str, status: u16, secs: f64) {
    let method = normalized_http_method(method).to_string();
    let endpoint = endpoint.to_string();
    let status = status.to_string();

    counter!(
        HTTP_REQUESTS_TOTAL,
        "method" => method.clone(),
        "endpoint" => endpoint.clone(),
        "status" => status,
    )
    .increment(1);

    histogram!(
        HTTP_REQUEST_DURATION_SECONDS,
        "method" => method,
        "endpoint" => endpoint,
    )
    .record(secs);
}

fn normalized_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "other",
    }
}

pub fn record_auth(outcome: &str) {
    counter!(AUTH_TOTAL, "outcome" => outcome.to_string()).increment(1);
}

pub fn set_unsealed_state(unsealed: bool) {
    gauge!("vectis_unsealed").set(if unsealed { 1.0 } else { 0.0 });
}

pub struct LoadedGaugeCounts {
    pub keys: usize,
    pub routes: usize,
    pub remote_routes: usize,
    pub permission_clients: usize,
    pub fpe_profiles: usize,
    pub tokenization_profiles: usize,
    pub deterministic_tokenization_profiles: usize,
    pub mac_profiles: usize,
    pub masking_profiles: usize,
    pub commitment_profiles: usize,
    pub sharing_profiles: usize,
}

pub fn set_loaded_gauges(counts: LoadedGaugeCounts) {
    gauge!("vectis_keys_loaded").set(counts.keys as f64);
    gauge!("vectis_routes_loaded").set(counts.routes as f64);
    gauge!("vectis_remote_routes_loaded").set(counts.remote_routes as f64);
    gauge!("vectis_permission_clients").set(counts.permission_clients as f64);
    gauge!("vectis_fpe_profiles_loaded").set(counts.fpe_profiles as f64);
    gauge!("vectis_tokenization_profiles_loaded").set(counts.tokenization_profiles as f64);
    gauge!("vectis_deterministic_tokenization_profiles_loaded")
        .set(counts.deterministic_tokenization_profiles as f64);
    gauge!("vectis_mac_profiles_loaded").set(counts.mac_profiles as f64);
    gauge!("vectis_masking_profiles_loaded").set(counts.masking_profiles as f64);
    gauge!("vectis_commitment_profiles_loaded").set(counts.commitment_profiles as f64);
    gauge!("vectis_sharing_profiles_loaded").set(counts.sharing_profiles as f64);
}

pub fn record_permission(result: &str) {
    counter!(VECTIS_PERMISSION_TOTAL, "result" => result.to_string()).increment(1);
}

pub fn record_config_reload(result: &str) {
    counter!(VECTIS_CONFIG_RELOAD_TOTAL, "result" => result.to_string()).increment(1);
}

pub fn set_config_last_reload_timestamp(result: &str, timestamp_seconds: f64) {
    gauge!(
        VECTIS_CONFIG_LAST_RELOAD_TIMESTAMP_SECONDS,
        "result" => result.to_string()
    )
    .set(timestamp_seconds);
}

pub fn record_keys_reload(result: &str) {
    counter!(VECTIS_KEYS_RELOAD_TOTAL, "result" => result.to_string()).increment(1);
}

pub fn record_key_load_failures(reason: &str, count: usize) {
    if count == 0 {
        return;
    }

    counter!(VECTIS_KEY_LOAD_FAILURES_TOTAL, "reason" => reason.to_string())
        .increment(count as u64);
}

pub fn set_keys_load_skipped(count: usize) {
    gauge!(VECTIS_KEYS_LOAD_SKIPPED).set(count as f64);
}

pub fn record_message(operation: &str, result: &str) {
    counter!(
        VECTIS_MESSAGE_TOTAL,
        "operation" => operation.to_string(),
        "result" => result.to_string()
    )
    .increment(1);
}

pub fn record_crypto_operation(operation: &str, result: &str) {
    counter!(
        VECTIS_CRYPTO_OPERATION_TOTAL,
        "operation" => operation.to_string(),
        "result" => result.to_string()
    )
    .increment(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_sample(text: &str, name: &str, labels: &[(&str, &str)], value: f64) {
        let prefix = format!("{name}{{");
        assert!(
            text.lines().any(|line| {
                let Some((series, sample)) = line.rsplit_once(' ') else {
                    return false;
                };
                if sample.parse::<f64>().ok() != Some(value) {
                    return false;
                }
                if labels.is_empty() {
                    series == name
                } else {
                    series.starts_with(&prefix)
                        && series.matches("=\"").count() == labels.len()
                        && labels
                            .iter()
                            .all(|(key, value)| series.contains(&format!("{key}=\"{value}\"")))
                }
            }),
            "missing sample {name} {labels:?} = {value}:\n{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn prometheus_contract_preserves_samples_labels_types_and_buckets() {
        let recorder = test_recorder();
        let handle = recorder.handle();
        let _guard = ::metrics::set_default_local_recorder(&recorder);
        record_http_request("GET", "/keys", 200, 0.125);
        record_http_request("GET", "/keys", 200, 0.375);
        record_http_request("BREW", "/extension", 503, 0.5);
        record_auth("allow");
        record_permission("allow");
        record_config_reload("success");
        record_keys_reload("success");
        record_key_load_failures("binding", 2);
        record_key_load_failures("binding", 0);
        record_message("send", "success");
        record_crypto_operation("sign", "success");
        record_crypto_rejection(CryptoRejection::Full);
        record_crypto_rejection(CryptoRejection::Timeout);
        set_unsealed_state(true);
        set_config_last_reload_timestamp("success", 12345.0);
        set_keys_load_skipped(3);
        set_loaded_gauges(LoadedGaugeCounts {
            keys: 2,
            routes: 3,
            remote_routes: 4,
            permission_clients: 5,
            fpe_profiles: 6,
            tokenization_profiles: 7,
            deterministic_tokenization_profiles: 8,
            mac_profiles: 9,
            masking_profiles: 10,
            commitment_profiles: 11,
            sharing_profiles: 12,
        });
        let waiting = CryptoQueueWait::new(tokio::time::Instant::now());
        assert_sample(&handle.render(), "vectis_crypto_queue_pending", &[], 1.0);
        tokio::time::advance(std::time::Duration::from_millis(125)).await;
        waiting.completed();
        drop(waiting);
        let text = handle.render();
        assert_sample(
            &text,
            "http_requests_total",
            &[("method", "GET"), ("endpoint", "/keys"), ("status", "200")],
            2.0,
        );
        assert_sample(
            &text,
            "http_requests_total",
            &[
                ("method", "other"),
                ("endpoint", "/extension"),
                ("status", "503"),
            ],
            1.0,
        );
        for (name, key, value) in [
            ("auth_total", "outcome", "allow"),
            ("vectis_permission_total", "result", "allow"),
            ("vectis_config_reload_total", "result", "success"),
            ("vectis_keys_reload_total", "result", "success"),
            ("vectis_crypto_rejections_total", "reason", "full"),
            ("vectis_crypto_rejections_total", "reason", "timeout"),
        ] {
            assert_sample(&text, name, &[(key, value)], 1.0);
            assert!(
                text.lines()
                    .any(|line| line == format!("# TYPE {name} counter"))
            );
        }
        assert_sample(
            &text,
            "vectis_key_load_failures_total",
            &[("reason", "binding")],
            2.0,
        );
        assert_sample(
            &text,
            "vectis_message_total",
            &[("operation", "send"), ("result", "success")],
            1.0,
        );
        assert_sample(
            &text,
            "vectis_crypto_operation_total",
            &[("operation", "sign"), ("result", "success")],
            1.0,
        );
        assert_sample(
            &text,
            "vectis_config_last_reload_timestamp_seconds",
            &[("result", "success")],
            12345.0,
        );
        for (name, value) in [
            ("vectis_unsealed", 1.0),
            ("vectis_keys_loaded", 2.0),
            ("vectis_routes_loaded", 3.0),
            ("vectis_remote_routes_loaded", 4.0),
            ("vectis_permission_clients", 5.0),
            ("vectis_fpe_profiles_loaded", 6.0),
            ("vectis_tokenization_profiles_loaded", 7.0),
            ("vectis_deterministic_tokenization_profiles_loaded", 8.0),
            ("vectis_mac_profiles_loaded", 9.0),
            ("vectis_masking_profiles_loaded", 10.0),
            ("vectis_commitment_profiles_loaded", 11.0),
            ("vectis_sharing_profiles_loaded", 12.0),
            ("vectis_keys_load_skipped", 3.0),
            ("vectis_crypto_queue_pending", 0.0),
        ] {
            assert_sample(&text, name, &[], value);
            assert!(
                text.lines()
                    .any(|line| line == format!("# TYPE {name} gauge"))
            );
        }
        let labels = [("method", "GET"), ("endpoint", "/keys")];
        assert_sample(&text, "http_request_duration_seconds_count", &labels, 2.0);
        assert_sample(&text, "http_request_duration_seconds_sum", &labels, 0.5);
        for bound in [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0] {
            let count = [0.125, 0.375]
                .iter()
                .filter(|&&value| value <= bound)
                .count();
            assert_sample(
                &text,
                "http_request_duration_seconds_bucket",
                &[
                    ("method", "GET"),
                    ("endpoint", "/keys"),
                    ("le", &bound.to_string()),
                ],
                count as f64,
            );
        }
        assert_sample(
            &text,
            "http_request_duration_seconds_bucket",
            &[("method", "GET"), ("endpoint", "/keys"), ("le", "+Inf")],
            2.0,
        );
        assert_eq!(
            text.lines()
                .filter(
                    |line| line.starts_with("http_request_duration_seconds_bucket{")
                        && line.contains("method=\"GET\"")
                        && line.contains("endpoint=\"/keys\"")
                )
                .count(),
            11
        );
        assert_sample(&text, "vectis_crypto_queue_wait_seconds_count", &[], 1.0);
        assert_sample(&text, "vectis_crypto_queue_wait_seconds_sum", &[], 0.125);
        for bound in [
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
        ] {
            assert_sample(
                &text,
                "vectis_crypto_queue_wait_seconds_bucket",
                &[("le", &bound.to_string())],
                if bound < 0.125 { 0.0 } else { 1.0 },
            );
        }
        assert_sample(
            &text,
            "vectis_crypto_queue_wait_seconds_bucket",
            &[("le", "+Inf")],
            1.0,
        );
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("vectis_crypto_queue_wait_seconds_bucket{"))
                .count(),
            14
        );
        for name in [
            "http_request_duration_seconds",
            "vectis_crypto_queue_wait_seconds",
        ] {
            assert!(
                text.lines()
                    .any(|line| line == format!("# TYPE {name} histogram"))
            );
        }
    }

    #[test]
    fn normalized_http_method_accepts_standard_methods() {
        for method in [
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE",
        ] {
            assert_eq!(normalized_http_method(method), method);
        }
    }

    #[test]
    fn normalized_http_method_maps_extensions_to_other() {
        for method in ["FOO", "FOO123", "get", "", "BREW"] {
            assert_eq!(normalized_http_method(method), "other");
        }
    }
}
