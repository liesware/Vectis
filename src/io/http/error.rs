use crate::core::{audit, metrics};
use crate::error::VectisError;
use axum::Json;
use axum::http::StatusCode;
use serde::Serialize;
use std::io;
use tracing::{error, warn};

const MAX_ERROR_MESSAGE_CHARS: usize = 256;

#[derive(Serialize)]
pub struct ErrorResponse {
    error: String,
}

impl ErrorResponse {
    pub fn new(error: String) -> Self {
        Self {
            error: sanitize_error_message(&error),
        }
    }
}

pub(super) fn service_unavailable() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorResponse::new("service unavailable".into())),
    )
}

fn sanitize_error_message(message: &str) -> String {
    let sanitized: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();

    if sanitized.is_empty() {
        String::from("request rejected")
    } else {
        sanitized
    }
}

pub fn crypto_failed_response(
    event: &str,
    actor: Option<&audit::Actor<'_>>,
    kid: Option<&str>,
    action: Option<&str>,
    operation: &str,
    err: &(dyn std::error::Error + Send + Sync + 'static),
) -> (StatusCode, Json<ErrorResponse>) {
    audit::operation_failed(event, actor, kid, None, action, &err.to_string());
    metrics::record_crypto_operation(operation, "failed");
    error_response(err)
}

pub fn error_response(
    err: &(dyn std::error::Error + 'static),
) -> (StatusCode, Json<ErrorResponse>) {
    let status = status_for_error(err);
    log_internal_error(status, err);

    (
        status,
        Json(ErrorResponse::new(public_error_message_for_error(
            status, err,
        ))),
    )
}

fn log_internal_error(status: StatusCode, err: &(dyn std::error::Error + 'static)) {
    if status.is_server_error() {
        error!(
            status = status.as_u16(),
            error = %err,
            "http request failed"
        );
    } else {
        warn!(
            status = status.as_u16(),
            error = %err,
            "http request rejected"
        );
    }
}

pub fn status_for_error(err: &(dyn std::error::Error + 'static)) -> StatusCode {
    if let Some(vectis_err) = err.downcast_ref::<VectisError>() {
        return match vectis_err {
            VectisError::TokenDecodeBatchTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            VectisError::InvalidInput(_)
            | VectisError::InvalidSignature(_)
            | VectisError::ConfigSignatureStale(_) => StatusCode::BAD_REQUEST,
            VectisError::NotFound(_) => StatusCode::NOT_FOUND,
            VectisError::Conflict(_) => StatusCode::CONFLICT,
            VectisError::Forbidden(_) => StatusCode::FORBIDDEN,
            VectisError::Overloaded(_) => StatusCode::TOO_MANY_REQUESTS,
            VectisError::RemoteUnreachable(_)
            | VectisError::Storage(_)
            | VectisError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
    }

    let Some(io_err) = err.downcast_ref::<io::Error>() else {
        return StatusCode::INTERNAL_SERVER_ERROR;
    };

    match io_err.kind() {
        io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
        io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        io::ErrorKind::PermissionDenied => StatusCode::FORBIDDEN,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub fn public_error_message(status: StatusCode) -> String {
    match status {
        StatusCode::BAD_REQUEST => String::from("invalid request"),
        StatusCode::UNAUTHORIZED => String::from("unauthorized"),
        StatusCode::FORBIDDEN => String::from("forbidden"),
        StatusCode::NOT_FOUND => String::from("not found"),
        StatusCode::CONFLICT => String::from("conflict"),
        StatusCode::TOO_MANY_REQUESTS => String::from("too many requests"),
        _ => String::from("internal server error"),
    }
}

fn public_error_message_for_error(
    status: StatusCode,
    err: &(dyn std::error::Error + 'static),
) -> String {
    if status == StatusCode::BAD_REQUEST || status == StatusCode::FORBIDDEN {
        return err.to_string();
    }

    match err.downcast_ref::<VectisError>() {
        Some(VectisError::TokenDecodeBatchTooLarge) => err.to_string(),
        Some(VectisError::NotFound(message)) => message.clone(),
        Some(VectisError::Conflict(message)) => message.clone(),
        Some(VectisError::RemoteUnreachable(_)) => {
            String::from("internal server error final app can't be reached")
        }
        _ => public_error_message(status),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn token_batch_budget_error_is_public_413() {
        let err = super::VectisError::TokenDecodeBatchTooLarge;
        assert_eq!(
            super::status_for_error(&err),
            super::StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            super::public_error_message_for_error(super::StatusCode::PAYLOAD_TOO_LARGE, &err),
            "token decode batch exceeds maximum allowed envelope size"
        );
    }
    use super::*;

    #[test]
    fn sanitize_strips_control_chars() {
        let dirty = "unexpected field: \u{1d}#\u{8a}\u{98}value";
        let clean = sanitize_error_message(dirty);
        assert!(!clean.chars().any(|c| c.is_control()));
        assert_eq!(clean, "unexpected field: #value");
    }

    #[test]
    fn sanitize_keeps_non_control_unicode() {
        assert_eq!(sanitize_error_message("clé à 🔥"), "clé à 🔥");
    }

    #[test]
    fn sanitize_caps_length() {
        let long = "a".repeat(1000);
        assert_eq!(
            sanitize_error_message(&long).chars().count(),
            MAX_ERROR_MESSAGE_CHARS
        );
    }

    #[test]
    fn sanitize_falls_back_when_empty() {
        assert_eq!(
            sanitize_error_message("\u{0}\u{1f}\u{7f}"),
            "request rejected"
        );
        assert_eq!(sanitize_error_message(""), "request rejected");
    }

    #[test]
    fn new_error_response_is_sanitized() {
        let response = ErrorResponse::new(String::from("bad \u{1d}field"));
        assert_eq!(response.error, "bad field");
    }

    #[test]
    fn maps_vectis_variants_to_status() {
        assert_eq!(
            status_for_error(&VectisError::InvalidInput(String::from("x"))),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status_for_error(&VectisError::InvalidSignature(String::from("x"))),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status_for_error(&VectisError::NotFound(String::from("x"))),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_for_error(&VectisError::Forbidden(String::from("x"))),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_for_error(&VectisError::RemoteUnreachable(String::from("x"))),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            status_for_error(&VectisError::Storage(String::from("x"))),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            status_for_error(&VectisError::Overloaded(String::from("x"))),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[test]
    fn overloaded_error_returns_generic_too_many_requests_message() {
        for reason in [
            "crypto capacity exhausted",
            "crypto queue full",
            "crypto queue timeout",
        ] {
            let err = crate::error::overloaded(reason);
            let (status, body) = error_response(err.as_ref());
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(body.0.error, "too many requests");
        }
    }

    #[test]
    fn io_errors_keep_fallback_mapping() {
        let err = io::Error::new(io::ErrorKind::NotFound, "gone");
        assert_eq!(status_for_error(&err), StatusCode::NOT_FOUND);
        let err = io::Error::other("boom");
        assert_eq!(status_for_error(&err), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn remote_unreachable_hides_detail() {
        let err = VectisError::RemoteUnreachable(String::from(
            "final app can't be reached: addr=10.0.0.1:9,path=/x",
        ));
        assert_eq!(
            public_error_message_for_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
            "internal server error final app can't be reached"
        );
    }

    #[test]
    fn internal_error_returns_generic_message() {
        let err = VectisError::Internal(String::from("secret detail"));
        assert_eq!(
            public_error_message_for_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
            "internal server error"
        );
    }

    #[test]
    fn operational_config_failures_are_internal_without_public_provenance() {
        use crate::error::ConfigErrorCategory;

        let origin = crate::error::ConfigOrigin {
            name: "VECTIS_CONFIG_SIGN_PATH",
            source: crate::error::ConfigSource::EnvFile { line: 3 },
        };
        let errors = [
            crate::error::not_found("secret-canary"),
            crate::error::forbidden("secret-canary"),
            crate::error::invalid_input("secret-canary"),
            crate::error::conflict("secret-canary"),
            crate::error::invalid_signature("secret-canary"),
            crate::error::config_signature_stale("secret-canary"),
            crate::error::remote_unreachable("secret-canary"),
            crate::error::storage("secret-canary"),
            crate::error::overloaded("secret-canary"),
            crate::error::internal("secret-canary"),
            Box::new(VectisError::TokenDecodeBatchTooLarge) as crate::error::DynError,
            Box::new(sqlx::Error::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "secret-canary",
            ))) as crate::error::DynError,
            Box::new(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "secret-canary",
            )) as crate::error::DynError,
        ];
        for cause in errors {
            for category in [ConfigErrorCategory::Internal, ConfigErrorCategory::Storage] {
                let err = origin.context(
                    "could not read config signature file",
                    cause.as_ref(),
                    category,
                );
                assert!(
                    err.to_string()
                        .contains("VECTIS_CONFIG_SIGN_PATH (env_file line 3)")
                );
                assert!(!err.to_string().contains("secret-canary"));
                let (status, response) = error_response(err.as_ref());
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(
                    serde_json::to_value(response.0).unwrap(),
                    serde_json::json!({"error": "internal server error"})
                );
            }
        }
    }

    #[test]
    fn semantic_errors_without_config_adaptation_keep_public_contracts() {
        let cases = [
            (
                VectisError::InvalidInput("invalid field".into()),
                StatusCode::BAD_REQUEST,
                "invalid field",
            ),
            (
                VectisError::InvalidSignature("invalid signature".into()),
                StatusCode::BAD_REQUEST,
                "invalid signature",
            ),
            (
                VectisError::ConfigSignatureStale("stale signature".into()),
                StatusCode::BAD_REQUEST,
                "stale signature",
            ),
            (
                VectisError::Forbidden("permission denied".into()),
                StatusCode::FORBIDDEN,
                "permission denied",
            ),
            (
                VectisError::NotFound("key not found".into()),
                StatusCode::NOT_FOUND,
                "key not found",
            ),
            (
                VectisError::Conflict("subject changed".into()),
                StatusCode::CONFLICT,
                "subject changed",
            ),
            (
                VectisError::TokenDecodeBatchTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                "token decode batch exceeds maximum allowed envelope size",
            ),
            (
                VectisError::Overloaded("crypto queue full".into()),
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests",
            ),
        ];
        for (err, expected_status, expected_message) in cases {
            let (status, response) = error_response(&err);
            assert_eq!(status, expected_status);
            assert_eq!(
                serde_json::to_value(response.0).unwrap(),
                serde_json::json!({"error": expected_message})
            );
        }
    }
}
