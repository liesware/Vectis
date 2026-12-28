// Copyright 2026 Eduardo Lopez
// SPDX-License-Identifier: Apache-2.0

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use std::sync::Once;

static INSTALL: Once = Once::new();

pub fn ensure_crypto_provider() {
    INSTALL.call_once(|| {
        if rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .is_err()
            && !CryptoProvider::get_default().is_some_and(|provider| supports_hybrid_kx(provider))
        {
            tracing::warn!(
                "installed TLS crypto provider lacks X25519MLKEM768; hybrid post-quantum key exchange is unavailable"
            );
        }
    });
}

fn supports_hybrid_kx(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .any(|group| group.name() == NamedGroup::X25519MLKEM768)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_provider_installation_is_idempotent() {
        ensure_crypto_provider();
        ensure_crypto_provider();
        let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>()
        );

        let _client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .unwrap();
        let _server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .unwrap();
    }

    #[test]
    fn hybrid_kx_detection_rejects_classical_only_providers() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(supports_hybrid_kx(&provider));
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        assert!(!supports_hybrid_kx(&provider));
    }
}
