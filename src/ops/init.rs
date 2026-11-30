use crate::core::{config, crypto, remote_routes, validation};
use crate::error::DynError;
use crate::ops::contracts::{PublicDerKey, PublicKeys, PublicKeysOutput, PublicRawKey};
use crate::ops::key_material::{KeyMaterialOutput, KeyMaterialSpec, create_key_material};
use crate::ops::key_validation::{KeyValidationOutput, validate_key_material};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub(crate) type InitOutput = KeyMaterialOutput;
pub type InitValidationOutput = KeyValidationOutput;

#[derive(Serialize)]
struct EncryptedInitOutput {
    keys_enc: String,
    nonce: String,
    aad: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedInitInput {
    keys_enc: String,
    nonce: String,
    aad: String,
}

pub struct EncryptedInitJsonOutput {
    pub json: String,
    pub public_json: String,
    pub encryption_key_hex: Zeroizing<String>,
    pub api_key: Zeroizing<String>,
    pub api_key_hash: Zeroizing<String>,
}

#[derive(Clone)]
pub struct ValidatedInitState {
    pub(crate) init_keys: Zeroizing<InitOutput>,
    init_aad: String,
    pub validation: InitValidationOutput,
}

#[derive(Clone)]
pub struct ValidatedInitPublicState {
    eddsa_public_key_der_hex: String,
    ml_dsa_public_key_der_hex: String,
}

impl ValidatedInitState {
    pub fn key_material_loaded(&self) -> bool {
        let _ = &self.init_keys;

        true
    }

    pub fn validation(&self) -> &InitValidationOutput {
        &self.validation
    }

    pub fn symmetric_key_hex(&self) -> &str {
        &self.init_keys.keys.symmetric.key_hex
    }
}

impl ValidatedInitPublicState {
    pub fn eddsa_public_key_der_hex(&self) -> &str {
        &self.eddsa_public_key_der_hex
    }

    pub fn ml_dsa_public_key_der_hex(&self) -> &str {
        &self.ml_dsa_public_key_der_hex
    }
}

pub(crate) fn create_init_output() -> Result<InitOutput, DynError> {
    let spec = KeyMaterialSpec::internal_keys();

    create_key_material(&spec)
}

pub fn create_encrypted_init_output_json(
    config: &config::BootstrapConfig,
) -> Result<EncryptedInitJsonOutput, DynError> {
    let aad = init_keys_aad(config)?;
    validation::validate_allowed_value(
        "INTERNAL_KEYS_HASH",
        config::INTERNAL_KEYS_HASH,
        crypto::HASH_ALGORITHMS,
    )?;
    let api_key = Zeroizing::new(hex::encode(crypto::random_bytes(
        config::INTERNAL_KEYS_KEY_SIZE_BYTES,
    )?));
    validation::validate_hash_hex_field("VECTIS_APIKEY", &api_key, config::INTERNAL_KEYS_HASH)?;
    let output = Zeroizing::new(create_init_output()?);
    let api_key_hash = Zeroizing::new(crate::ops::internal_keys::api_key_hash_from_root_key_hex(
        output.keys.symmetric.key_hex.as_str(),
        &api_key,
    )?);
    let plaintext = Zeroizing::new(serde_json::to_string_pretty(&*output)?);
    let encryption_key =
        Zeroizing::new(crypto::random_bytes(config::INTERNAL_KEYS_KEY_SIZE_BYTES)?);
    let nonce = Zeroizing::new(crypto::random_bytes(
        config::INTERNAL_KEYS_NONCE_SIZE_BYTES,
    )?);
    let ciphertext = crypto::encrypt_symmetric(
        config::INTERNAL_KEYS_CIPHER,
        &plaintext,
        &encryption_key,
        &nonce,
        aad.as_bytes(),
    )?;
    let encryption_key_hex = Zeroizing::new(hex::encode(&*encryption_key));
    let encrypted_output = EncryptedInitOutput {
        keys_enc: hex::encode(ciphertext),
        nonce: hex::encode(&*nonce),
        aad: aad.clone(),
    };
    let json = serde_json::to_string_pretty(&encrypted_output)?;
    let public_json = serialize_init_public_keys_json(&output, &aad)?;

    Ok(EncryptedInitJsonOutput {
        json,
        public_json,
        encryption_key_hex,
        api_key,
        api_key_hash,
    })
}

pub fn init_public_keys_json(init_state: &ValidatedInitState) -> Result<String, DynError> {
    serialize_init_public_keys_json(&init_state.init_keys, &init_state.init_aad)
}

fn serialize_init_public_keys_json(output: &InitOutput, info: &str) -> Result<String, DynError> {
    let keys = output.keys();

    Ok(serde_json::to_string_pretty(&PublicKeysOutput {
        info: info.to_string(),
        keys: PublicKeys {
            eddsa: PublicDerKey {
                alg: keys.eddsa().variant().to_string(),
                public_key_der_hex: keys.eddsa().public_key_der_hex().to_string(),
            },
            xecdh: PublicRawKey {
                alg: keys.xecdh().variant().to_string(),
                public_key_hex: keys.xecdh().public_key_hex().to_string(),
            },
            ml_dsa: PublicDerKey {
                alg: keys.ml_dsa().variant().to_string(),
                public_key_der_hex: keys.ml_dsa().public_key_der_hex().to_string(),
            },
            ml_kem: PublicDerKey {
                alg: keys.ml_kem().variant().to_string(),
                public_key_der_hex: keys.ml_kem().public_key_der_hex().to_string(),
            },
        },
    })?)
}

fn init_keys_aad(config: &config::BootstrapConfig) -> Result<String, DynError> {
    validation::build_validated_aad(&[
        ("version", &config.protocol_version),
        ("hostname", &config.sender_hostname),
        ("type", "init-keys"),
        ("cipher", config::INTERNAL_KEYS_CIPHER),
    ])
}

fn validate_init_output(
    config: &config::BootstrapConfig,
    output: &InitOutput,
    aad: &str,
) -> Result<InitValidationOutput, DynError> {
    validate_key_material(config, output, aad, &config.plaintext_message, "init.keys")
}

pub fn load_validated_init_state(
    config: &config::BootstrapConfig,
    encrypted_json: &str,
    key_hex: &str,
) -> Result<ValidatedInitState, DynError> {
    let decrypted_init = decrypt_encrypted_init_output(encrypted_json, key_hex)?;
    let validation = validate_init_output(config, &decrypted_init.output, &decrypted_init.aad)?;

    Ok(ValidatedInitState {
        init_keys: decrypted_init.output,
        init_aad: decrypted_init.aad,
        validation,
    })
}

pub fn validate_init_encrypted_artifact_encoding(encrypted_json: &str) -> Result<(), DynError> {
    if encrypted_json.len() > config::INIT_KEYS_FILE_MAX_SIZE_BYTES as usize {
        return Err(crate::error::invalid_input(
            "init keys file exceeds maximum size",
        ));
    }
    let encrypted_input: EncryptedInitInput = serde_json::from_str(encrypted_json)
        .map_err(|_| crate::error::invalid_input("init keys file contains invalid JSON"))?;
    validation::validate_encrypted_payload(
        "keys_enc",
        &encrypted_input.keys_enc,
        "nonce",
        &encrypted_input.nonce,
        "aad",
        &encrypted_input.aad,
        config::INTERNAL_KEYS_NONCE_SIZE_BYTES,
    )
}

pub fn validate_init_public_artifact_encoding(public_json: &str) -> Result<(), DynError> {
    if public_json.len() > config::INIT_PUBLIC_KEYS_FILE_MAX_SIZE_BYTES as usize {
        return Err(crate::error::invalid_input(
            "init public keys file exceeds maximum size",
        ));
    }
    let output: PublicKeysOutput = serde_json::from_str(public_json)
        .map_err(|_| crate::error::invalid_input("init public keys file contains invalid JSON"))?;
    validation::validate_text_field("init public keys info", &output.info)?;
    validation::validate_hex_field(
        "init public keys eddsa.public_key_der_hex",
        &output.keys.eddsa.public_key_der_hex,
    )?;
    validation::validate_hex_field(
        "init public keys xecdh.public_key_hex",
        &output.keys.xecdh.public_key_hex,
    )?;
    validation::validate_hex_field(
        "init public keys ml_dsa.public_key_der_hex",
        &output.keys.ml_dsa.public_key_der_hex,
    )?;
    validation::validate_hex_field(
        "init public keys ml_kem.public_key_der_hex",
        &output.keys.ml_kem.public_key_der_hex,
    )?;

    for (field, value) in [
        ("init public keys eddsa.alg", &output.keys.eddsa.alg),
        ("init public keys xecdh.alg", &output.keys.xecdh.alg),
        ("init public keys ml_dsa.alg", &output.keys.ml_dsa.alg),
        ("init public keys ml_kem.alg", &output.keys.ml_kem.alg),
    ] {
        validation::validate_text_field(field, value)?;
    }

    Ok(())
}

pub fn load_validated_init_public_state(
    public_json: &str,
) -> Result<ValidatedInitPublicState, DynError> {
    let output: PublicKeysOutput = serde_json::from_str(public_json)
        .map_err(|_| crate::error::invalid_input("init public keys file contains invalid JSON"))?;
    validation::validate_text_field("init public keys info", &output.info)?;
    let peer_keys = remote_routes::PeerPublicKeys {
        eddsa: remote_routes::PeerDerKey {
            alg: output.keys.eddsa.alg,
            public_key_der_hex: output.keys.eddsa.public_key_der_hex,
        },
        xecdh: remote_routes::PeerRawKey {
            alg: output.keys.xecdh.alg,
            public_key_hex: output.keys.xecdh.public_key_hex,
        },
        ml_dsa: remote_routes::PeerDerKey {
            alg: output.keys.ml_dsa.alg,
            public_key_der_hex: output.keys.ml_dsa.public_key_der_hex,
        },
        ml_kem: remote_routes::PeerDerKey {
            alg: output.keys.ml_kem.alg,
            public_key_der_hex: output.keys.ml_kem.public_key_der_hex,
        },
    };
    remote_routes::validate_peer_public_keys("init public keys", &peer_keys)?;

    Ok(ValidatedInitPublicState {
        eddsa_public_key_der_hex: peer_keys.eddsa.public_key_der_hex,
        ml_dsa_public_key_der_hex: peer_keys.ml_dsa.public_key_der_hex,
    })
}

struct DecryptedInitOutput {
    aad: String,
    output: Zeroizing<InitOutput>,
}

fn decrypt_encrypted_init_output(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<DecryptedInitOutput, DynError> {
    validation::validate_symmetric_key(
        "init AES-256 key",
        key_hex,
        config::INTERNAL_KEYS_KEY_SIZE_BYTES,
    )?;

    let encrypted_input: EncryptedInitInput = serde_json::from_str(encrypted_json)
        .map_err(|_| crate::error::invalid_input("init keys file contains invalid JSON"))?;
    validation::validate_encrypted_payload(
        "keys_enc",
        &encrypted_input.keys_enc,
        "nonce",
        &encrypted_input.nonce,
        "aad",
        &encrypted_input.aad,
        config::INTERNAL_KEYS_NONCE_SIZE_BYTES,
    )?;
    let key = Zeroizing::new(hex::decode(key_hex)?);
    let ciphertext = hex::decode(encrypted_input.keys_enc)?;
    let nonce = hex::decode(encrypted_input.nonce)?;
    let decrypted = crypto::decrypt_symmetric(
        config::INTERNAL_KEYS_CIPHER,
        &ciphertext,
        &key,
        &nonce,
        encrypted_input.aad.as_bytes(),
    )
    .map_err(|err| {
        crate::error::forbidden(format!(
                "init keys file could not be decrypted: wrong init AES-256 key, stale VECTIS_UNSEAL_KEY, or init key material was regenerated ({err})"
            ))
    })?;
    let mut plaintext_bytes = Zeroizing::new(decrypted);
    let plaintext = Zeroizing::new(String::from_utf8(std::mem::take(&mut *plaintext_bytes))?);
    let output = serde_json::from_str::<InitOutput>(&plaintext)
        .map_err(|_| crate::error::invalid_input("init keys payload is not valid JSON"))?;

    Ok(DecryptedInitOutput {
        aad: encrypted_input.aad,
        output: Zeroizing::new(output),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn init_keys_aad_keeps_legacy_format_for_valid_fields() {
        let config = config::test_app_config().bootstrap_settings();
        let actual = init_keys_aad(&config).expect("valid init AAD must build");
        let expected = validation::build_aad(&[
            ("version", &config.protocol_version),
            ("hostname", &config.sender_hostname),
            ("type", "init-keys"),
            ("cipher", config::INTERNAL_KEYS_CIPHER),
        ]);

        assert_eq!(actual, expected);
    }

    #[test]
    fn init_keys_aad_rejects_delimiters_in_dynamic_fields() {
        let mut config = config::test_app_config().bootstrap_settings();
        config.protocol_version = String::from("v1;type=evil");
        let err = init_keys_aad(&config).expect_err("protocol version delimiter must fail");
        assert!(err.to_string().contains("must not contain ';' or '='"));

        let mut config = config::test_app_config().bootstrap_settings();
        config.sender_hostname = String::from("node=a");
        let err = init_keys_aad(&config).expect_err("sender hostname delimiter must fail");
        assert!(err.to_string().contains("must not contain ';' or '='"));
    }

    #[test]
    fn public_init_rejects_mislabeled_der_with_init_field_context() {
        let output = create_encrypted_init_output_json(
            &crate::core::config::test_app_config().bootstrap_settings(),
        )
        .unwrap();
        let baseline: Value = serde_json::from_str(&output.public_json).unwrap();
        for (slot, algorithm) in [
            ("eddsa", "Ed448"),
            ("ml-dsa", "ML-DSA-65"),
            ("ml-dsa", "ML-DSA-87"),
            ("ml-kem", "ML-KEM-768"),
            ("ml-kem", "ML-KEM-1024"),
        ] {
            let mut altered = baseline.clone();
            altered["keys"][slot]["alg"] = Value::String(algorithm.to_string());
            let content = altered.to_string();
            assert!(validate_init_public_artifact_encoding(&content).is_ok());
            let err = load_validated_init_public_state(&content).err().unwrap();
            assert!(
                err.to_string()
                    .starts_with(&format!("init public keys.{slot}."))
            );
            assert!(
                err.to_string()
                    .contains("algorithm does not match key material")
            );
            assert!(!err.to_string().contains("remote_routes"));
        }
    }

    fn rewrite_authenticated_init(
        output: &EncryptedInitJsonOutput,
        change: impl FnOnce(&mut InitOutput),
    ) -> String {
        let mut decrypted =
            decrypt_encrypted_init_output(&output.json, &output.encryption_key_hex).unwrap();
        change(&mut decrypted.output);
        let plaintext = Zeroizing::new(serde_json::to_string(&*decrypted.output).unwrap());
        let key = Zeroizing::new(hex::decode(&*output.encryption_key_hex).unwrap());
        let nonce = crypto::random_bytes(config::INTERNAL_KEYS_NONCE_SIZE_BYTES).unwrap();
        let ciphertext = crypto::encrypt_symmetric(
            config::INTERNAL_KEYS_CIPHER,
            &plaintext,
            &key,
            &nonce,
            decrypted.aad.as_bytes(),
        )
        .unwrap();
        serde_json::json!({"keys_enc":hex::encode(ciphertext), "nonce":hex::encode(nonce), "aad":decrypted.aad}).to_string()
    }

    #[test]
    fn authenticated_private_init_checks_algorithm_identity_and_keeps_aliases() {
        let settings = crate::core::config::test_app_config().bootstrap_settings();
        let output = create_encrypted_init_output_json(&settings).unwrap();
        for (slot, algorithm) in [
            ("eddsa", "Ed448"),
            ("ml-dsa", "ML-DSA-65"),
            ("ml-kem", "ML-KEM-768"),
            ("xecdh", "X448"),
        ] {
            let altered = rewrite_authenticated_init(&output, |material| match slot {
                "eddsa" => material.keys.eddsa.variant = algorithm.to_string(),
                "ml-dsa" => material.keys.ml_dsa.variant = algorithm.to_string(),
                "ml-kem" => material.keys.ml_kem.variant = algorithm.to_string(),
                "xecdh" => material.keys.xecdh.variant = algorithm.to_string(),
                _ => unreachable!(),
            });
            let err = load_validated_init_state(&settings, &altered, &output.encryption_key_hex)
                .err()
                .unwrap();
            assert!(err.to_string().starts_with(&format!("init.keys.{slot}.")));
            assert!(
                err.to_string()
                    .contains("algorithm does not match key material")
            );
        }
        let aliases = rewrite_authenticated_init(&output, |material| {
            material.keys.ml_dsa.variant = "ML-DSA-4x4".to_string();
            material.keys.ml_kem.variant = "MLKEM512".to_string();
        });
        assert!(load_validated_init_state(&settings, &aliases, &output.encryption_key_hex).is_ok());
        let mut rng = crypto::new_rng().unwrap();
        let other = crypto::create_eddsa_private_key_with_rng(&mut rng, "Ed25519").unwrap();
        let wrong_public =
            hex::encode(crypto::public_key_der(&crypto::public_key(&other).unwrap()).unwrap());
        let mismatched_pair = rewrite_authenticated_init(&output, |material| {
            material.keys.eddsa.public_key_der_hex = wrong_public
        });
        assert!(
            load_validated_init_state(&settings, &mismatched_pair, &output.encryption_key_hex)
                .is_err()
        );
    }

    #[test]
    fn init_public_output_contains_only_validated_public_material() {
        let output = create_encrypted_init_output_json(
            &crate::core::config::test_app_config().bootstrap_settings(),
        )
        .expect("init output must be created");
        let value: Value = serde_json::from_str(&output.public_json).unwrap();
        let rendered = output.public_json.as_str();

        assert!(value.get("info").is_some());
        assert!(value.get("keys").is_some());
        assert!(!rendered.contains("private_key"));
        assert!(!rendered.contains("\"key_hex\""));
        assert!(load_validated_init_public_state(&output.public_json).is_ok());

        let mut invalid = value;
        invalid["unexpected"] = Value::Bool(true);
        assert!(load_validated_init_public_state(&invalid.to_string()).is_err());
    }

    #[test]
    fn structural_init_artifact_validators_reject_unknown_fields() {
        let encrypted = r#"{"keys_enc":"00000000000000000000000000000000","nonce":"000000000000000000000000","aad":"type=init"}"#;
        assert!(validate_init_encrypted_artifact_encoding(encrypted).is_ok());
        assert!(validate_init_encrypted_artifact_encoding(
            r#"{"keys_enc":"00000000000000000000000000000000","nonce":"000000000000000000000000","aad":"type=init","extra":true}"#
        )
        .is_err());
        let malformed = "{\"keys\u{7f}enc\":\"00\"}";
        let error = validate_init_encrypted_artifact_encoding(malformed).unwrap_err();
        assert!(
            !error.to_string().chars().any(char::is_control),
            "structural validation errors must not echo control characters"
        );

        let public = r#"{"info":"version=v1;hostname=node.local;type=init-keys;cipher=AES-256/GCM","keys":{"eddsa":{"alg":"Ed25519","public_key_der_hex":"aa"},"xecdh":{"alg":"X25519","public_key_hex":"aa"},"ml-dsa":{"alg":"ML-DSA-44","public_key_der_hex":"aa"},"ml-kem":{"alg":"ML-KEM-512","public_key_der_hex":"aa"}}}"#;
        assert!(validate_init_public_artifact_encoding(public).is_ok());
        assert!(
            validate_init_public_artifact_encoding(r#"{"info":"valid","keys":{},"extra":true}"#)
                .is_err()
        );
    }

    #[test]
    fn reconstructs_identical_public_output_from_validated_init_state() {
        let output = create_encrypted_init_output_json(
            &crate::core::config::test_app_config().bootstrap_settings(),
        )
        .expect("init output must be created");
        let init_state = load_validated_init_state(
            &crate::core::config::test_app_config().bootstrap_settings(),
            &output.json,
            &output.encryption_key_hex,
        )
        .unwrap();

        assert_eq!(
            init_public_keys_json(&init_state).unwrap(),
            output.public_json
        );
    }
}
