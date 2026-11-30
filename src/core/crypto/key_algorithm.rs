use crate::error::DynError;

macro_rules! asymmetric_algorithms {
    ($($variant:ident => ($name:literal, $oid:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum AsymmetricAlgorithm { $($variant),+ }

        impl AsymmetricAlgorithm {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn from_name(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$variant),)+ _ => None }
            }

            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }

            fn oid(self) -> &'static str {
                match self { $(Self::$variant => $oid),+ }
            }

            fn from_oid(oid: &str) -> Option<Self> {
                match oid { $($oid => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

asymmetric_algorithms! {
    X25519 => ("X25519", "1.3.101.110"),
    X448 => ("X448", "1.3.101.111"),
    Ed25519 => ("Ed25519", "1.3.101.112"),
    Ed448 => ("Ed448", "1.3.101.113"),
    MlDsa44 => ("ML-DSA-44", "2.16.840.1.101.3.4.3.17"),
    MlDsa65 => ("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
    MlDsa87 => ("ML-DSA-87", "2.16.840.1.101.3.4.3.19"),
    MlKem512 => ("ML-KEM-512", "2.16.840.1.101.3.4.4.1"),
    MlKem768 => ("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
    MlKem1024 => ("ML-KEM-1024", "2.16.840.1.101.3.4.4.3"),
    SlhDsaShake256s => ("SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30"),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyExpectation {
    Exact(AsymmetricAlgorithm),
    EdDsa,
    MlDsa,
}

impl KeyExpectation {
    pub fn exact(field: &str, name: &str) -> Result<Self, DynError> {
        AsymmetricAlgorithm::from_name(name)
            .or_else(|| {
                super::MlDsaVariant::from_name(name)
                    .and_then(|variant| AsymmetricAlgorithm::from_name(variant.name()))
            })
            .or_else(|| {
                super::MlKemVariant::from_name(name)
                    .and_then(|variant| AsymmetricAlgorithm::from_name(variant.name()))
            })
            .map(Self::Exact)
            .ok_or_else(|| {
                crate::error::invalid_input(format!("{field} algorithm is not supported"))
            })
    }

    pub(super) fn check_oid(
        self,
        field: &str,
        oid: Result<botan::OID, botan::Error>,
    ) -> Result<(), DynError> {
        let oid = oid.and_then(|oid| oid.as_string()).map_err(|_| {
            crate::error::internal(format!("{field} algorithm identity could not be read"))
        })?;
        let matches = match self {
            Self::Exact(expected) => oid == expected.oid(),
            Self::EdDsa => matches!(
                AsymmetricAlgorithm::from_oid(&oid),
                Some(AsymmetricAlgorithm::Ed25519 | AsymmetricAlgorithm::Ed448)
            ),
            Self::MlDsa => matches!(
                AsymmetricAlgorithm::from_oid(&oid),
                Some(
                    AsymmetricAlgorithm::MlDsa44
                        | AsymmetricAlgorithm::MlDsa65
                        | AsymmetricAlgorithm::MlDsa87
                )
            ),
        };
        if !matches {
            return Err(crate::error::invalid_input(format!(
                "{field} algorithm does not match key material"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto;
    use crate::error::VectisError;
    use std::collections::HashSet;
    use std::sync::OnceLock;
    use zeroize::Zeroizing;

    struct Fixture {
        algorithm: AsymmetricAlgorithm,
        oid: &'static str,
        public: String,
        private: Zeroizing<String>,
    }

    fn fixtures() -> &'static [Fixture] {
        static FIXTURES: OnceLock<Vec<Fixture>> = OnceLock::new();
        FIXTURES.get_or_init(|| {
            use AsymmetricAlgorithm::*;
            [
                (X25519, "X25519", "", "1.3.101.110"),
                (X448, "X448", "", "1.3.101.111"),
                (Ed25519, "Ed25519", "", "1.3.101.112"),
                (Ed448, "Ed448", "", "1.3.101.113"),
                (MlDsa44, "ML-DSA", "ML-DSA-4x4", "2.16.840.1.101.3.4.3.17"),
                (MlDsa65, "ML-DSA", "ML-DSA-6x5", "2.16.840.1.101.3.4.3.18"),
                (MlDsa87, "ML-DSA", "ML-DSA-8x7", "2.16.840.1.101.3.4.3.19"),
                (MlKem512, "ML-KEM", "ML-KEM-512", "2.16.840.1.101.3.4.4.1"),
                (MlKem768, "ML-KEM", "ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
                (MlKem1024, "ML-KEM", "ML-KEM-1024", "2.16.840.1.101.3.4.4.3"),
                (
                    SlhDsaShake256s,
                    "SLH-DSA",
                    "SLH-DSA-SHAKE-256s",
                    "2.16.840.1.101.3.4.3.30",
                ),
            ]
            .into_iter()
            .map(|(algorithm, family, parameters, oid)| {
                let mut rng = crypto::new_rng().unwrap();
                let private = botan::Privkey::create(family, parameters, &mut rng).unwrap();
                let public = private.pubkey().unwrap();
                let private_der = Zeroizing::new(private.der_encode().unwrap());
                Fixture {
                    algorithm,
                    oid,
                    public: hex::encode(public.der_encode().unwrap()),
                    private: Zeroizing::new(hex::encode(&*private_der)),
                }
            })
            .collect()
        })
    }

    #[test]
    fn catalog_has_independent_fixtures_for_every_algorithm() {
        let expected: HashSet<_> = AsymmetricAlgorithm::ALL.iter().copied().collect();
        let actual: HashSet<_> = fixtures().iter().map(|fixture| fixture.algorithm).collect();
        assert_eq!(fixtures().len(), expected.len());
        assert_eq!(actual, expected);
        for fixture in fixtures() {
            assert_eq!(fixture.algorithm.oid(), fixture.oid);
            assert_eq!(
                AsymmetricAlgorithm::from_name(fixture.algorithm.name()),
                Some(fixture.algorithm)
            );
        }
    }

    #[test]
    fn exact_expectations_reject_all_other_algorithms_for_both_der_types() {
        for fixture in fixtures() {
            for &algorithm in AsymmetricAlgorithm::ALL {
                let expectation = KeyExpectation::Exact(algorithm);
                let public =
                    crypto::load_public_key_der_hex("fixture.public", expectation, &fixture.public);
                let private = crypto::load_private_key_der_hex(
                    "fixture.private",
                    expectation,
                    &fixture.private,
                );
                assert_eq!(
                    public.is_ok(),
                    algorithm == fixture.algorithm,
                    "public {:?}/{algorithm:?}",
                    fixture.algorithm
                );
                assert_eq!(
                    private.is_ok(),
                    algorithm == fixture.algorithm,
                    "private {:?}/{algorithm:?}",
                    fixture.algorithm
                );
                if algorithm == fixture.algorithm {
                    assert_eq!(
                        public.unwrap().oid().unwrap().as_string().unwrap(),
                        fixture.oid
                    );
                    assert_eq!(
                        private.unwrap().oid().unwrap().as_string().unwrap(),
                        fixture.oid
                    );
                } else {
                    for err in [public.err().unwrap(), private.err().unwrap()] {
                        assert!(matches!(
                            err.downcast_ref::<VectisError>(),
                            Some(VectisError::InvalidInput(_))
                        ));
                        assert!(!err.to_string().contains(&fixture.public));
                        assert!(!err.to_string().contains(fixture.private.as_str()));
                        assert!(!err.to_string().chars().any(char::is_control));
                    }
                }
            }
        }
    }

    #[test]
    fn family_expectations_are_closed_to_their_signature_slots() {
        use AsymmetricAlgorithm::*;
        for fixture in fixtures() {
            for (expectation, accepted) in [
                (
                    KeyExpectation::EdDsa,
                    matches!(fixture.algorithm, Ed25519 | Ed448),
                ),
                (
                    KeyExpectation::MlDsa,
                    matches!(fixture.algorithm, MlDsa44 | MlDsa65 | MlDsa87),
                ),
            ] {
                assert_eq!(
                    crypto::load_public_key_der_hex("public", expectation, &fixture.public).is_ok(),
                    accepted
                );
                assert_eq!(
                    crypto::load_private_key_der_hex("private", expectation, &fixture.private)
                        .is_ok(),
                    accepted
                );
            }
        }
    }

    #[test]
    fn malformed_der_and_identity_errors_are_sanitized() {
        for content in ["", "aa", "zz", "secret-canary", "\n"] {
            for err in [
                crypto::load_public_key_der_hex("public", KeyExpectation::EdDsa, content)
                    .err()
                    .unwrap(),
                crypto::load_private_key_der_hex("private", KeyExpectation::EdDsa, content)
                    .err()
                    .unwrap(),
                crypto::validate_x_key_agreement_public_key_hex("raw", "X25519", content)
                    .err()
                    .unwrap(),
            ] {
                assert!(matches!(
                    err.downcast_ref::<VectisError>(),
                    Some(VectisError::InvalidInput(_))
                ));
                assert!(!err.to_string().contains("secret-canary"));
                assert!(!err.to_string().chars().any(char::is_control));
            }
        }
        let cause = botan::Pubkey::load_der(b"secret-canary").err().unwrap();
        let err = KeyExpectation::EdDsa
            .check_oid("public", Err(cause))
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<VectisError>(),
            Some(VectisError::Internal(_))
        ));
        assert!(!err.to_string().contains("secret-canary"));
    }
}
