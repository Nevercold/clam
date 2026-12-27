use std::fmt;

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use vault_state::cbor::Value;
use vault_state::{Hash, Id};
use zeroize::Zeroizing;

use crate::keys::random;
use crate::{Error, blob_hash};

/// Key pair of a device. Its public key is in the account state.
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    pub fn generate() -> Result<Self, Error> {
        loop {
            let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(random()?);
            // Fails only for zero and numbers above the order of the group.
            if let Ok(key) = SigningKey::from_slice(bytes.as_slice()) {
                return Ok(DeviceKey(key));
            }
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_bytes().to_vec())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        SigningKey::from_slice(bytes)
            .map(DeviceKey)
            .map_err(|_| Error::Decrypt)
    }

    /// Uncompressed point, as it appears in the account state.
    pub fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Proves to the server that a login comes from this device.
    pub fn prove(&self, login: &DeviceLogin) -> Vec<u8> {
        let signature: Signature = self.0.sign(&login.encode());
        signature.to_bytes().to_vec()
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceKey(..)")
    }
}

/// What a person reads to the admin of a restored server, so that it accepts
/// this device. Long enough that nobody finds another key with the same code.
pub fn device_code(public_key: &[u8]) -> String {
    let hash = blob_hash(&[b"vault/v1/device-code", public_key].concat());
    let groups: Vec<String> = hash
        .chunks(2)
        .take(4)
        .map(|pair| pair.iter().map(|byte| format!("{byte:02x}")).collect())
        .collect();
    groups.join("-")
}

/// What a device signs when it logs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceLogin {
    pub user_id: Id,
    pub device_id: Id,
    pub session: DeviceSession,
}

/// Belongs to one login only. The server chooses the nonce, so a proof for one
/// kind must not work for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSession {
    /// The hash of the token.
    Token(Hash),
    /// From a restored server.
    Challenge { server_id: Id, nonce: Hash },
}

impl DeviceLogin {
    fn encode(&self) -> Vec<u8> {
        let bytes = |bytes: &[u8]| Value::Bytes(bytes.to_vec());
        let (user_id, device_id) = (bytes(&self.user_id), bytes(&self.device_id));
        let fields = match &self.session {
            DeviceSession::Token(hash) => vec![
                Value::Text("vault/v1/device-login".into()),
                user_id,
                device_id,
                bytes(hash),
            ],
            DeviceSession::Challenge { server_id, nonce } => vec![
                Value::Text("vault/v1/device-reconcile".into()),
                bytes(server_id),
                user_id,
                device_id,
                bytes(nonce),
            ],
        };
        Value::Array(fields).encode()
    }

    /// `public_key` is from the account state.
    pub fn is_proven(&self, public_key: &[u8], proof: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (
            VerifyingKey::from_sec1_bytes(public_key),
            Signature::from_slice(proof),
        ) else {
            return false;
        };
        key.verify(&self.encode(), &signature).is_ok()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codes_belong_to_one_key() {
        let code = device_code(&[1; 65]);
        assert_eq!(code, device_code(&[1; 65]));
        assert_ne!(code, device_code(&[2; 65]));
        assert_eq!(code.split('-').map(str::len).collect::<Vec<_>>(), [4; 4]);
    }

    #[test]
    fn proofs_belong_to_one_login_of_one_device() {
        let key = DeviceKey::generate().unwrap();
        let login = DeviceLogin {
            user_id: [1; 16],
            device_id: [2; 16],
            session: DeviceSession::Token([3; 32]),
        };
        let proof = key.prove(&login);
        let stored = DeviceKey::from_bytes(&key.to_bytes()).unwrap();
        assert!(login.is_proven(&stored.public_key(), &proof));

        let other = DeviceKey::generate().unwrap();
        assert!(!login.is_proven(&other.public_key(), &proof));
        assert!(!login.is_proven(&key.public_key(), &[]));
        assert!(!login.is_proven(&[], &proof));
        for changed in [
            DeviceLogin {
                user_id: [9; 16],
                ..login
            },
            DeviceLogin {
                device_id: [9; 16],
                ..login
            },
            DeviceLogin {
                session: DeviceSession::Token([9; 32]),
                ..login
            },
            DeviceLogin {
                session: DeviceSession::Challenge {
                    server_id: [1; 16],
                    nonce: [3; 32],
                },
                ..login
            },
        ] {
            assert!(!changed.is_proven(&key.public_key(), &proof));
        }
    }
}
