use std::fmt;

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use vault_state::cbor::Value;
use vault_state::{Hash, Id};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::random;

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

/// What a device signs when it logs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceLogin {
    pub user_id: Id,
    pub device_id: Id,
    /// Belongs to one login only: the hash of its token, or the nonce of a
    /// restored server.
    pub session: Hash,
}

impl DeviceLogin {
    fn encode(&self) -> Vec<u8> {
        Value::Array(vec![
            Value::Text("vault/v1/device-login".into()),
            Value::Bytes(self.user_id.to_vec()),
            Value::Bytes(self.device_id.to_vec()),
            Value::Bytes(self.session.to_vec()),
        ])
        .encode()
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
    fn proofs_belong_to_one_login_of_one_device() {
        let key = DeviceKey::generate().unwrap();
        let login = DeviceLogin {
            user_id: [1; 16],
            device_id: [2; 16],
            session: [3; 32],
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
                session: [9; 32],
                ..login
            },
        ] {
            assert!(!changed.is_proven(&key.public_key(), &proof));
        }
    }
}
