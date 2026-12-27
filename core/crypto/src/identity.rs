use std::fmt;

use ed25519_dalek::SigningKey;
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Kind, Signed, fingerprint};
use zeroize::Zeroizing;

use crate::aead::{open, seal};
use crate::kem::{self, DecryptionKey, SUITE, Sealed, is_public_key};
use crate::keys::random;
use crate::{AccountKey, Error};

const OWN_SECRET: &[u8] = b"vault/v1/own-secret";

/// A user's private keys.
pub struct Identity {
    signing: SigningKey,
    pub(crate) decryption: DecryptionKey,
}

fn context(user_id: &Id, number: u64) -> Value {
    Value::Array(vec![
        Value::Text("vault/v1/identity".into()),
        Value::Bytes(user_id.to_vec()),
        Value::Uint(number),
    ])
}

fn own_context(purpose: &str, subject: &[u8]) -> Vec<u8> {
    let fields = [
        Value::Uint(SUITE),
        Value::Text(purpose.into()),
        Value::Bytes(subject.to_vec()),
    ];
    Value::Array(fields.into()).encode()
}

impl Identity {
    pub fn generate() -> Result<Identity, Error> {
        let seed = Zeroizing::new(random()?);
        Ok(Identity {
            signing: SigningKey::from_bytes(&seed),
            decryption: DecryptionKey::generate()?,
        })
    }

    pub fn fingerprint(&self) -> Hash {
        fingerprint(&self.signing.verifying_key().to_bytes())
    }

    pub fn sign(&self, kind: Kind, payload: Vec<u8>) -> Signed {
        Signed::sign(kind, payload, &self.signing)
    }

    /// Encrypts the private keys. `number` is the number of the key bundle.
    pub fn seal(&self, key: &AccountKey, user_id: &Id, number: u64) -> Result<Vec<u8>, Error> {
        let plaintext = Zeroizing::new(
            record([
                Value::Uint(1),
                Value::Bytes(self.signing.to_bytes().to_vec()),
                Value::Bytes(self.decryption.expose().to_vec()),
            ])
            .encode(),
        );
        seal(key.expose(), &context(user_id, number), &plaintext)
    }

    pub fn open(
        sealed: &[u8],
        key: &AccountKey,
        user_id: &Id,
        number: u64,
    ) -> Result<Identity, Error> {
        let plaintext = open(key.expose(), &context(user_id, number), sealed)?;
        let [version, signing, decryption] = Value::decode(&plaintext)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        let seed = Zeroizing::new(signing.fixed()?);
        Ok(Identity {
            signing: SigningKey::from_bytes(&seed),
            decryption: DecryptionKey::from_bytes(decryption.fixed()?),
        })
    }

    /// Encrypts a secret for the user alone. Others can get the key of the vault
    /// it is stored in. `purpose` and `subject` say what the secret is.
    pub fn seal_own(&self, purpose: &str, subject: &[u8], secret: &[u8]) -> Result<Vec<u8>, Error> {
        let context = own_context(purpose, subject);
        let public_key = self.decryption.public_key()?;
        let sealed = kem::seal(&public_key, OWN_SECRET, secret, &context)?;
        let fields = [
            Value::Uint(SUITE),
            Value::Bytes(sealed.encapsulated),
            Value::Bytes(sealed.ciphertext),
        ];
        Ok(record(fields).encode())
    }

    pub fn open_own(
        &self,
        purpose: &str,
        subject: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let [suite, encapsulated, ciphertext] = Value::decode(sealed)?.fields()?;
        if suite.uint()? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let sealed = Sealed {
            encapsulated: encapsulated.bytes()?,
            ciphertext: ciphertext.bytes()?,
        };
        let context = own_context(purpose, subject);
        self.decryption.open(&sealed, OWN_SECRET, &context)
    }

    pub fn key_bundle(&self, user_id: &Id, number: u64) -> Result<Signed, Error> {
        let suite = record([
            Value::Uint(SUITE),
            Value::Bytes(self.decryption.public_key()?),
        ]);
        let payload = record([
            Value::Uint(1),
            Value::Bytes(user_id.to_vec()),
            Value::Uint(number),
            Value::Array(vec![suite]),
        ]);
        Ok(self.sign(Kind::KeyBundle, payload.encode()))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(..)")
    }
}

/// Verified public keys of a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBundle {
    pub(crate) user_id: Id,
    pub(crate) fingerprint: Hash,
    number: u64,
    pub(crate) public_key: Vec<u8>,
}

impl KeyBundle {
    /// `pinned` is the fingerprint the client verified for this user, and
    /// `min_number` the highest bundle number it has seen for it.
    pub fn verify(
        signed: &Signed,
        user_id: &Id,
        pinned: &Hash,
        min_number: u64,
    ) -> Result<KeyBundle, Error> {
        let (payload, signer) = signed.verify(Kind::KeyBundle)?;
        if signer != *pinned {
            return Err(vault_state::Error::NotPermitted.into());
        }
        let [version, subject, number, suites] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        if subject.fixed::<16>()? != *user_id {
            return Err(vault_state::Error::WrongSubject.into());
        }
        let number = number.uint()?;
        if number == 0 || number < min_number {
            return Err(Error::StaleKeyBundle);
        }

        let mut previous = None;
        let mut known = None;
        for entry in suites.array()? {
            let [suite, public_key] = entry.fields()?;
            let suite = suite.uint()?;
            if previous >= Some(suite) {
                return Err(vault_state::Error::Encoding.into());
            }
            previous = Some(suite);
            if suite == SUITE {
                known = Some(public_key.bytes()?).filter(|key| is_public_key(key));
            }
        }
        Ok(KeyBundle {
            user_id: *user_id,
            fingerprint: signer,
            number,
            public_key: known.ok_or(Error::UnsupportedSuite)?,
        })
    }

    pub fn number(&self) -> u64 {
        self.number
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn own_secrets_need_the_same_identity_and_context() {
        let identity = Identity::generate().unwrap();
        let sealed = identity.seal_own("a", &[1], b"secret").unwrap();
        let opened = identity.open_own("a", &[1], &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"secret");
        assert!(identity.open_own("b", &[1], &sealed).is_err());
        assert!(identity.open_own("a", &[2], &sealed).is_err());
        let other = Identity::generate().unwrap();
        assert!(other.open_own("a", &[1], &sealed).is_err());
    }
}
