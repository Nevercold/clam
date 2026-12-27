use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::cbor::{Value, record};

pub type Hash = [u8; 32];
pub type Id = [u8; 16];

/// Purpose of a signed object. Each one has its own signature domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    VaultGenesis,
    MemberList,
    Manifest,
    AccountState,
    KeyBundle,
    Share,
    ServerChallenge,
    EmergencyAccess,
    OrgGenesis,
    OrgState,
    OrgRootApproval,
    OrgRecovery,
    AccountDeletion,
    Backup,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::VaultGenesis => "vault-genesis",
            Kind::MemberList => "member-list",
            Kind::Manifest => "manifest",
            Kind::AccountState => "account-state",
            Kind::KeyBundle => "key-bundle",
            Kind::Share => "share",
            Kind::ServerChallenge => "server-challenge",
            Kind::EmergencyAccess => "emergency-access",
            Kind::OrgGenesis => "org-genesis",
            Kind::OrgState => "org-state",
            Kind::OrgRootApproval => "org-root-approval",
            Kind::OrgRecovery => "org-recovery",
            Kind::AccountDeletion => "account-deletion",
            Kind::Backup => "backup",
        }
    }
}

/// Hash that identifies an object. It does not cover the signature.
pub fn hash(kind: Kind, payload: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(b"vault/v1/hash/")
        .chain_update(kind.name())
        .chain_update([0])
        .chain_update(payload)
        .finalize()
        .into()
}

pub fn fingerprint(public_key: &[u8; 32]) -> Hash {
    Sha256::digest(public_key).into()
}

fn message(kind: Kind, payload: &[u8]) -> Vec<u8> {
    [b"vault/v1/", kind.name().as_bytes(), &[0], payload].concat()
}

/// A decoded envelope. Its contents are untrusted until [`Signed::verify`]
/// returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    kind: String,
    payload: Vec<u8>,
    public_key: [u8; 32],
    signature: [u8; 64],
}

impl Signed {
    pub fn sign(kind: Kind, payload: Vec<u8>, key: &SigningKey) -> Signed {
        Signed {
            kind: kind.name().to_owned(),
            signature: key.sign(&message(kind, &payload)).to_bytes(),
            public_key: key.verifying_key().to_bytes(),
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        record([
            Value::Text(self.kind.clone()),
            Value::Bytes(self.payload.clone()),
            Value::Bytes(self.public_key.to_vec()),
            Value::Bytes(self.signature.to_vec()),
        ])
        .encode()
    }

    pub fn decode(input: &[u8]) -> Result<Signed, Error> {
        let [kind, payload, public_key, signature] = Value::decode(input)?.fields()?;
        let Value::Text(kind) = kind else {
            return Err(Error::Encoding);
        };
        Ok(Signed {
            kind,
            payload: payload.bytes()?,
            public_key: public_key.fixed()?,
            signature: signature.fixed()?,
        })
    }

    /// The payload without a check. Only for what was verified before it was
    /// stored.
    pub fn stored_payload(&self) -> &[u8] {
        &self.payload
    }

    /// Checks type and signature. Returns the payload and the fingerprint of
    /// the signer. Whether that signer is allowed to sign is up to the caller.
    pub fn verify(&self, expected: Kind) -> Result<(&[u8], Hash), Error> {
        if self.kind != expected.name() {
            return Err(Error::WrongType);
        }
        if !is_canonical(&self.public_key) {
            return Err(Error::Signature);
        }
        VerifyingKey::from_bytes(&self.public_key)
            .and_then(|key| {
                key.verify_strict(
                    &message(expected, &self.payload),
                    &Signature::from_bytes(&self.signature),
                )
            })
            .map_err(|_| Error::Signature)?;
        Ok((&self.payload, fingerprint(&self.public_key)))
    }
}

/// Signed by a user who deletes the account, so that others can remove them
/// from their lists without trusting the server.
pub fn account_deletion(user_id: &Id, time: u64) -> Vec<u8> {
    let user_id = Value::Bytes(user_id.to_vec());
    record([Value::Uint(2), user_id, Value::Uint(time)]).encode()
}

/// A statement by someone who deletes their account. It only counts for lists
/// that have the user and the signer in the same entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeletion {
    pub user_id: Id,
    pub signer: Hash,
    /// In seconds since 1970. The first statements had none.
    pub time: Option<u64>,
}

pub fn verify_account_deletion(signed: &Signed) -> Result<AccountDeletion, Error> {
    let (payload, signer) = signed.verify(Kind::AccountDeletion)?;
    let value = Value::decode(payload)?;
    let (expected, version, user_id, time) = match value.clone().fields() {
        Ok([version, user_id, time]) => (2, version, user_id, Some(time.uint()?)),
        Err(_) => {
            let [version, user_id] = value.fields()?;
            (1, version, user_id, None)
        }
    };
    if version.uint()? != expected {
        return Err(Error::Version);
    }
    Ok(AccountDeletion {
        user_id: user_id.fixed()?,
        signer,
        time,
    })
}

/// Whether the encoded y coordinate is below the field prime 2^255 - 19.
fn is_canonical(public_key: &[u8; 32]) -> bool {
    let [first, middle @ .., last] = public_key;
    !(*first >= 0xed && middle.iter().all(|b| *b == 0xff) && last & 0x7f == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletions_name_the_user_and_the_signer() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let signer = fingerprint(&key.verifying_key().to_bytes());
        let expected = |time| AccountDeletion {
            user_id: [1; 16],
            signer,
            time,
        };
        let signed = Signed::sign(Kind::AccountDeletion, account_deletion(&[1; 16], 5), &key);
        assert_eq!(verify_account_deletion(&signed), Ok(expected(Some(5))));
        let payload = record([Value::Uint(1), Value::Bytes(vec![1; 16])]).encode();
        let first = Signed::sign(Kind::AccountDeletion, payload, &key);
        assert_eq!(verify_account_deletion(&first), Ok(expected(None)));

        let payload = record([Value::Uint(2), Value::Bytes(vec![1; 16])]).encode();
        let newer = Signed::sign(Kind::AccountDeletion, payload, &key);
        assert_eq!(verify_account_deletion(&newer), Err(Error::Version));
        let other = Signed::sign(Kind::OrgRootApproval, account_deletion(&[1; 16], 5), &key);
        assert_eq!(verify_account_deletion(&other), Err(Error::WrongType));
    }

    #[test]
    fn non_canonical_keys_are_detected() {
        let mut key = [0xff; 32];
        key[31] = 0x7f;
        key[0] = 0xed;
        assert!(!is_canonical(&key));
        key[31] = 0xff;
        assert!(!is_canonical(&key));
        key[0] = 0xec;
        assert!(is_canonical(&key));
    }
}
