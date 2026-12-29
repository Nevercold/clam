use vault_client::{Error, ErrorCode};

/// Errors that apps handle differently. The message is for logs, apps show
/// their own localized text.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VaultError {
    #[error("{0}")]
    Offline(String),
    /// Something else than the API, or an older version of it.
    #[error("the server sent an unexpected response")]
    UnexpectedResponse,
    /// A proxy in front of the server wants something else, like an
    /// [`crate::AccessHeader`].
    #[error("something in front of the server refuses the connection")]
    Blocked,
    #[error("this header cannot be used")]
    InvalidHeader,
    #[error("the server address has to start with https://")]
    InsecureServer,
    #[error("wrong password")]
    WrongPassword,
    #[error("the password is too easy to guess")]
    WeakPassword,
    #[error("invalid Secret Key or recovery key")]
    InvalidKey,
    /// The session has ended. [`crate::Session::reconnect`] starts a new one.
    #[error("signed out")]
    SignedOut,
    #[error("this device was removed from the account")]
    DeviceRemoved,
    /// The account has to be removed from this device and set up again.
    #[error("the identity of this account was replaced")]
    IdentityReplaced,
    /// Another device replaced the password of the account, which only the
    /// devices know. The account has to be removed here and set up again.
    #[error("the keys of this account were replaced")]
    KeysReplaced,
    /// The organization has to get the new keys, see
    /// [`crate::Session::start_key_login`].
    #[error("a login for the key server is required")]
    KeyServerLogin,
    /// It takes 15 minutes at most.
    #[error("another device is replacing the keys of this account")]
    KeysChanging,
    /// People need an account before they can join this organization.
    #[error("this organization has no key server")]
    NoKeyServer,
    /// The changes of the user are kept until then.
    #[error("someone who has left can still open this vault, until an admin has synced")]
    MembersOutdated,
    #[error("the email address is already in use")]
    EmailTaken,
    #[error("the server does not accept new accounts without an invitation")]
    RegistrationClosed,
    #[error("too many requests")]
    TooManyRequests,
    #[error("the storage of this account is full")]
    StorageFull,
    #[error("not found")]
    NotFound,
    /// The keys of an account have a format this version does not know.
    #[error("unknown format of the keys")]
    OtherVersion,
    #[error("this is not a complete invitation link")]
    InvalidLink,
    #[error("the invitation is for an account on another server")]
    OtherServer,
    /// The user has to log in at the identity provider of the organization.
    #[error("a login is required")]
    LoginRequired,
    /// Members with new keys need an invitation from
    /// [`crate::Session::invite_again`], which nobody else can use.
    #[error("this invitation was not made for this person")]
    OtherInvitation,
    #[error("this person has not logged in at the identity provider")]
    MissingLogin,
    #[error("the server does not work with this identity provider")]
    UnknownProvider,
    #[error("{0}")]
    LoginFailed(String),
    #[error("not permitted")]
    NotPermitted,
    /// Owners of an organization cannot delete their account.
    #[error("owners of an organization cannot delete their account")]
    OwnsOrganization,
    /// The server may have done it anyway, or do it later. Whoever wants to keep
    /// the account has to replace the identity.
    #[error("the server has not confirmed that the account is deleted")]
    DeletionUnconfirmed,
    /// After a restore, the admin has to release the account.
    #[error("the server was restored, and its admin has to release this account")]
    AccountBlocked,
    /// The same, with the code of this device as the message.
    #[error("{0}")]
    NotReleased(String),
    /// After a restore, the owner has to connect or the admin has to release
    /// the account.
    #[error("the server was restored and has not heard from the owner since")]
    OwnerNotBack,
    #[error("the identity of this person has not been verified")]
    UnverifiedContact,
    #[error("the identity of this person has changed")]
    ChangedIdentity,
    /// The server shows a history that contradicts what this device knows.
    #[error("{0}")]
    Tampered(String),
    #[error("{0}")]
    UnreadableFile(String),
    #[error("the file is encrypted")]
    EncryptedFile,
    #[error("the file or item is too large")]
    TooLarge,
    #[error("{0}")]
    Other(String),
}

impl From<Error> for VaultError {
    fn from(error: Error) -> Self {
        match error {
            Error::Network(message) => VaultError::Offline(message),
            Error::Response => VaultError::UnexpectedResponse,
            Error::Blocked => VaultError::Blocked,
            Error::InvalidHeader => VaultError::InvalidHeader,
            Error::InsecureServer => VaultError::InsecureServer,
            Error::WrongPassword => VaultError::WrongPassword,
            Error::WeakPassword => VaultError::WeakPassword,
            Error::NotFound => VaultError::NotFound,
            Error::InvalidLink => VaultError::InvalidLink,
            Error::OtherServer => VaultError::OtherServer,
            Error::OtherInvitation => VaultError::OtherInvitation,
            Error::MissingLogin => VaultError::MissingLogin,
            Error::Sso(error) => VaultError::LoginFailed(error.to_string()),
            Error::NotPermitted | Error::HomeVault => VaultError::NotPermitted,
            Error::OwnsOrganization => VaultError::OwnsOrganization,
            Error::UnverifiedContact => VaultError::UnverifiedContact,
            Error::ChangedIdentity => VaultError::ChangedIdentity,
            Error::DeviceRemoved => VaultError::DeviceRemoved,
            Error::IdentityReplaced => VaultError::IdentityReplaced,
            Error::KeysReplaced => VaultError::KeysReplaced,
            Error::KeyServerLogin => VaultError::KeyServerLogin,
            Error::KeysChanging => VaultError::KeysChanging,
            Error::DeletionUnconfirmed => VaultError::DeletionUnconfirmed,
            Error::OwnerNotBack => VaultError::OwnerNotBack,
            Error::NoKeyServer => VaultError::NoKeyServer,
            Error::MembersOutdated => VaultError::MembersOutdated,
            Error::Model(vault_model::Error::TooLarge) => VaultError::TooLarge,
            Error::NotReleased(code) => VaultError::NotReleased(code),
            Error::AccountFork
            | Error::VaultFork(_)
            | Error::State(_)
            | Error::Crypto(vault_crypto::Error::Protocol) => {
                VaultError::Tampered(error.to_string())
            }
            Error::Crypto(vault_crypto::Error::KeyText) => VaultError::InvalidKey,
            Error::Crypto(vault_crypto::Error::UnsupportedSuite) => VaultError::OtherVersion,
            Error::Refused(code) => match code {
                ErrorCode::Unauthorized | ErrorCode::FreshLoginRequired => VaultError::SignedOut,
                ErrorCode::ReconcileRequired => VaultError::AccountBlocked,
                ErrorCode::Taken => VaultError::EmailTaken,
                ErrorCode::RegistrationClosed => VaultError::RegistrationClosed,
                ErrorCode::TooManyRequests => VaultError::TooManyRequests,
                ErrorCode::LoginRequired => VaultError::LoginRequired,
                ErrorCode::UnknownProvider => VaultError::UnknownProvider,
                ErrorCode::StorageFull => VaultError::StorageFull,
                ErrorCode::NotFound => VaultError::NotFound,
                ErrorCode::AccountBlocked => VaultError::AccountBlocked,
                ErrorCode::Forbidden => VaultError::NotPermitted,
                _ => VaultError::Other(error.to_string()),
            },
            other => VaultError::Other(other.to_string()),
        }
    }
}

impl From<vault_exchange::Error> for VaultError {
    fn from(error: vault_exchange::Error) -> Self {
        match error {
            vault_exchange::Error::Encrypted => VaultError::EncryptedFile,
            vault_exchange::Error::WrongPassword => VaultError::WrongPassword,
            other => VaultError::UnreadableFile(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! check {
        ($($error:expr => $expected:pat,)*) => {
            $(let error = VaultError::from($error);
            assert!(matches!(error, $expected), "{error:?}");)*
        };
    }

    #[test]
    fn apps_can_tell_errors_apart() {
        check! {
            Error::Network("x".into()) => VaultError::Offline(_),
            Error::Response => VaultError::UnexpectedResponse,
            Error::Blocked => VaultError::Blocked,
            Error::InvalidHeader => VaultError::InvalidHeader,
            Error::InsecureServer => VaultError::InsecureServer,
            Error::WrongPassword => VaultError::WrongPassword,
            Error::WeakPassword => VaultError::WeakPassword,
            Error::NotFound => VaultError::NotFound,
            Error::InvalidLink => VaultError::InvalidLink,
            Error::OtherServer => VaultError::OtherServer,
            Error::OtherInvitation => VaultError::OtherInvitation,
            Error::MissingLogin => VaultError::MissingLogin,
            Error::HomeVault => VaultError::NotPermitted,
            Error::NotPermitted => VaultError::NotPermitted,
            Error::OwnsOrganization => VaultError::OwnsOrganization,
            Error::UnverifiedContact => VaultError::UnverifiedContact,
            Error::ChangedIdentity => VaultError::ChangedIdentity,
            Error::DeviceRemoved => VaultError::DeviceRemoved,
            Error::IdentityReplaced => VaultError::IdentityReplaced,
            Error::KeysReplaced => VaultError::KeysReplaced,
            Error::KeyServerLogin => VaultError::KeyServerLogin,
            Error::KeysChanging => VaultError::KeysChanging,
            Error::DeletionUnconfirmed => VaultError::DeletionUnconfirmed,
            Error::OwnerNotBack => VaultError::OwnerNotBack,
            Error::NoKeyServer => VaultError::NoKeyServer,
            Error::Model(vault_model::Error::TooLarge) => VaultError::TooLarge,
            Error::MembersOutdated => VaultError::MembersOutdated,
            Error::InUse => VaultError::Other(_),
            vault_exchange::Error::Encrypted => VaultError::EncryptedFile,
            vault_exchange::Error::WrongPassword => VaultError::WrongPassword,
            vault_exchange::Error::UnknownFormat => VaultError::UnreadableFile(_),
        }
    }

    #[test]
    fn signs_of_an_attack_are_not_hidden() {
        check! {
            Error::AccountFork => VaultError::Tampered(_),
            Error::VaultFork([0; 32]) => VaultError::Tampered(_),
            Error::Crypto(vault_crypto::Error::Protocol) => VaultError::Tampered(_),
            Error::Crypto(vault_crypto::Error::KeyText) => VaultError::InvalidKey,
            Error::Crypto(vault_crypto::Error::UnsupportedSuite) => VaultError::OtherVersion,
        }
    }

    #[test]
    fn answers_of_the_server_are_translated() {
        check! {
            Error::Refused(ErrorCode::Unauthorized) => VaultError::SignedOut,
            Error::Refused(ErrorCode::FreshLoginRequired) => VaultError::SignedOut,
            Error::Refused(ErrorCode::ReconcileRequired) => VaultError::AccountBlocked,
            Error::NotReleased("x".into()) => VaultError::NotReleased(_),
            Error::Refused(ErrorCode::AccountBlocked) => VaultError::AccountBlocked,
            Error::Refused(ErrorCode::Taken) => VaultError::EmailTaken,
            Error::Refused(ErrorCode::RegistrationClosed) => VaultError::RegistrationClosed,
            Error::Refused(ErrorCode::TooManyRequests) => VaultError::TooManyRequests,
            Error::Refused(ErrorCode::LoginRequired) => VaultError::LoginRequired,
            Error::Refused(ErrorCode::UnknownProvider) => VaultError::UnknownProvider,
            Error::Refused(ErrorCode::StorageFull) => VaultError::StorageFull,
            Error::Refused(ErrorCode::NotFound) => VaultError::NotFound,
            Error::Refused(ErrorCode::Forbidden) => VaultError::NotPermitted,
            Error::Refused(ErrorCode::Internal) => VaultError::Other(_),
        }
    }
}
