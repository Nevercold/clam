use vault_protocol::ErrorCode;
use vault_state::Hash;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the server cannot be reached: {0}")]
    Network(String),
    #[error("the server address has to start with https://")]
    InsecureServer,
    #[error("the server sent an unexpected response")]
    Response,
    /// See [`crate::AccessHeader`].
    #[error("something in front of the server refuses the connection")]
    Blocked,
    #[error("this header cannot be used")]
    InvalidHeader,
    #[error("the server refused the request: {0:?}")]
    Refused(ErrorCode),
    #[error("storage: {0}")]
    Storage(#[from] std::io::Error),
    #[error("the local data is damaged")]
    DamagedStorage,
    #[error("the local data is in use by another process")]
    InUse,
    #[error("there is already an account on this device")]
    AccountExists,
    #[error("there is no account on this device")]
    NoAccount,
    #[error("wrong password")]
    WrongPassword,
    #[error("the password is too easy to guess")]
    WeakPassword,
    #[error("this item or vault does not exist")]
    NotFound,
    #[error("your role in this vault does not allow this")]
    NotPermitted,
    /// Another owner has to change their role, or they have to delete the
    /// organization.
    #[error("owners of an organization cannot delete their account")]
    OwnsOrganization,
    /// The server may have done it anyway, or do it later. Whoever wants to keep
    /// the account has to replace the identity, see
    /// [`crate::Client::replace_identity`].
    #[error("the server has not confirmed that the account is deleted")]
    DeletionUnconfirmed,
    /// The admin has to accept this device, whose code is in the error.
    #[error("the server was restored, and its admin has to release this device: {0}")]
    NotReleased(String),
    #[error("the server was restored and has not heard from the owner since")]
    OwnerNotBack,
    #[error("the home vault cannot be shared or deleted")]
    HomeVault,
    #[error("this is not a complete invitation link")]
    InvalidLink,
    #[error("the invitation is for an account on another server")]
    OtherServer,
    #[error("this invitation was not made for this person")]
    OtherInvitation,
    #[error("this person has not logged in at the identity provider")]
    MissingLogin,
    #[error("the identity of this person has not been verified")]
    UnverifiedContact,
    #[error("the identity of this person has changed")]
    ChangedIdentity,
    /// Another device replaced the user's identity. This one has to be set up
    /// again.
    #[error("the identity of this account was replaced")]
    IdentityReplaced,
    /// Another device replaced the password of the account, which this device
    /// cannot ask the user for. It has to be set up again.
    #[error("the keys of this account were replaced")]
    KeysReplaced,
    /// The organization has the keys of this account, and has to get the new
    /// ones. See [`crate::Client::start_key_login`].
    #[error("a login for the key server is required")]
    KeyServerLogin,
    /// The key server only lets one device at a time replace the keys.
    #[error("another device is replacing the keys of this account")]
    KeysChanging,
    #[error("this organization has no key server")]
    NoKeyServer,
    /// Another device removed this one from the account.
    #[error("this device was removed from the account")]
    DeviceRemoved,
    #[error("the server has a different history of this account")]
    AccountFork,
    /// The server has a history of the vault that cannot be merged, because
    /// its author may not write or this device may not.
    #[error("the server has a different history of a vault")]
    VaultFork(Hash),
    /// Nobody writes something new for people who are not members of the
    /// organization anymore. The changes stay on this device until then.
    #[error("someone who has left can still open this vault, until an admin has synced")]
    MembersOutdated,
    #[error("the server keeps changing, try again")]
    Busy,
    #[error(transparent)]
    Crypto(vault_crypto::Error),
    #[error(transparent)]
    Sso(#[from] vault_sso::Error),
    #[error(transparent)]
    State(#[from] vault_state::Error),
    #[error(transparent)]
    Model(#[from] vault_model::Error),
}

impl From<vault_crypto::Error> for Error {
    fn from(error: vault_crypto::Error) -> Self {
        match error {
            vault_crypto::Error::InvalidLogin => Error::WrongPassword,
            other => Error::Crypto(other),
        }
    }
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::Refused(code)
    }
}
