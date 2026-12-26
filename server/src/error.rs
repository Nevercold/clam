use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use vault_protocol::{ErrorCode, Failure};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request rejected: {0:?}")]
    Rejected(ErrorCode),
    #[error("database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Internal(String),
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::Rejected(code)
    }
}

impl From<vault_state::Error> for Error {
    fn from(_: vault_state::Error) -> Self {
        Error::Rejected(ErrorCode::Invalid)
    }
}

impl From<vault_crypto::Error> for Error {
    fn from(error: vault_crypto::Error) -> Self {
        Error::Rejected(match error {
            vault_crypto::Error::InvalidLogin => ErrorCode::Unauthorized,
            _ => ErrorCode::Invalid,
        })
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let code = match self {
            Error::Rejected(code) => code,
            other => {
                tracing::error!("{other}");
                ErrorCode::Internal
            }
        };
        let status = match code {
            ErrorCode::Malformed | ErrorCode::Invalid => StatusCode::BAD_REQUEST,
            ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorCode::FreshLoginRequired
            | ErrorCode::ReconcileRequired
            | ErrorCode::AccountBlocked
            | ErrorCode::Forbidden
            | ErrorCode::RegistrationClosed => StatusCode::FORBIDDEN,
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::Taken | ErrorCode::Conflict => StatusCode::CONFLICT,
            ErrorCode::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::LoginRequired | ErrorCode::UnknownProvider => StatusCode::FORBIDDEN,
            ErrorCode::StorageFull => StatusCode::INSUFFICIENT_STORAGE,
            ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(Failure { error: code })).into_response()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn clients_can_tell_errors_apart() {
        for (code, status) in [
            (ErrorCode::Malformed, 400),
            (ErrorCode::Unauthorized, 401),
            (ErrorCode::ReconcileRequired, 403),
            (ErrorCode::LoginRequired, 403),
            (ErrorCode::NotFound, 404),
            (ErrorCode::Conflict, 409),
            (ErrorCode::TooManyRequests, 429),
            (ErrorCode::StorageFull, 507),
        ] {
            let error = Error::from(code);
            assert_eq!(error.into_response().status().as_u16(), status);
        }
        let error = Error::from(vault_crypto::Error::InvalidLogin);
        assert_eq!(error.into_response().status(), StatusCode::UNAUTHORIZED);
        let error = Error::from(vault_crypto::Error::Decrypt);
        assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn answers_do_not_show_what_went_wrong_inside() {
        let error = Error::from(std::io::Error::other("/secret/path"));
        let answer = error.into_response();
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = vault_http::read_body(answer.into_body(), 1000).await;
        assert_eq!(body.unwrap(), r#"{"error":"internal"}"#);
    }
}
