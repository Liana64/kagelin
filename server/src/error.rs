use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(&'static str, String),
    Unauthorized(&'static str, String),
    Forbidden(&'static str, String),
    NotFound(String),
    Conflict(String),
    VersionConflict {
        entity_type: &'static str,
        entity_id: String,
        expected_version: i64,
        actual_version: i64,
    },
    PayloadTooLarge(String),
    Unprocessable(String),
    RateLimited {
        message: String,
        retry_after: u64,
    },
    BadGateway(&'static str, String),
    MethodNotAllowed(&'static str, String),
    PlainError(StatusCode, String),
    Internal(String),
}

impl ApiError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::BadRequest("BAD_REQUEST", msg.into())
    }

    pub fn unauthorized() -> Self {
        Self::Unauthorized("UNAUTHORIZED", "Authentication required".into())
    }

    pub fn unauthorized_code(code: &'static str, msg: impl Into<String>) -> Self {
        Self::Unauthorized(code, msg.into())
    }

    pub fn forbidden(code: &'static str, msg: impl Into<String>) -> Self {
        Self::Forbidden(code, msg.into())
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }

    pub fn bad_gateway(msg: impl Into<String>) -> Self {
        Self::BadGateway("UPSTREAM_ERROR", msg.into())
    }

    pub fn method_not_allowed(msg: impl Into<String>) -> Self {
        Self::MethodNotAllowed("METHOD_NOT_ALLOWED", msg.into())
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(sqlite_err, ref msg) = err {
            let detail = msg.clone().unwrap_or_else(|| err.to_string());
            match sqlite_err.extended_code {
                2067 | 1555 => return Self::Conflict(detail),
                275 | 1299 | 787 => return Self::bad_request(detail),
                _ => {}
            }
        }
        Self::Internal(err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(code, message) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": { "code": code, "message": message } })),
            )
                .into_response(),
            Self::Unauthorized(code, message) => (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": { "code": code, "message": message } })),
            )
                .into_response(),
            Self::Forbidden(code, message) => (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": { "code": code, "message": message } })),
            )
                .into_response(),
            Self::NotFound(message) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": { "code": "NOT_FOUND", "message": message } })),
            )
                .into_response(),
            Self::Conflict(message) => (
                StatusCode::CONFLICT,
                Json(json!({ "error": { "code": "CONFLICT", "message": message } })),
            )
                .into_response(),
            Self::VersionConflict {
                entity_type,
                entity_id,
                expected_version,
                actual_version,
            } => (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({
                    "error": {
                        "code": "VERSION_CONFLICT",
                        "message": format!("{entity_type} {entity_id} version conflict"),
                        "expectedVersion": expected_version,
                        "actualVersion": actual_version,
                    }
                })),
            )
                .into_response(),
            Self::PayloadTooLarge(message) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": { "code": "PAYLOAD_TOO_LARGE", "message": message } })),
            )
                .into_response(),
            Self::Unprocessable(message) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": { "code": "VALIDATION_ERROR", "message": message } })),
            )
                .into_response(),
            Self::RateLimited {
                message,
                retry_after,
            } => {
                let mut headers = HeaderMap::new();
                if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                    headers.insert("retry-after", val);
                }
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    headers,
                    Json(json!({ "error": { "code": "RATE_LIMITED", "message": message } })),
                )
                    .into_response()
            }
            Self::BadGateway(code, message) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": { "code": code, "message": message } })),
            )
                .into_response(),
            Self::MethodNotAllowed(code, message) => (
                StatusCode::METHOD_NOT_ALLOWED,
                Json(json!({ "error": { "code": code, "message": message } })),
            )
                .into_response(),
            Self::PlainError(status, message) => {
                (status, Json(json!({ "error": message }))).into_response()
            }
            Self::Internal(message) => {
                eprintln!("[server] internal error: {message}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": { "code": "INTERNAL_ERROR", "message": "Internal server error" } })),
                )
                    .into_response()
            }
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
