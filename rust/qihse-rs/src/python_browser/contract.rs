//! The `/api/v1` wire error contract. Successful responses retain the
//! browser's existing serialized DTOs; failures are top-level `ApiError`s.
//! A partial fleet result keeps its per-node errors inside its success DTO.

use super::fleet::{api_error, ApiError};
use super::BrowserError;

/// Non-success response; serialize `error`, not this wrapper, as the JSON body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1Failure {
    pub status: u16,
    pub error: ApiError,
}

impl V1Failure {
    pub fn new(status: u16, class: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            error: ApiError {
                error_class: class.into(),
                message: message.into(),
            },
        }
    }

    pub fn response(&self) -> super::http::Response {
        super::http::Response::json(self.status, &serde_json::json!(self.error))
    }

    pub fn from_api_error(error: ApiError) -> Self {
        let status = match error.error_class.as_str() {
            "BAD_ARG" => 400,
            "NOAUTH" => 401,
            "NOPERM" | "CSRF" => 403,
            "UNSUPPORTED" => 501,
            _ => 502,
        };
        Self { status, error }
    }
}

/// Preserve the engine's refusal class; do not mistake other server errors or
/// transport failures for success or for a missing record.
pub fn v1_failure(error: &BrowserError) -> V1Failure {
    let body = match error {
        BrowserError::BadArg(message) => ApiError {
            error_class: "BAD_ARG".into(),
            message: message.clone(),
        },
        BrowserError::UnknownAction => ApiError {
            error_class: "BAD_ARG".into(),
            message: error.to_string(),
        },
        _ => api_error(error),
    };
    V1Failure::from_api_error(body)
}

/// A federation-status request with no status and an error is a failed read,
/// not a successful empty summary. No second request or principal is used.
pub fn federation_failure(summary: &serde_json::Value) -> Option<V1Failure> {
    if !summary.get("status")?.is_null() {
        return None;
    }
    let error = summary.get("error")?;
    Some(V1Failure::from_api_error(ApiError {
        error_class: error.get("error_class")?.as_str()?.into(),
        message: error.get("message")?.as_str()?.into(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::ControllerError;

    #[test]
    fn refusals_are_top_level_non_success_not_empty_data() {
        for (class, status) in [("NOAUTH", 401), ("NOPERM", 403), ("WRONGTYPE", 502)] {
            let failure = v1_failure(&BrowserError::Server {
                class: class.into(),
                message: "engine refused".into(),
            });
            assert_eq!(failure.status, status);
            let response = failure.response();
            assert_eq!(response.status, status);
            let json: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(
                json,
                serde_json::json!({"error_class": class, "message": "engine refused"})
            );
            assert!(json.get("error").is_none());
        }
    }

    #[test]
    fn invalid_args_and_backend_errors_never_succeed() {
        let bad_arg = v1_failure(&BrowserError::BadArg("invalid selector".into()));
        assert_eq!(bad_arg.status, 400);
        assert_eq!(bad_arg.error.error_class, "BAD_ARG");
        let offline = v1_failure(&BrowserError::Controller(ControllerError::Closed));
        assert_eq!(offline.status, 502);
        assert_eq!(offline.error.error_class, "UNREACHABLE");
    }

    #[test]
    fn federation_failure_promotes_only_when_status_absent() {
        let mut summary = serde_json::json!({"status": null,
            "error": {"error_class": "NOAUTH", "message": "principal missing"}});
        let failure = federation_failure(&summary).unwrap();
        assert_eq!(failure.status, 401);
        assert_eq!(failure.error.error_class, "NOAUTH");
        summary["status"] = serde_json::json!({"federation_state": "CONNECTED"});
        assert!(federation_failure(&summary).is_none());
        assert!(federation_failure(&serde_json::json!({"status": null, "error": null})).is_none());
    }

    #[test]
    fn explicit_unavailable_and_csrf_are_stable_wire_shapes() {
        for (failure, expected) in [
            (
                V1Failure::new(501, "UNSUPPORTED", "no authorized path"),
                501,
            ),
            (V1Failure::new(403, "CSRF", "missing proof"), 403),
            (V1Failure::new(404, "NOT_FOUND", "unknown route"), 404),
        ] {
            let response = failure.response();
            assert_eq!(response.status, expected);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&response.body).unwrap(),
                serde_json::json!({"error_class": failure.error.error_class, "message": failure.error.message})
            );
        }
    }
}
