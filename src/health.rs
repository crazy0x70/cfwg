use std::future::Future;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use tokio::net::TcpListener;

use crate::status::StatusSource;

pub fn router(source: Arc<dyn StatusSource>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/status", get(handle_status))
        .with_state(source)
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn handle_readyz(State(source): State<Arc<dyn StatusSource>>) -> impl IntoResponse {
    if source.ready() {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
}

async fn handle_status(State(source): State<Arc<dyn StatusSource>>) -> impl IntoResponse {
    (StatusCode::OK, Json(source.snapshot()))
}

pub async fn serve_with_listener<F>(
    listener: TcpListener,
    source: Arc<dyn StatusSource>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, router(source))
        .with_graceful_shutdown(shutdown)
        .await
}

pub async fn serve<F>(
    listen_addr: &str,
    source: Arc<dyn StatusSource>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(listen_addr).await?;
    serve_with_listener(listener, source, shutdown).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    struct StubStatusSource {
        ready: AtomicBool,
        snapshot: Mutex<serde_json::Value>,
    }

    impl StubStatusSource {
        fn new(ready: bool, snapshot: serde_json::Value) -> Self {
            Self {
                ready: AtomicBool::new(ready),
                snapshot: Mutex::new(snapshot),
            }
        }
    }

    impl StatusSource for StubStatusSource {
        fn ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }

        fn snapshot(&self) -> serde_json::Value {
            self.snapshot.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn healthz_only_checks_liveness() {
        let app = router(Arc::new(StubStatusSource::new(
            false,
            serde_json::json!({ "ready": false }),
        )));

        let response = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn readyz_reflects_runtime_state() {
        let source = Arc::new(StubStatusSource::new(
            false,
            serde_json::json!({ "ready": false }),
        ));
        let app = router(source.clone());

        let not_ready = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = not_ready.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"not ready\n");

        source.ready.store(true, Ordering::Release);
        *source.snapshot.lock().unwrap() = serde_json::json!({ "ready": true });

        let ready = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        let body = ready.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ready");
    }

    #[tokio::test]
    async fn status_returns_structured_runtime_information() {
        let source = Arc::new(StubStatusSource::new(
            true,
            serde_json::json!({
                "ready": true,
                "startedAt": "2026-04-07T08:00:00Z"
            }),
        ));
        let app = router(source);

        let response = app
            .oneshot(Request::get("/status").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            content_type.contains("application/json"),
            "expected application/json Content-Type, got {content_type:?}"
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["ready"], serde_json::json!(true));
        assert_eq!(
            payload["startedAt"],
            serde_json::json!("2026-04-07T08:00:00Z")
        );
    }
}
