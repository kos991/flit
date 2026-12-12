use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_core::Stream;
use tokio::sync::mpsc;

use super::{Panel, UPSTREAM};

const MAX_API_BODY: usize = 4 * 1024 * 1024;

struct ChannelStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for ChannelStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

pub(super) async fn forward_api(State(panel): State<Panel>, req: Request) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(path);
    let url = format!("{UPSTREAM}{path_and_query}");

    let is_sse = method == axum::http::Method::GET
        && (path == "/api/v1/events" || path == "/api/v1/logs");

    let req_headers = req.headers().clone();
    let body_bytes = if method == axum::http::Method::GET || method == axum::http::Method::HEAD {
        Bytes::new()
    } else {
        match to_bytes(req.into_body(), MAX_API_BODY).await {
            Ok(b) => b,
            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        }
    };

    let client = if is_sse {
        &panel.stream_client
    } else {
        &panel.client
    };

    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut builder = client.request(req_method, &url);
    for name in [
        "authorization",
        "content-type",
        "accept",
        "if-match",
        "idempotency-key",
        "last-event-id",
    ] {
        if let Some(val) = req_headers.get(name).and_then(|v| v.to_str().ok()) {
            builder = builder.header(name, val);
        }
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let response = if is_sse {
        tokio::time::timeout(Duration::from_secs(10), builder.send()).await.ok().and_then(Result::ok)
    } else {
        builder.send().await.ok()
    };
    let upstream = match response {
        Some(resp) => resp,
        None => {
            return (
                StatusCode::BAD_GATEWAY,
                [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                r#"{"error":{"code":"upstream_unreachable","message":"无法连接转发核心控制 API"}}"#,
            )
                .into_response();
        }
    };

    let status = StatusCode::from_u16(upstream.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);

    if is_sse && status.is_success() {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let mut resp = upstream;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    chunk = resp.chunk() => match chunk {
                        Ok(Some(bytes)) => {
                            if tx.send(Ok(bytes)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            let _ = tx.send(Err(std::io::Error::other(error))).await;
                            break;
                        }
                    }
                }
            }
        });
        let mut out_headers = HeaderMap::new();
        out_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        out_headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-transform"),
        );
        out_headers.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
        return (status, out_headers, Body::from_stream(ChannelStream { rx })).into_response();
    }

    let mut out_headers = HeaderMap::new();
    for (k, v) in upstream.headers() {
        let name = k.as_str();
        if matches!(
            name,
            "content-type" | "retry-after" | "etag" | "cache-control" | "content-disposition"
        ) && let (Ok(hk), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out_headers.insert(hk, hv);
        }
    }
    if !out_headers.contains_key(header::CONTENT_TYPE) {
        out_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    out_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );

    match upstream.bytes().await {
        Ok(bytes) => (status, out_headers, bytes).into_response(),
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            [(header::CACHE_CONTROL, "no-store")],
            axum::Json(serde_json::json!({
                "error": {"code": "upstream_read_failed", "message": "读取转发核心响应失败"}
            })),
        ).into_response(),
    }
}
