use std::{
    collections::{HashMap, HashSet},
    path::Path,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::{Panel, err_resp, require_auth, supervisor_call_at};

struct JobSseStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for JobSseStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn format_sse_frame(id: Option<i64>, event: &str, data: &Value) -> Bytes {
    let mut out = String::new();
    if let Some(id) = id {
        out.push_str(&format!("id: {id}\n"));
    }
    out.push_str(&format!("event: {event}\ndata: {data}\n\n"));
    Bytes::from(out)
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct JobsStreamQuery {
    job_id: Option<String>,
    since_event_id: Option<i64>,
    limit: Option<usize>,
}

fn job_fingerprint(job: &Value) -> (String, u8, String) {
    (
        job["state"].as_str().unwrap_or("").to_owned(),
        job["progress"].as_u64().unwrap_or(0).min(100) as u8,
        job["updated_at"].as_str().unwrap_or("").to_owned(),
    )
}

async fn poll_jobs_sse_step(
    sock: &Path,
    filter_job_id: Option<&str>,
    initial_cursor: i64,
    limit: usize,
    cursors: &mut HashMap<String, i64>,
    last_states: &mut HashMap<String, (String, u8, String)>,
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> bool {
    if tx.is_closed() {
        return false;
    }

    if let Some(job_id) = filter_job_id {
        let cursor = cursors.get(job_id).copied().unwrap_or(initial_cursor);
        let resp = match supervisor_call_at(
            sock,
            "job.get",
            json!({ "job_id": job_id, "since_event_id": cursor }),
        )
        .await
        {
            Ok(val) => val,
            Err((_, msg)) => {
                return tx
                    .send(Ok(format_sse_frame(None, "error", &json!({ "error": msg }))))
                    .await
                    .is_ok();
            }
        };
        let job = &resp["job"];
        let fp = job_fingerprint(job);
        let state_changed = last_states.get(job_id) != Some(&fp);
        if state_changed
            && tx
                .send(Ok(format_sse_frame(None, "job", job)))
                .await
                .is_err()
        {
            return false;
        }
        let mut next_cursor = cursor;
        if let Some(events) = resp["events"].as_array() {
            for ev in events {
                let ev_id = ev["id"].as_i64();
                if let Some(id) = ev_id {
                    if id <= cursor {
                        continue;
                    }
                    next_cursor = next_cursor.max(id);
                }
                if tx
                    .send(Ok(format_sse_frame(ev_id, "job_event", ev)))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        cursors.insert(job_id.to_owned(), next_cursor);
        if state_changed {
            last_states.insert(job_id.to_owned(), fp);
        }
        return true;
    }

    let list_resp = match supervisor_call_at(sock, "job.list", json!({ "limit": limit })).await {
        Ok(val) => val,
        Err((_, msg)) => {
            return tx
                .send(Ok(format_sse_frame(None, "error", &json!({ "error": msg }))))
                .await
                .is_ok();
        }
    };
    let Some(jobs) = list_resp["jobs"].as_array() else {
        return true;
    };
    let mut seen_ids = HashSet::with_capacity(jobs.len());
    for job in jobs {
        let Some(id) = job["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        seen_ids.insert(id.to_owned());
        let fp = job_fingerprint(job);
        let state_changed = last_states.get(id) != Some(&fp);
        let is_active = matches!(fp.0.as_str(), "queued" | "running");
        if !(state_changed || is_active) {
            continue;
        }
        if tx.is_closed() {
            return false;
        }
        let cursor = cursors.get(id).copied().unwrap_or(initial_cursor);
        let Ok(detail) = supervisor_call_at(
            sock,
            "job.get",
            json!({ "job_id": id, "since_event_id": cursor }),
        )
        .await
        else {
            // Keep prior last_states/cursors intact so the next tick retries and delivers missed events.
            continue;
        };
        if state_changed
            && tx
                .send(Ok(format_sse_frame(None, "job", job)))
                .await
                .is_err()
        {
            return false;
        }
        let mut next_cursor = cursor;
        if let Some(events) = detail["events"].as_array() {
            for ev in events {
                let ev_id = ev["id"].as_i64();
                if let Some(eid) = ev_id {
                    if eid <= cursor {
                        continue;
                    }
                    next_cursor = next_cursor.max(eid);
                }
                if tx
                    .send(Ok(format_sse_frame(ev_id, "job_event", ev)))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        cursors.insert(id.to_owned(), next_cursor);
        last_states.insert(id.to_owned(), fp);
    }
    cursors.retain(|k, _| seen_ids.contains(k));
    last_states.retain(|k, _| seen_ids.contains(k));
    true
}

pub(in crate::panel) async fn jobs_stream(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(query): Query<JobsStreamQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let filter_job_id = query
        .job_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let initial_cursor = query
        .since_event_id
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<i64>().ok())
        })
        .unwrap_or(0)
        .max(0);
    let limit = query.limit.unwrap_or(20).clamp(1, 100);
    let sock = flit_config::supervisor::socket_path();

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    tokio::spawn(async move {
        let mut cursors = HashMap::new();
        let mut last_states = HashMap::new();
        loop {
            if !poll_jobs_sse_step(
                &sock,
                filter_job_id.as_deref(),
                initial_cursor,
                limit,
                &mut cursors,
                &mut last_states,
                &tx,
            )
            .await
            {
                break;
            }
            tokio::select! {
                _ = tx.closed() => break,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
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
    (
        StatusCode::OK,
        out_headers,
        Body::from_stream(JobSseStream { rx }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::super as super_sysapi;

    #[tokio::test]
    async fn submit_and_wait_job_polls_cursor_and_maps_terminal_states() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let seen_cursors = Arc::new(Mutex::new(Vec::<i64>::new()));
        let seen_cursors_srv = Arc::clone(&seen_cursors);

        let srv = tokio::spawn(async move {
            let mut poll = 0usize;
            for _ in 0..6 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.submit" => {
                        let kind = req["params"]["kind"].as_str().unwrap();
                        if kind == "conflict.test" {
                            serde_json::json!({ "ok": false, "error": "job already running for kind" })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": { "id": "j-1", "kind": kind, "state": "queued", "progress": 0 }
                            })
                        }
                    }
                    "job.get" => {
                        poll += 1;
                        let since = req["params"]["since_event_id"].as_i64().unwrap();
                        seen_cursors_srv.lock().unwrap().push(since);
                        if poll == 1 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "running", "progress": 50 },
                                    "events": [{ "id": 1, "message": "working", "progress": 50 }]
                                }
                            })
                        } else if poll == 2 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "succeeded", "progress": 100, "result": { "ok": true, "entry_count": 123 } },
                                    "events": [{ "id": 2, "message": "done", "progress": 100 }]
                                }
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "failed", "progress": 100, "error": "boom" },
                                    "events": []
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let ok = super_sysapi::submit_and_wait_job_at(
            &sock,
            "dns.update_cn_ip",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(ok["result"]["entry_count"], 123);
        assert_eq!(*seen_cursors.lock().unwrap(), vec![0, 1]);

        let (st, code, msg) = super_sysapi::submit_and_wait_job_at(
            &sock,
            "dns.update_cn_ip",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(st, axum::http::StatusCode::BAD_GATEWAY);
        assert_eq!(code, "job_failed");
        assert_eq!(msg, "boom");

        let (st, code, _) = super_sysapi::submit_and_wait_job_at(
            &sock,
            "conflict.test",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(st, axum::http::StatusCode::CONFLICT);
        assert_eq!(code, "job_conflict");

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn jobs_sse_poller_streams_cursor_deltas_and_stops_on_disconnect() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let get_calls = Arc::new(Mutex::new(Vec::<i64>::new()));
        let get_calls_srv = Arc::clone(&get_calls);

        let srv = tokio::spawn(async move {
            let mut list_n = 0usize;
            for _ in 0..5 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.list" => {
                        list_n += 1;
                        if list_n == 1 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "jobs": [{ "id": "j-1", "kind": "dns.update_cn_ip", "state": "running", "progress": 20, "updated_at": "t1" }]
                                }
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "jobs": [{ "id": "j-1", "kind": "dns.update_cn_ip", "state": "succeeded", "progress": 100, "updated_at": "t2" }]
                                }
                            })
                        }
                    }
                    "job.get" => {
                        let since = req["params"]["since_event_id"].as_i64().unwrap();
                        get_calls_srv.lock().unwrap().push(since);
                        if since == 0 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "running", "progress": 20, "updated_at": "t1" },
                                    "events": [{ "id": 1, "message": "started", "progress": 20 }]
                                }
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "succeeded", "progress": 100, "updated_at": "t2" },
                                    "events": [{ "id": 2, "message": "completed", "progress": 100 }]
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cursors = std::collections::HashMap::new();
        let mut last_states = std::collections::HashMap::new();

        // Poll 1: running job + event 1.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        // Poll 2: transitioned to succeeded + event 2.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        // Poll 3: unchanged succeeded -> only job.list, zero extra job.get.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);

        let mut frames = Vec::new();
        while let Ok(Ok(chunk)) = rx.try_recv() {
            frames.push(String::from_utf8(chunk.to_vec()).unwrap());
        }
        assert_eq!(frames.len(), 4);
        assert!(frames[0].starts_with("event: job\n"));
        assert!(frames[1].starts_with("id: 1\nevent: job_event\n"));
        assert!(frames[2].starts_with("event: job\n"));
        assert!(frames[3].starts_with("id: 2\nevent: job_event\n"));
        assert_eq!(*get_calls.lock().unwrap(), vec![0, 1]);

        // Disconnecting receiver stops polling cleanly without hitting supervisor.sock.
        drop(rx);
        assert!(!super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn jobs_sse_poller_list_mode_honors_initial_cursor() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let seen_since = Arc::new(Mutex::new(Vec::<i64>::new()));
        let seen_since_srv = Arc::clone(&seen_since);

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.list" => serde_json::json!({
                        "ok": true,
                        "result": {
                            "jobs": [{ "id": "j-hist", "kind": "dns.update_cn_ip", "state": "succeeded", "progress": 100, "updated_at": "t1" }]
                        }
                    }),
                    "job.get" => {
                        let since = req["params"]["since_event_id"].as_i64().unwrap();
                        seen_since_srv.lock().unwrap().push(since);
                        serde_json::json!({
                            "ok": true,
                            "result": {
                                "job": { "id": "j-hist", "state": "succeeded", "progress": 100, "updated_at": "t1" },
                                "events": [
                                    { "id": 4, "message": "old-4", "progress": 40 },
                                    { "id": 5, "message": "old-5", "progress": 50 },
                                    { "id": 6, "message": "new-6", "progress": 100 }
                                ]
                            }
                        })
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cursors = std::collections::HashMap::new();
        let mut last_states = std::collections::HashMap::new();
        assert!(super::poll_jobs_sse_step(&sock, None, 5, 20, &mut cursors, &mut last_states, &tx).await);

        let mut frames = Vec::new();
        while let Ok(Ok(chunk)) = rx.try_recv() {
            frames.push(String::from_utf8(chunk.to_vec()).unwrap());
        }
        assert_eq!(*seen_since.lock().unwrap(), vec![5]);
        assert_eq!(frames.len(), 2);
        assert!(frames[0].starts_with("event: job\n"));
        assert!(frames[1].starts_with("id: 6\nevent: job_event\n"));
        assert_eq!(cursors.get("j-hist").copied(), Some(6));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn submit_and_wait_job_retries_transient_poll_error_and_succeeds() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let mut get_n = 0usize;
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.submit" => serde_json::json!({
                        "ok": true,
                        "result": { "id": "j-retry", "kind": "dns.update_cn_ip", "state": "queued", "progress": 0 }
                    }),
                    "job.get" => {
                        get_n += 1;
                        if get_n == 1 {
                            serde_json::json!({ "ok": false, "error": "transient supervisor hiccup" })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-retry", "state": "succeeded", "progress": 100, "result": { "ok": true } },
                                    "events": []
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let ok = super_sysapi::submit_and_wait_job_at(
            &sock,
            "dns.update_cn_ip",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(ok["id"], "j-retry");
        assert_eq!(ok["result"]["ok"], true);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn jobs_sse_poller_does_not_drop_events_when_job_get_fails() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let get_calls = Arc::new(Mutex::new(0usize));
        let get_calls_srv = Arc::clone(&get_calls);

        let srv = tokio::spawn(async move {
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.list" => serde_json::json!({
                        "ok": true,
                        "result": {
                            "jobs": [{ "id": "j-term", "kind": "dns.refresh_adblock", "state": "succeeded", "progress": 100, "updated_at": "t9" }]
                        }
                    }),
                    "job.get" => {
                        let mut n = get_calls_srv.lock().unwrap();
                        *n += 1;
                        if *n == 1 {
                            serde_json::json!({ "ok": false, "error": "transient get error" })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-term", "state": "succeeded", "progress": 100, "updated_at": "t9" },
                                    "events": [{ "id": 10, "message": "completed", "progress": 100 }]
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cursors = std::collections::HashMap::new();
        let mut last_states = std::collections::HashMap::new();

        // Tick 1: job.get fails -> no frames emitted and state/cursor untouched.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        assert!(rx.try_recv().is_err());
        assert!(!last_states.contains_key("j-term"));
        assert!(!cursors.contains_key("j-term"));

        // Tick 2: retries job.get -> delivers job + terminal event 10.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        let mut frames = Vec::new();
        while let Ok(Ok(chunk)) = rx.try_recv() {
            frames.push(String::from_utf8(chunk.to_vec()).unwrap());
        }
        assert_eq!(frames.len(), 2);
        assert!(frames[0].starts_with("event: job\n"));
        assert!(frames[1].starts_with("id: 10\nevent: job_event\n"));
        assert_eq!(cursors.get("j-term").copied(), Some(10));

        // Tick 3: state unchanged and already delivered -> zero extra job.get.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        assert_eq!(*get_calls.lock().unwrap(), 2);

        srv.await.unwrap();
    }
}
