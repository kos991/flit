use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const SUPERVISOR_SOCK_PATH: &str = "/run/flit/supervisor.sock";
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn socket_path() -> PathBuf {
    match std::env::var_os("FLIT_SUPERVISOR_SOCK") {
        Some(val) if !val.is_empty() => PathBuf::from(val),
        _ => PathBuf::from(SUPERVISOR_SOCK_PATH),
    }
}

pub fn is_available() -> bool {
    let path = socket_path();
    path.exists()
}

pub fn call(sock: &Path, method: &str, params: Value) -> Result<Value> {
    call_with_timeout(sock, method, params, DEFAULT_TIMEOUT)
}

pub fn call_with_timeout(sock: &Path, method: &str, params: Value, timeout: Duration) -> Result<Value> {
    let mut stream = UnixStream::connect(sock)
        .with_context(|| format!("connect supervisor socket {}", sock.display()))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let req = json!({
        "method": method,
        "params": params,
    });
    let mut encoded = serde_json::to_vec(&req)?;
    ensure!(encoded.len() <= MAX_MESSAGE_BYTES, "supervisor request too large");
    encoded.push(b'\n');
    stream.write_all(&encoded)?;
    stream.flush()?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    let read = reader.read_line(&mut line)?;
    ensure!(read > 0, "supervisor closed connection without reply");
    ensure!(line.len() <= MAX_MESSAGE_BYTES, "supervisor reply too large");

    let resp: RpcResponse = serde_json::from_str(&line).context("decode supervisor reply")?;
    if resp.ok {
        Ok(resp.result.unwrap_or(Value::Null))
    } else {
        anyhow::bail!(
            "supervisor error ({}): {}",
            method,
            resp.error.unwrap_or_else(|| "unknown error".into())
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RpcResponse {
    pub fn ok(result: Value) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(message.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn roundtrips_json_rpc_and_propagates_errors() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: RpcRequest = serde_json::from_str(&line).unwrap();
                let resp = if req.method == "vault.seal" {
                    RpcResponse::ok(json!({"revision": 42}))
                } else {
                    RpcResponse::err("forbidden path")
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            }
        });

        let ok = call(&sock, "vault.seal", json!({})).unwrap();
        assert_eq!(ok["revision"], 42);
        let err = call(&sock, "vault.read_file", json!({"path": "../secret"})).unwrap_err();
        assert!(err.to_string().contains("forbidden path"));
        server.join().unwrap();
    }
}
