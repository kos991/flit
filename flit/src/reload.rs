use std::process::ExitCode;
use std::time::Duration;

use reqwest::blocking::Client;
use serde_json::Value;

const RELOAD_URL: &str = "http://127.0.0.1:9527/api/v1/operations/reload";
const SERVICE_TOKEN_PATH: &str = "/var/lib/flit/state/guardian.token";

fn restart_via_supervisor(sock: &std::path::Path) -> Result<ExitCode, String> {
    flit_config::supervisor::call(
        sock,
        "service.restart",
        serde_json::json!({"component": "flit-core"}),
    )
    .map_err(|err| format!("could not restart Flit core via supervisor: {err}"))?;
    println!("Flit core restart queued");
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run(restart: bool) -> Result<ExitCode, String> {
    if flit_config::supervisor::is_available() {
        if restart {
            return restart_via_supervisor(&flit_config::supervisor::socket_path());
        }
        let token = std::fs::read_to_string(SERVICE_TOKEN_PATH).map_err(|error| {
            format!("could not read Flit service token at {SERVICE_TOKEN_PATH}: {error}")
        })?;
        request_reload(RELOAD_URL, token.trim())?;
        println!("Flit configuration reloaded");
        return Ok(ExitCode::SUCCESS);
    }

    let validation = super::run("flit-core", &["check-config", "/etc/flit/config.dae"])
        .map_err(|error| format!("could not validate Flit configuration: {error}"))?;
    apply_after_validation(validation, || {
        if restart {
            return super::run("systemctl", &super::service_args("restart")?);
        }

        let token = std::fs::read_to_string(SERVICE_TOKEN_PATH).map_err(|error| {
            format!("could not read Flit service token at {SERVICE_TOKEN_PATH}: {error}")
        })?;
        request_reload(RELOAD_URL, token.trim())?;
        println!("Flit configuration reloaded");
        Ok(ExitCode::SUCCESS)
    })
}

fn apply_after_validation(
    validation: ExitCode,
    apply: impl FnOnce() -> Result<ExitCode, String>,
) -> Result<ExitCode, String> {
    if validation != ExitCode::SUCCESS {
        return Err(
            "Flit configuration validation failed; no reload or restart was requested".into(),
        );
    }
    apply()
}

fn request_reload(url: &str, token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("Flit service token is empty; no reload was requested".into());
    }
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|error| format!("could not initialize the Flit reload client: {error}"))?;
    let response = client
        .post(url)
        .bearer_auth(token)
        .send()
        .map_err(|error| {
            if error.is_connect() || error.is_builder() {
                format!("could not contact Flit core for hot reload: {error}")
            } else {
                format!("Flit hot reload result is unknown: {error}")
            }
        })?;
    let status = response.status();
    let reply = response.json::<Value>();
    if !status.is_success() {
        let detail = reply.ok().and_then(|body| {
            body["error"]["message"]
                .as_str()
                .map(|message| message.chars().take(512).collect::<String>())
        });
        return Err(match detail {
            Some(message) => format!("Flit core rejected hot reload (HTTP {status}): {message}"),
            None => format!("Flit core rejected hot reload (HTTP {status})"),
        });
    }
    match reply {
        Ok(body) if body["ok"] == true && body["state"] == "reloaded" => Ok(()),
        _ => Err("Flit core did not confirm hot reload; the result is unknown".into()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use super::*;

    fn with_core_response(status: &str, body: &str) -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/api/v1/operations/reload",
            listener.local_addr().unwrap()
        );
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, "POST /api/v1/operations/reload HTTP/1.1\r\n");
                let mut authorized = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    let (header, value) = line.split_once(':').unwrap();
                    if header.eq_ignore_ascii_case("authorization") {
                        authorized = value.trim() == "Bearer test-token";
                    }
                }
                assert!(authorized);
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            });
            let result = request_reload(&url, "test-token");
            server.join().unwrap();
            result
        })
    }

    #[test]
    fn failed_validation_does_not_apply_any_service_action() {
        let result = apply_after_validation(ExitCode::FAILURE, || {
            panic!("apply called after failed validation")
        });
        assert!(
            result
                .unwrap_err()
                .contains("configuration validation failed")
        );
    }

    #[test]
    fn posts_authenticated_reload_and_rejects_unconfirmed_success() {
        assert!(with_core_response("200 OK", r#"{"ok":true,"state":"reloaded"}"#).is_ok());
        let error = with_core_response("200 OK", r#"{"ok":true,"state":"queued"}"#).unwrap_err();
        assert!(error.contains("did not confirm hot reload"));
    }

    #[test]
    fn reports_validation_errors_returned_by_core() {
        let error = with_core_response(
            "422 Unprocessable Entity",
            r#"{"error":{"code":"invalid_config","message":"invalid route"}}"#,
        )
        .unwrap_err();
        assert!(error.contains("422"));
        assert!(error.contains("invalid route"));
    }

    #[test]
    fn restart_via_supervisor_sends_service_restart_rpc() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: flit_config::supervisor::RpcRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(req.method, "service.restart");
            assert_eq!(req.params["component"], "flit-core");
            let mut out = serde_json::to_vec(&flit_config::supervisor::RpcResponse::ok(
                serde_json::json!({"queued": true}),
            ))
            .unwrap();
            out.push(b'\n');
            stream.write_all(&out).unwrap();
        });
        assert_eq!(restart_via_supervisor(&sock).unwrap(), ExitCode::SUCCESS);
        srv.join().unwrap();
    }
}
