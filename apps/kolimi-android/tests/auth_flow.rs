//! Headless A2 acceptance: sign in against a stub server, store the app
//! password, browse the root and switch shell tabs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

use kolimi_android::App;

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut buffer).ok()?;
        if read == 0 {
            return None;
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(index) = find_header_end(&request) {
            break index;
        }
    };
    let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
    let mut lines = headers.lines();
    let request_line = lines.next()?.to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let content_length = lines
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while request.len() < header_end + content_length {
        let read = stream.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
    }
    Some((method, target))
}

fn respond(stream: &mut TcpStream, status: &str, extra_headers: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn stub_server() -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    std::thread::spawn(move || {
        while !stop_thread.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let Some((method, target)) = read_request(&mut stream) else {
                        continue;
                    };
                    let path = target.split('?').next().unwrap_or(&target);
                    match (method.as_str(), path) {
                        ("POST", "/api/session") => respond(
                            &mut stream,
                            "200 OK",
                            "Set-Cookie: kolimi_session=session-token; Path=/; HttpOnly\r\n",
                            r#"{"expires_at":4102444800000}"#,
                        ),
                        ("POST", "/api/me/app-passwords") => respond(
                            &mut stream,
                            "201 Created",
                            "",
                            r#"{"id":1,"name":"Kolimi Android on this device","token":"app-token-123"}"#,
                        ),
                        ("DELETE", "/api/session") => {
                            let _ = stream.write_all(
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        ("GET", "/api/browse") => respond(
                            &mut stream,
                            "200 OK",
                            "",
                            r#"{"path":"/","encrypted":false,"parent":null,"entries":[{"name":"Docs","path":"/Docs","kind":"dir","size":0,"modified_at":1700000000000,"etag":"\"d1\"","shared":false,"owner":null,"permission":null,"encrypted":false},{"name":"hello.txt","path":"/hello.txt","kind":"file","size":11,"modified_at":1700000000001,"etag":"\"f1\"","shared":false,"owner":null,"permission":null,"encrypted":false}],"has_more":false,"next_cursor":null}"#,
                        ),
                        ("GET", "/api/me/usage") => respond(
                            &mut stream,
                            "200 OK",
                            "",
                            r#"{"used_bytes":0,"quota_bytes":1000000}"#,
                        ),
                        _ => respond(&mut stream, "404 Not Found", "", r#"{"error":"not found"}"#),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{address}"), stop)
}

#[test]
fn sign_in_stores_app_password_and_browses_root() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_ANDROID_DATA", dir.path());
    }
    let (server, stop) = stub_server();
    let mut app =
        Headless::start(EngineConfig::new(Root::of::<App>())).map_err(|error| error.to_string())?;
    app.wait_for("Connect your self-hosted server")?;
    app.type_text("text:https://cloud.example.com", &server)?;
    app.type_text("text:alice", "alice")?;
    app.type_text("text:Account password", "Password@1234")?;
    app.press("Sign in")?;
    app.wait_for("hello.txt")?;
    app.wait_for("Docs")?;
    app.wait_for("Signed in as alice")?;

    let alias = format!("alice@{server}");
    let secret = kolimi_android::storage::load_secrets(&alias)
        .ok_or_else(|| "app password was not stored".to_string())?;
    if secret.app_password.as_deref() != Some("app-token-123") {
        return Err(format!("stored app password mismatch: {secret:?}"));
    }
    let saved = std::fs::read_to_string(dir.path().join("settings.json"))
        .map_err(|error| error.to_string())?;
    if !saved.contains("alice") || !saved.contains(&server) {
        return Err(format!("settings.json missing signed-in account: {saved}"));
    }

    app.press("label:Settings")?;
    app.wait_for("Platform diagnostics")?;
    app.wait_for("Platform diagnostics")?;
    app.press("label:Files")?;
    app.wait_for("hello.txt")?;
    stop.store(true, Ordering::Relaxed);
    Ok(())
}
