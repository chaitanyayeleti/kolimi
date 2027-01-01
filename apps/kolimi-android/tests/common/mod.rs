//! Shared stub Kolimi server and headless app helpers for Android A3 tests.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use nsh_core::picker::PickedFile;
use nsh_engine::{EngineConfig, Points, Root, Size};
use nsh_testing::{DialogAnswer, Headless};
use serde_json::{Value, json};

use kolimi_android::App;
use kolimi_android::storage;
use kolimi_client::config::{Account, Settings};
use kolimi_client::secrets::Secrets;

pub const USER: &str = "alice";
pub const TOKEN: &str = "app-token-123";
pub const LONG: Duration = Duration::from_secs(20);

#[derive(Clone)]
pub struct Node {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub content: Vec<u8>,
    pub modified_at: i64,
}

#[derive(Clone)]
pub struct TrashNode {
    pub id: i64,
    pub node: Node,
}

pub struct ServerState {
    pub nodes: Vec<Node>,
    pub trash: Vec<TrashNode>,
    next_trash_id: i64,
    pub requests: Vec<String>,
    pub uploads: Vec<String>,
    pub slow_put_ms: u64,
    pub slow_download_ms: u64,
}

impl Default for ServerState {
    fn default() -> Self {
        let mut state = Self {
            nodes: Vec::new(),
            trash: Vec::new(),
            next_trash_id: 1,
            requests: Vec::new(),
            uploads: Vec::new(),
            slow_put_ms: 0,
            slow_download_ms: 0,
        };
        state.nodes.push(Node {
            path: "/Docs".to_string(),
            name: "Docs".to_string(),
            kind: "dir".to_string(),
            size: 0,
            content: Vec::new(),
            modified_at: 1_700_000_000_000,
        });
        state.add_file("/Docs/notes.txt", "server notes body\n");
        for (name, body) in [
            ("hello.txt", "hello world".to_string()),
            ("notes.txt", "root notes body\n".to_string()),
            ("movie.mp4", "not a real video".to_string()),
            ("slow.bin", "x".repeat(120_000)),
        ] {
            state.add_file(&format!("/{name}"), &body);
        }
        let png = BASE64
            .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
            .unwrap_or_default();
        state.nodes.push(Node {
            path: "/photo.png".to_string(),
            name: "photo.png".to_string(),
            kind: "file".to_string(),
            size: png.len() as u64,
            content: png,
            modified_at: 1_700_000_000_000,
        });
        state
    }
}

impl ServerState {
    fn add_file(&mut self, path: &str, body: &str) {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        self.nodes.push(Node {
            path: path.to_string(),
            name,
            kind: "file".to_string(),
            size: body.len() as u64,
            content: body.as_bytes().to_vec(),
            modified_at: 1_700_000_000_000,
        });
    }

    fn node(&self, path: &str) -> Option<&Node> {
        self.nodes.iter().find(|node| node.path == path)
    }

    fn move_node(&mut self, from: &str, to: &str) {
        let new_name = to.rsplit('/').next().unwrap_or(to).to_string();
        for node in &mut self.nodes {
            if node.path == from {
                node.path = to.to_string();
                node.name = new_name.clone();
            } else if node.path.starts_with(&format!("{from}/")) {
                node.path = format!("{to}{}", &node.path[from.len()..]);
            }
        }
    }

    fn copy_node(&mut self, from: &str, to: &str) -> bool {
        let Some(source) = self.node(from).cloned() else {
            return false;
        };
        if self.node(to).is_some() {
            return false;
        }
        let mut copy = source;
        copy.path = to.to_string();
        copy.name = to.rsplit('/').next().unwrap_or(to).to_string();
        self.nodes.push(copy);
        let descendants: Vec<Node> = self
            .nodes
            .iter()
            .filter(|node| node.path.starts_with(&format!("{from}/")))
            .cloned()
            .collect();
        for mut node in descendants {
            node.path = format!("{to}{}", &node.path[from.len()..]);
            self.nodes.push(node);
        }
        true
    }

    fn trash_node(&mut self, path: &str) -> bool {
        let Some(index) = self.nodes.iter().position(|node| node.path == path) else {
            return false;
        };
        let node = self.nodes.remove(index);
        let descendants: Vec<String> = self
            .nodes
            .iter()
            .filter(|child| child.path.starts_with(&format!("{path}/")))
            .map(|child| child.path.clone())
            .collect();
        self.nodes
            .retain(|child| !descendants.contains(&child.path));
        let id = self.next_trash_id;
        self.next_trash_id += 1;
        self.trash.insert(0, TrashNode { id, node });
        true
    }

    fn purge_trash(&mut self, id: i64) {
        self.trash.retain(|entry| entry.id != id);
    }

    fn restore_trash(&mut self, id: i64) {
        if let Some(index) = self.trash.iter().position(|entry| entry.id == id) {
            let entry = self.trash.remove(index);
            self.nodes.push(entry.node);
        }
    }

    fn upsert_upload(&mut self, path: &str, size: u64) {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        if let Some(node) = self.nodes.iter_mut().find(|node| node.path == path) {
            node.size = size;
            return;
        }
        self.nodes.push(Node {
            path: path.to_string(),
            name,
            kind: "file".to_string(),
            size,
            content: vec![0; usize::try_from(size.min(1024)).unwrap_or(0)],
            modified_at: 1_700_000_000_000,
        });
    }
}

pub struct TestServer {
    pub url: String,
    pub state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(ServerState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = state.clone();
        let thread_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let state = thread_state.clone();
                        std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                            handle_connection(stream, state);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{address}"),
            state,
            stop,
            handle: Some(handle),
        }
    }

    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn uploads(&self) -> Vec<String> {
        self.state.lock().unwrap().uploads.clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct Request {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<ServerState>>) {
    let Some(request) = read_request(&mut stream) else {
        return;
    };
    let (raw_path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (request.target.clone(), String::new()),
    };
    {
        let mut state = state.lock().unwrap();
        state
            .requests
            .push(format!("{} {}", request.method, raw_path));
    }
    match (request.method.as_str(), raw_path.as_str()) {
        ("GET", "/api/browse") => {
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_else(|| "/".to_string());
            let entries: Vec<Value> = {
                let state = state.lock().unwrap();
                state
                    .nodes
                    .iter()
                    .filter(|node| parent_of(&node.path) == path)
                    .map(|node| {
                        json!({
                            "name": node.name,
                            "path": node.path,
                            "kind": node.kind,
                            "size": node.size,
                            "modified_at": node.modified_at,
                            "etag": "\"e1\"",
                            "shared": false,
                            "owner": null,
                            "permission": null,
                            "encrypted": false
                        })
                    })
                    .collect()
            };
            let body = json!({
                "path": path,
                "encrypted": false,
                "parent": null,
                "entries": entries,
                "has_more": false,
                "next_cursor": null
            });
            respond_json(&mut stream, 200, "OK", &body);
        }
        ("POST", "/api/files/move") => {
            let value: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let from = value["from"].as_str().unwrap_or_default().to_string();
            let to = value["to"].as_str().unwrap_or_default().to_string();
            {
                let mut state = state.lock().unwrap();
                state.move_node(&from, &to);
            }
            respond_json(&mut stream, 200, "OK", &json!({"ok": true}));
        }
        ("POST", "/api/chunks/exist") => {
            let value: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let missing = value["hashes"].clone();
            respond_json(&mut stream, 200, "OK", &json!({ "missing": missing }));
        }
        ("PUT", path) if path.starts_with("/api/chunks/") => {
            let delay = state.lock().unwrap().slow_put_ms;
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            respond_bytes(&mut stream, 201, "Created", None, &[]);
        }
        ("PUT", "/api/files") => {
            let value: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let size = value["size"].as_u64().unwrap_or(0);
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_else(|| "/upload.bin".to_string());
            {
                let mut state = state.lock().unwrap();
                state.upsert_upload(&path, size);
                state.uploads.push(path);
            }
            respond_json(&mut stream, 200, "OK", &json!({"ok": true}));
        }
        ("GET", "/api/preview") => {
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_default();
            let node = state.lock().unwrap().node(&path).cloned();
            match node {
                None => respond_json(&mut stream, 404, "Not Found", &json!({"error": "missing"})),
                Some(node) if node.kind == "dir" => respond_bytes(
                    &mut stream,
                    415,
                    "Unsupported Media Type",
                    Some("text/plain"),
                    b"unsupported",
                ),
                Some(node) if node.name.ends_with(".png") => {
                    respond_bytes(&mut stream, 200, "OK", Some("image/png"), &node.content)
                }
                Some(node) if node.name.ends_with(".txt") || node.name.ends_with(".md") => {
                    let body = format!("Preview text for {}", node.name);
                    respond_bytes(
                        &mut stream,
                        200,
                        "OK",
                        Some("text/plain; charset=utf-8"),
                        body.as_bytes(),
                    );
                }
                Some(_) => respond_bytes(
                    &mut stream,
                    415,
                    "Unsupported Media Type",
                    Some("text/plain"),
                    b"unsupported",
                ),
            }
        }
        ("GET", "/api/search") => {
            let query_text = query_param(&query, "q").unwrap_or_default();
            let needle = query_text.to_lowercase();
            let results: Vec<Value> = {
                let state = state.lock().unwrap();
                state
                    .nodes
                    .iter()
                    .filter(|node| node.name.to_lowercase().contains(&needle))
                    .map(|node| {
                        json!({
                            "path": node.path,
                            "name": node.name,
                            "is_dir": node.kind == "dir",
                            "size": node.size,
                            "modified_at": node.modified_at,
                            "score": 1.0,
                            "snippet": format!("snippet for {}", node.name)
                        })
                    })
                    .collect()
            };
            respond_json(
                &mut stream,
                200,
                "OK",
                &json!({"query": query_text, "results": results}),
            );
        }
        ("GET", "/api/versions") => {
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_default();
            let size = state
                .lock()
                .unwrap()
                .node(&path)
                .map(|node| node.size)
                .unwrap_or(0);
            if size == 0 {
                respond_json(&mut stream, 200, "OK", &json!([]));
            } else {
                respond_json(
                    &mut stream,
                    200,
                    "OK",
                    &json!([{
                        "id": 7,
                        "size": size,
                        "created_at": 1_700_000_000_000_i64,
                        "content_id": "abc123"
                    }]),
                );
            }
        }
        ("POST", path) if path.starts_with("/api/versions/") && path.ends_with("/restore") => {
            respond_json(
                &mut stream,
                200,
                "OK",
                &json!({"content_id": "abc", "size": 5}),
            );
        }
        ("GET", "/api/trash") => {
            let entries: Vec<Value> = {
                let state = state.lock().unwrap();
                state
                    .trash
                    .iter()
                    .map(|entry| {
                        json!({
                            "id": entry.id,
                            "name": entry.node.name,
                            "original_path": entry.node.path,
                            "kind": entry.node.kind,
                            "size": entry.node.size
                        })
                    })
                    .collect()
            };
            respond_json(
                &mut stream,
                200,
                "OK",
                &json!({"entries": entries, "has_more": false, "next_cursor": null}),
            );
        }
        ("POST", path) if path.starts_with("/api/trash/") && path.ends_with("/restore") => {
            if let Some(id) = parse_id(path, "/api/trash/", "/restore") {
                state.lock().unwrap().restore_trash(id);
            }
            respond_json(&mut stream, 200, "OK", &json!({}));
        }
        ("DELETE", path) if path.starts_with("/api/trash/") => {
            if let Some(id) = parse_id(path, "/api/trash/", "") {
                state.lock().unwrap().purge_trash(id);
            }
            respond_bytes(&mut stream, 204, "No Content", None, &[]);
        }
        ("GET", path) if path.starts_with("/dav/") => {
            let remote = normalize_path(&percent_decode(&path["/dav".len()..], false));
            let (node, delay) = {
                let state = state.lock().unwrap();
                (state.node(&remote).cloned(), state.slow_download_ms)
            };
            match node {
                Some(node) if node.kind == "file" => {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        node.content.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.flush();
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    let _ = stream.write_all(&node.content);
                    let _ = stream.flush();
                }
                _ => respond_json(&mut stream, 404, "Not Found", &json!({"error": "missing"})),
            }
        }
        ("MKCOL", path) if path.starts_with("/dav/") => {
            let remote = normalize_path(&percent_decode(&path["/dav".len()..], false));
            {
                let mut state = state.lock().unwrap();
                if state.node(&remote).is_none() {
                    let name = remote.rsplit('/').next().unwrap_or(&remote).to_string();
                    state.nodes.push(Node {
                        path: remote,
                        name,
                        kind: "dir".to_string(),
                        size: 0,
                        content: Vec::new(),
                        modified_at: 1_700_000_000_000,
                    });
                }
            }
            respond_bytes(&mut stream, 201, "Created", None, &[]);
        }
        ("DELETE", path) if path.starts_with("/dav/") => {
            let remote = normalize_path(&percent_decode(&path["/dav".len()..], false));
            state.lock().unwrap().trash_node(&remote);
            respond_bytes(&mut stream, 204, "No Content", None, &[]);
        }
        ("COPY", path) if path.starts_with("/dav/") => {
            let from = normalize_path(&percent_decode(&path["/dav".len()..], false));
            let destination = request
                .headers
                .get("destination")
                .and_then(|value| value.find("/dav/").map(|index| &value[index..]))
                .map(|value| normalize_path(&percent_decode(&value["/dav".len()..], false)))
                .unwrap_or_default();
            let copied = {
                let mut state = state.lock().unwrap();
                state.copy_node(&from, &destination)
            };
            if copied {
                respond_bytes(&mut stream, 201, "Created", None, &[]);
            } else {
                respond_json(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &json!({"error": "exists"}),
                );
            }
        }
        ("PUT", path) if path.starts_with("/dav/") => {
            let remote = normalize_path(&percent_decode(&path["/dav".len()..], false));
            {
                let mut state = state.lock().unwrap();
                state.upsert_upload(&remote, request.body.len() as u64);
            }
            respond_bytes(&mut stream, 201, "Created", None, &[]);
        }
        _ => respond_json(
            &mut stream,
            404,
            "Not Found",
            &json!({"error": "not found"}),
        ),
    }
}

fn parse_id(path: &str, prefix: &str, suffix: &str) -> Option<i64> {
    let rest = path.strip_prefix(prefix)?;
    let rest = if suffix.is_empty() {
        rest
    } else {
        rest.strip_suffix(suffix)?
    };
    rest.parse().ok()
}

fn parent_of(path: &str) -> String {
    if path == "/" {
        return "/".to_string();
    }
    match path.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => parent.to_string(),
        _ => "/".to_string(),
    }
}

fn normalize_path(path: &str) -> String {
    let path = percent_decode(path, false);
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(name, true) == key {
            return Some(percent_decode(value, true));
        }
    }
    None
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    out.push(byte);
                    index += 3;
                    continue;
                }
                out.push(bytes[index]);
                index += 1;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];
    let header_end = loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = find_header_end(&buffer) {
            break index;
        }
    };
    let text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = text.lines();
    let mut parts = lines.next()?.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer
        .get(header_end..header_end + content_length)
        .unwrap_or_default()
        .to_vec();
    Some(Request {
        method,
        target,
        headers,
        body,
    })
}

fn respond_json(stream: &mut TcpStream, status: u16, reason: &str, value: &Value) {
    let body = serde_json::to_vec(value).unwrap_or_default();
    respond_bytes(stream, status, reason, Some("application/json"), &body);
}

fn respond_bytes(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: Option<&str>,
    body: &[u8],
) {
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(content_type) = content_type {
        header.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

pub fn preload_account(dir: &Path, server: &str) {
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_ANDROID_DATA", dir);
    }
    let settings = Settings {
        version: 2,
        accounts: vec![Account {
            server: server.to_string(),
            username: USER.to_string(),
            pairs: Vec::new(),
            auto_approve_devices: true,
        }],
        autostart: false,
    };
    storage::save_settings(&settings).unwrap();
    let key = kolimi_client::config::account_key(server, USER);
    let secrets = Secrets {
        password: String::new(),
        e2ee_passphrase: None,
        app_password: Some(TOKEN.to_string()),
        updated_at_ms: 1,
    };
    storage::save_secrets(&key, &secrets).unwrap();
}

pub fn start_app(server: &str) -> Headless {
    let config = EngineConfig {
        viewport: Size::new(Points(390.0), Points(844.0)),
        ..EngineConfig::new(Root::of::<App>())
    };
    Headless::start(config).unwrap()
}

pub fn wait_text(app: &mut Headless, needle: &str, what: &str) -> Result<(), String> {
    app.wait_until(what, LONG, |screen| {
        screen.texts().iter().any(|text| text.contains(needle))
    })
}

pub fn wait_gone_text(app: &mut Headless, needle: &str, what: &str) -> Result<(), String> {
    app.wait_until(what, LONG, |screen| {
        !screen.texts().iter().any(|text| text.contains(needle))
    })
}

pub struct Dialogs {
    queue: Arc<Mutex<VecDeque<DialogAnswer>>>,
    titles: Arc<Mutex<Vec<String>>>,
}

impl Dialogs {
    pub fn install(app: &mut Headless) -> Self {
        let queue: Arc<Mutex<VecDeque<DialogAnswer>>> = Arc::new(Mutex::new(VecDeque::new()));
        let titles: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let handler_queue = queue.clone();
        let handler_titles = titles.clone();
        app.on_dialog(move |dialog| {
            let title = dialog.title.clone().unwrap_or_default();
            handler_titles.lock().unwrap().push(title);
            if let Some(answer) = handler_queue.lock().unwrap().pop_front() {
                return answer;
            }
            let cancel = dialog
                .buttons
                .iter()
                .find(|button| button.style == nsh_core::DialogButtonStyle::Cancel)
                .map(|button| button.text.clone())
                .unwrap_or_else(|| "Cancel".to_string());
            DialogAnswer::Press(cancel)
        });
        Self { queue, titles }
    }

    pub fn push(&self, answer: DialogAnswer) {
        self.queue.lock().unwrap().push_back(answer);
    }

    pub fn titles(&self) -> Vec<String> {
        self.titles.lock().unwrap().clone()
    }
}

pub fn picked_file(name: &str, bytes: Vec<u8>) -> PickedFile {
    PickedFile::new(
        name,
        "application/octet-stream",
        nsh_core::ImageData::new(bytes),
    )
}

pub fn type_and_press(text: &str, button: &str) -> DialogAnswer {
    DialogAnswer::TypeAndPress {
        text: text.to_string(),
        button: button.to_string(),
    }
}

pub fn press_label(button: &str) -> DialogAnswer {
    DialogAnswer::Press(button.to_string())
}

pub fn directory_is_empty(path: &Path) -> bool {
    std::fs::read_dir(path)
        .map(|mut entries| entries.next().is_none())
        .unwrap_or(true)
}
