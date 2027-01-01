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
use nsh_engine::{EngineConfig, Points, Root, Size};
use nsh_testing::{DialogAnswer, Headless};
use serde_json::{Value, json};

use kolimi_android::App;
use kolimi_android::storage;
use kolimi_client::config::{Account, Settings};
use kolimi_client::secrets::Secrets;

pub const USER: &str = "alice";
pub const TOKEN: &str = "app-token-123";
pub const LONG: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Node {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub content: Vec<u8>,
    pub modified_at: i64,
    pub encrypted: bool,
}

pub struct ShareRecord {
    pub id: i64,
    pub kind: String,
    pub permission: String,
    pub recipient: Option<String>,
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub encrypted: bool,
    pub token: String,
    pub url: String,
    pub password: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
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
    pub keyring_json: Option<String>,
    pub keyring_epoch: u64,
    pub identity_json: Option<Value>,
    pub chunks: HashMap<String, Vec<u8>>,
    pub manifests: HashMap<String, (Value, Option<String>)>,
    pub shares: Vec<ShareRecord>,
    next_share_id: i64,
    pub shared_key_wraps: usize,
    pub shared_name_wraps: usize,
    pub removed_received: Vec<i64>,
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
            keyring_json: None,
            keyring_epoch: 0,
            identity_json: None,
            chunks: HashMap::new(),
            manifests: HashMap::new(),
            shares: Vec::new(),
            next_share_id: 1,
            shared_key_wraps: 0,
            shared_name_wraps: 0,
            removed_received: Vec::new(),
        };
        state.nodes.push(Node {
            path: "/Docs".to_string(),
            name: "Docs".to_string(),
            kind: "dir".to_string(),
            size: 0,
            content: Vec::new(),
            modified_at: 1_700_000_000_000,
            encrypted: false,
        });
        state.nodes.push(Node {
            path: "/Vault".to_string(),
            name: "Vault".to_string(),
            kind: "dir".to_string(),
            size: 0,
            content: Vec::new(),
            modified_at: 1_700_000_000_000,
            encrypted: true,
        });
        state.nodes.push(Node {
            path: "/Shared with me/TeamDocs".to_string(),
            name: "TeamDocs".to_string(),
            kind: "dir".to_string(),
            size: 0,
            content: Vec::new(),
            modified_at: 1_700_000_000_000,
            encrypted: false,
        });
        state.add_file("/Shared with me/TeamDocs/plan.txt", "shared team plan\n");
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
            encrypted: false,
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
            encrypted: false,
        });
    }

    pub fn node(&self, path: &str) -> Option<&Node> {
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
        if let Some(manifest) = self.manifests.remove(from) {
            self.manifests.insert(to.to_string(), manifest);
        }
        let moved: Vec<String> = self
            .manifests
            .keys()
            .filter(|path| path.starts_with(&format!("{from}/")))
            .cloned()
            .collect();
        for old in moved {
            if let Some(manifest) = self.manifests.remove(&old) {
                let new_path = format!("{to}{}", &old[from.len()..]);
                self.manifests.insert(new_path, manifest);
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
            encrypted: false,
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
            .push(format!("{} {}", request.method, request.target));
    }
    match (request.method.as_str(), raw_path.as_str()) {
        ("GET", "/api/browse") => {
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_else(|| "/".to_string());
            let inherited = encrypted_path(&path);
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
                            "encrypted": node.encrypted || encrypted_path(&node.path) || inherited
                        })
                    })
                    .collect()
            };
            let body = json!({
                "path": path,
                "encrypted": inherited,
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
            let hash = path.trim_start_matches("/api/chunks/").to_string();
            let delay = {
                let mut state = state.lock().unwrap();
                state.chunks.insert(hash, request.body.clone());
                state.slow_put_ms
            };
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            respond_bytes(&mut stream, 201, "Created", None, &[]);
        }
        ("GET", path) if path.starts_with("/api/chunks/") => {
            let hash = path.trim_start_matches("/api/chunks/");
            let data = state
                .lock()
                .unwrap()
                .chunks
                .get(hash)
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                respond_json(
                    &mut stream,
                    404,
                    "Not Found",
                    &json!({"error": "missing chunk"}),
                );
            } else {
                respond_bytes(
                    &mut stream,
                    200,
                    "OK",
                    Some("application/octet-stream"),
                    &data,
                );
            }
        }
        ("GET", "/api/files/key") => {
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_default();
            let wrapped = state
                .lock()
                .unwrap()
                .manifests
                .get(&path)
                .and_then(|(_, wrapped)| wrapped.clone());
            match wrapped {
                Some(wrapped) => {
                    respond_json(&mut stream, 200, "OK", &json!({"wrapped_key": wrapped}))
                }
                None => respond_json(
                    &mut stream,
                    404,
                    "Not Found",
                    &json!({"error": "no key for file"}),
                ),
            }
        }
        ("GET", "/api/files/manifest") => {
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_default();
            let manifest = state
                .lock()
                .unwrap()
                .manifests
                .get(&path)
                .map(|(manifest, _)| manifest.clone());
            match manifest {
                Some(manifest) => respond_json(&mut stream, 200, "OK", &manifest),
                None => respond_json(
                    &mut stream,
                    404,
                    "Not Found",
                    &json!({"error": "no manifest"}),
                ),
            }
        }
        ("PUT", "/api/files") => {
            let value: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let size = value["size"].as_u64().unwrap_or(0);
            let path = query_param(&query, "path")
                .map(|value| normalize_path(&value))
                .unwrap_or_else(|| "/upload.bin".to_string());
            let wrapped = value["wrapped_key"].as_str().map(str::to_string);
            {
                let mut state = state.lock().unwrap();
                state.upsert_upload(&path, size);
                if let Some(node) = state.nodes.iter_mut().find(|node| node.path == path) {
                    node.encrypted = encrypted_path(&path) || wrapped.is_some();
                }
                state.manifests.insert(path.clone(), (value, wrapped));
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
                Some(node)
                    if node.kind == "dir" || node.encrypted || encrypted_path(&node.path) =>
                {
                    respond_bytes(
                        &mut stream,
                        415,
                        "Unsupported Media Type",
                        Some("text/plain"),
                        b"unsupported",
                    )
                }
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
        ("GET", "/api/e2ee/keyring") => {
            let (keyring, epoch) = {
                let state = state.lock().unwrap();
                (state.keyring_json.clone(), state.keyring_epoch)
            };
            match keyring {
                Some(keyring) => respond_json(
                    &mut stream,
                    200,
                    "OK",
                    &json!({"keyring": keyring, "epoch": epoch}),
                ),
                None => respond_json(
                    &mut stream,
                    404,
                    "Not Found",
                    &json!({"error": "no keyring configured"}),
                ),
            }
        }
        ("PUT", "/api/e2ee/keyring") => {
            if let Ok(keyring) = String::from_utf8(request.body.clone()) {
                let value: Value = serde_json::from_str(&keyring).unwrap_or(Value::Null);
                let epoch = value["epoch"].as_u64().unwrap_or(0);
                let mut state = state.lock().unwrap();
                state.keyring_json = Some(keyring);
                state.keyring_epoch = epoch;
            }
            respond_bytes(&mut stream, 204, "No Content", None, &[]);
        }
        ("GET", "/api/e2ee/identity") => {
            let identity = state.lock().unwrap().identity_json.clone();
            match identity {
                Some(identity) => respond_json(&mut stream, 200, "OK", &identity),
                None => respond_json(
                    &mut stream,
                    404,
                    "Not Found",
                    &json!({"error": "no identity"}),
                ),
            }
        }
        ("PUT", "/api/e2ee/identity") => {
            let value: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            if value["public_key"].is_string() && value["wrapped_private"].is_string() {
                state.lock().unwrap().identity_json = Some(value);
                respond_bytes(&mut stream, 204, "No Content", None, &[]);
            } else {
                respond_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    &json!({"error": "bad identity"}),
                );
            }
        }
        ("GET", path) if path.starts_with("/api/e2ee/identity/") => {
            let identity = state.lock().unwrap().identity_json.clone();
            match identity {
                Some(identity) => respond_json(
                    &mut stream,
                    200,
                    "OK",
                    &json!({"public_key": identity["public_key"]}),
                ),
                None => respond_json(
                    &mut stream,
                    404,
                    "Not Found",
                    &json!({"error": "no identity"}),
                ),
            }
        }
        ("PUT", path) if path.starts_with("/api/e2ee/share-name") => {
            if let Some(path_value) = query_param(&query, "path") {
                let path = normalize_path(&path_value);
                let recipient = query_param(&query, "recipient").unwrap_or_default();
                let key = format!("{path}|{recipient}");
                state.lock().unwrap().shared_name_wraps += 1;
                state
                    .lock()
                    .unwrap()
                    .chunks
                    .insert(format!("name:{key}"), request.body.clone());
            }
            respond_bytes(&mut stream, 204, "No Content", None, &[]);
        }
        ("PUT", path) if path.starts_with("/api/e2ee/share-key") => {
            state.lock().unwrap().shared_key_wraps += 1;
            respond_bytes(&mut stream, 204, "No Content", None, &[]);
        }
        ("GET", "/api/shares/owned") => {
            let shares: Vec<Value> = {
                let state = state.lock().unwrap();
                state.shares.iter().map(share_json).collect()
            };
            respond_json(&mut stream, 200, "OK", &json!({"shares": shares}));
        }
        ("GET", "/api/shares/received") => {
            let removed = state.lock().unwrap().removed_received.clone();
            let mounts: Vec<Value> = [(9001_i64, "TeamDocs", "/Shared with me/TeamDocs")]
                .into_iter()
                .filter(|(id, _, _)| !removed.contains(id))
                .map(|(id, name, mount)| {
                    json!({
                        "share_id": id,
                        "owner": "bob",
                        "name": name,
                        "mount": mount,
                        "kind": "dir",
                        "permission": "read",
                        "size": 0,
                        "modified_at": 1_700_000_000_000_i64,
                        "encrypted": false,
                        "wrapped_name": null
                    })
                })
                .collect();
            respond_json(&mut stream, 200, "OK", &json!({"mounts": mounts}));
        }
        ("POST", "/api/shares") => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let kind = body["kind"].as_str().unwrap_or("link").to_string();
            let permission = body["permission"].as_str().unwrap_or("read").to_string();
            let recipient = body["recipient"].as_str().map(str::to_string);
            let path = body["path"].as_str().unwrap_or("/").to_string();
            let node_name = path.rsplit('/').next().unwrap_or("shared").to_string();
            let is_dir = state
                .lock()
                .unwrap()
                .node(&path)
                .map(|node| node.kind == "dir")
                .unwrap_or(false);
            let encrypted = encrypted_path(&path)
                || state
                    .lock()
                    .unwrap()
                    .node(&path)
                    .map(|node| node.encrypted)
                    .unwrap_or(false);
            let expires_in = body["expires_in_secs"].as_i64();
            let created_at = 1_700_000_000_000_i64;
            let mut record = {
                let mut state = state.lock().unwrap();
                let id = state.next_share_id;
                state.next_share_id += 1;
                let token = format!("tok{id}");
                let url = format!("/s/{token}");
                let password = if kind == "link" {
                    body["password"]
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| Some("generatedpass123".to_string()))
                } else {
                    None
                };
                let expires_at = if kind == "link" {
                    match expires_in {
                        None => Some(created_at + 30 * 86_400_000),
                        Some(0) => None,
                        Some(seconds) => Some(created_at + seconds * 1000),
                    }
                } else {
                    None
                };
                let record = ShareRecord {
                    id,
                    kind: kind.clone(),
                    permission: permission.clone(),
                    recipient: recipient.clone(),
                    path: path.clone(),
                    name: node_name.clone(),
                    is_dir,
                    encrypted,
                    token,
                    url,
                    password,
                    expires_at,
                    created_at,
                };
                state.shares.push(ShareRecord { ..record });
                record
            };
            let _ = &mut record;
            // Build response from state last matching id.
            let response = {
                let state = state.lock().unwrap();
                let max_id = state.shares.iter().map(|share| share.id).max().unwrap_or(0);
                state
                    .shares
                    .iter()
                    .find(|share| share.id == max_id)
                    .map(share_json)
                    .unwrap_or(Value::Null)
            };
            respond_json(&mut stream, 201, "Created", &response);
        }
        ("PATCH", path) if path.starts_with("/api/shares/") => {
            if let Some(id) = parse_id(path, "/api/shares/", "") {
                let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
                let mut state = state.lock().unwrap();
                if let Some(share) = state.shares.iter_mut().find(|share| share.id == id) {
                    if let Some(permission) = body["permission"].as_str() {
                        share.permission = permission.to_string();
                    }
                    if let Some(password) = body["password"].as_str() {
                        share.password = if password.is_empty() {
                            None
                        } else {
                            Some(password.to_string())
                        };
                    }
                    if let Some(expires) = body["expires_in_secs"].as_i64() {
                        share.expires_at = if expires == 0 {
                            None
                        } else {
                            Some(share.created_at + expires * 1000)
                        };
                    }
                }
            }
            respond_json(&mut stream, 200, "OK", &json!({}));
        }
        ("DELETE", path) if path.starts_with("/api/shares/") => {
            if let Some(id) = parse_id(path, "/api/shares/", "") {
                let mut state = state.lock().unwrap();
                state.shares.retain(|share| share.id != id);
                if id == 9001 {
                    state.removed_received.push(id);
                }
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
                    let encrypted = encrypted_path(&remote);
                    state.nodes.push(Node {
                        path: remote,
                        name,
                        kind: "dir".to_string(),
                        size: 0,
                        content: Vec::new(),
                        modified_at: 1_700_000_000_000,
                        encrypted,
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

fn encrypted_path(path: &str) -> bool {
    path == "/Vault" || path.starts_with("/Vault/")
}

fn share_json(share: &ShareRecord) -> Value {
    json!({
        "id": share.id,
        "kind": share.kind,
        "permission": share.permission,
        "recipient": share.recipient,
        "path": share.path,
        "name": share.name,
        "is_dir": share.is_dir,
        "encrypted": share.encrypted,
        "upload_only": share.kind == "link" && share.permission == "write",
        "token": if share.kind == "link" { Some(share.token.clone()) } else { None },
        "url": if share.kind == "link" { Some(share.url.clone()) } else { None },
        "password": if share.kind == "link" { share.password.clone() } else { None },
        "expires_at": share.expires_at,
        "max_files": null,
        "max_bytes": null,
        "uploaded_files": 0,
        "uploaded_bytes": 0,
        "created_at": share.created_at,
        "missing": false
    })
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

pub fn start_app() -> Headless {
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
