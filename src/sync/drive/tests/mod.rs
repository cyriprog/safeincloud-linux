use super::*;
use crate::vault::{encrypt, MergeChoice, Vault};
use std::{
    collections::HashMap,
    fs,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    thread::{self, JoinHandle},
    time::Instant,
};

fn candidate() -> Candidate {
    Candidate {
        id: "synthetic-id".into(),
        name: "SafeInCloud.db".into(),
    }
}
fn setup() -> (tempfile::TempDir, Drive) {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config");
    private_dir(&config).unwrap();
    atomic_private(
        &config.join("official-google-token.json"),
        br#"{"access_token":"synthetic-access","expires_at":9999999999}"#,
    )
    .unwrap();
    let drive = Drive::with_paths(
        OAuth::with_config(config).unwrap(),
        directory.path().join("vaults"),
    )
    .unwrap();
    private_dir(drive.data_directory()).unwrap();
    (directory, drive)
}
fn metadata(tag: &str, data: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"id":"synthetic-id","etag":tag,"md5Checksum":md5(data),"fileSize":data.len().to_string()})).unwrap()
}
fn serve(mut drive: Drive, replies: Vec<(u16, Vec<u8>)>) -> (Drive, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    drive.api = format!("http://{}", listener.local_addr().unwrap());
    drive.upload = drive.api.clone();
    let thread = thread::spawn(move || {
        let mut requests = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        for (status, mut body) in replies {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("mock request not received: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut expected = None;
            loop {
                let count = stream.read(&mut chunk).unwrap();
                if count == 0 {
                    break;
                }
                bytes.extend_from_slice(&chunk[..count]);
                if let Some(pos) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..pos]);
                    let size = headers
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|s| s.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    expected = Some(pos + 4 + size);
                }
                if expected.is_some_and(|n| bytes.len() >= n) {
                    break;
                }
            }
            if status == 0 {
                let previous: &Vec<u8> = requests.last().expect("upload precedes confirmation");
                let offset = previous
                    .windows(4)
                    .position(|value| value == b"\r\n\r\n")
                    .unwrap()
                    + 4;
                body = metadata("\"merged\"", &previous[offset..]);
            }
            requests.push(bytes);
            let status = if status == 0 { 200 } else { status };
            write!(
                stream,
                "HTTP/1.1 {status} Mock\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        }
        requests
    });
    (drive, thread)
}
fn session(drive: &Drive, bytes: &[u8]) -> DriveSession {
    let path = drive.stable_path(&candidate().id);
    atomic_private(&path, bytes).unwrap();
    let session = DriveSession {
        drive: drive.clone(),
        candidate: candidate(),
        path,
        etag: Some("\"base\"".into()),
        base_digest: digest(bytes),
    };
    session.persist().unwrap();
    drive.remember(&candidate()).unwrap();
    session
}
fn encrypted(title: &str) -> Vec<u8> {
    encrypt(
        format!("<database><card id=\"1\" title=\"{title}\"/></database>").as_bytes(),
        "synthetic-password",
        2,
    )
    .unwrap()
}

mod discovery;
mod merge;
mod sync;
