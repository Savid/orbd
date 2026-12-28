//! Typed client for the parts of Firecracker's API (v1.19 OpenAPI spec) orbd uses:
//! HTTP/1.1 over the VMM's unix socket, one connection per request.
//!
//! Firecracker runs API requests one at a time: a request waits behind an executing
//! one (e.g. a snapshot being written), and dropping a request does not cancel it.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("Firecracker API: {0}")]
    Io(#[from] std::io::Error),
    #[error("Firecracker API: {0}")]
    Http(#[from] hyper::Error),
    #[error("Firecracker API {method} {path}: {status}: {fault}")]
    Fault {
        method: Method,
        path: String,
        status: StatusCode,
        fault: String,
    },
    #[error("Firecracker API {0} timed out")]
    Timeout(String),
}

pub struct Api {
    socket: PathBuf,
    /// Firecracker's uid, which must serve the socket.
    server_uid: u32,
}

/// Longest response body read: the answers orbd asks for are small JSON objects.
const MAX_BODY: usize = 1 << 20;

/// `GET /` (InstanceInfo).
#[derive(Debug, Deserialize)]
pub struct InstanceInfo {
    pub id: String,
    /// `Not started`, `Running` or `Paused`.
    pub state: String,
    /// E.g. `1.19.0`.
    #[serde(default)]
    pub vmm_version: String,
}

#[derive(Serialize)]
pub struct MachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u64,
    pub smt: bool,
}

#[derive(Serialize)]
pub struct BootSource<'a> {
    pub kernel_image_path: &'a Path,
    pub boot_args: &'a str,
}

#[derive(Serialize)]
pub struct Drive<'a> {
    pub drive_id: &'a str,
    pub path_on_host: &'a Path,
    pub is_root_device: bool,
    pub is_read_only: bool,
    /// virtio-blk discard (Firecracker 1.17, Sync IO engine, the default): the guest's
    /// TRIM punches holes in the disk file. Left out for older Firecrackers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discard: Option<bool>,
}

#[derive(Serialize)]
pub struct NetworkInterface<'a> {
    pub iface_id: &'a str,
    pub host_dev_name: &'a str,
    pub guest_mac: &'a str,
}

#[derive(Serialize)]
pub struct Vsock<'a> {
    pub guest_cid: u32,
    pub uds_path: &'a Path,
}

#[derive(Serialize)]
pub struct Balloon {
    pub amount_mib: u64,
    pub deflate_on_oom: bool,
    pub free_page_reporting: bool,
}

#[derive(Serialize)]
pub struct SnapshotCreate<'a> {
    pub snapshot_type: &'static str,
    pub snapshot_path: &'a Path,
    pub mem_file_path: &'a Path,
}

#[derive(Serialize)]
pub struct MemBackend<'a> {
    pub backend_type: &'static str,
    pub backend_path: &'a Path,
}

#[derive(Serialize)]
pub struct SnapshotLoad<'a> {
    pub snapshot_path: &'a Path,
    pub mem_backend: MemBackend<'a>,
    pub resume_vm: bool,
}

/// `GET /vm/config`: what of a VM reaches the host, as far as orbd configures it.
#[derive(Debug, Deserialize)]
pub struct VmConfig {
    #[serde(rename = "machine-config")]
    pub machine: VmMachine,
    #[serde(default)]
    pub drives: Vec<VmDrive>,
    #[serde(default, rename = "network-interfaces")]
    pub nets: Vec<VmNet>,
    #[serde(default)]
    pub vsock: Option<VmVsock>,
    /// Persistent memory: more files of the host.
    #[serde(default)]
    pub pmem: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct VmMachine {
    pub vcpu_count: u32,
    pub mem_size_mib: u64,
}

#[derive(Debug, Deserialize)]
pub struct VmDrive {
    #[serde(default)]
    pub path_on_host: Option<PathBuf>,
    #[serde(default)]
    pub socket: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
pub struct VmNet {
    pub host_dev_name: String,
    #[serde(default)]
    pub guest_mac: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct VmVsock {
    pub uds_path: PathBuf,
}

impl Api {
    /// The API at `socket`, which `server_uid` (Firecracker's) must serve.
    pub fn new(socket: PathBuf, server_uid: u32) -> Self {
        Self { socket, server_uid }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<Bytes, ApiError> {
        let what = format!("{method} {path}");
        let fut = async {
            let stream = orbd_vm::process::connect_unix(&self.socket, self.server_uid).await?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            let conn = tokio::spawn(conn);
            let mut req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header("Host", "localhost")
                .header("Accept", "application/json");
            if body.is_some() {
                req = req.header("Content-Type", "application/json");
            }
            let req = req
                .body(Full::new(Bytes::from(body.unwrap_or_default())))
                .expect("valid request");
            let res = sender.send_request(req).await;
            let out = async {
                let res = res?;
                let status = res.status();
                let bytes = http_body_util::Limited::new(res.into_body(), MAX_BODY)
                    .collect()
                    .await
                    .map_err(|e| {
                        ApiError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                    })?
                    .to_bytes();
                if status.is_success() {
                    Ok(bytes)
                } else {
                    let fault = serde_json::from_slice::<serde_json::Value>(&bytes)
                        .ok()
                        .and_then(|v| v.get("fault_message")?.as_str().map(str::to_owned))
                        .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned());
                    Err(ApiError::Fault {
                        method,
                        path: path.to_owned(),
                        status,
                        fault,
                    })
                }
            }
            .await;
            conn.abort();
            out
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ApiError::Timeout(what))?
    }

    pub async fn put<T: Serialize>(
        &self,
        path: &str,
        body: &T,
        timeout: Duration,
    ) -> Result<(), ApiError> {
        let body = serde_json::to_vec(body).expect("serializable");
        self.call(Method::PUT, path, Some(body), timeout)
            .await
            .map(drop)
    }

    async fn patch(
        &self,
        path: &str,
        body: serde_json::Value,
        timeout: Duration,
    ) -> Result<(), ApiError> {
        let body = serde_json::to_vec(&body).expect("json");
        self.call(Method::PATCH, path, Some(body), timeout)
            .await
            .map(drop)
    }

    /// `PATCH /vm` to `Paused` or `Resumed`.
    pub async fn set_state(&self, state: &str, timeout: Duration) -> Result<(), ApiError> {
        self.patch("/vm", serde_json::json!({ "state": state }), timeout)
            .await
    }

    /// Limits a started VM's drive to `bytes_per_sec`, a second's worth at once; None
    /// lifts any limit it has.
    pub async fn limit_drive(
        &self,
        drive: &str,
        bytes_per_sec: Option<u64>,
        timeout: Duration,
    ) -> Result<(), ApiError> {
        // A bucket of size 0 turns the limit off.
        let (size, refill_ms) = bytes_per_sec.map_or((0, 0), |b| (b, 1000));
        let body = serde_json::json!({
            "drive_id": drive,
            "rate_limiter": { "bandwidth": { "size": size, "refill_time": refill_ms } },
        });
        self.patch(&format!("/drives/{drive}"), body, timeout).await
    }

    pub async fn action(&self, action_type: &str, timeout: Duration) -> Result<(), ApiError> {
        self.put(
            "/actions",
            &serde_json::json!({ "action_type": action_type }),
            timeout,
        )
        .await
    }

    pub async fn vm_config(&self, timeout: Duration) -> Result<VmConfig, ApiError> {
        let bytes = self.call(Method::GET, "/vm/config", None, timeout).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ApiError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
    }

    pub async fn info(&self, timeout: Duration) -> Result<InstanceInfo, ApiError> {
        let bytes = self.call(Method::GET, "/", None, timeout).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ApiError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
    }
}
