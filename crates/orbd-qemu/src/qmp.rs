//! Narrow QMP client. The pinned `qapi` crate provides the transport (greeting,
//! capability negotiation, JSON framing, response matching); the commands and the
//! response fields this client reads are declared here, so schema drift between
//! `qapi`'s generated types and the host's QEMU (9.0 or newer) cannot break decoding.

use futures::StreamExt;
use qapi::futures::{QapiEvents, QapiService, QmpStreamTokio};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

/// The greeting line [`open`] read, put back in front of the rest of the stream.
type RawReader =
    tokio::io::Chain<std::io::Cursor<Vec<u8>>, BufReader<LineLimit<ReadHalf<UnixStream>>>>;
type Writer = QmpStreamTokio<WriteHalf<UnixStream>>;
type Reader = QmpStreamTokio<RawReader>;

/// Lines skipped before the greeting before giving up on a connection.
const MAX_SKIPPED_LINES: usize = 16;
/// Longest QMP line (one JSON message) read: the answers orbd asks for are a few KiB,
/// and a VMM must not make the agent buffer without bound.
const MAX_LINE: usize = 1 << 20;

/// Fails the stream once a line exceeds [`MAX_LINE`] bytes.
struct LineLimit<R> {
    inner: R,
    line: usize,
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for LineLimit<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let mut line = self.line;
        for &b in &buf.filled()[before..] {
            line = if b == b'\n' { 0 } else { line + 1 };
            if line > MAX_LINE {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("a QMP line exceeds {MAX_LINE} bytes"),
                )));
            }
        }
        self.line = line;
        std::task::Poll::Ready(Ok(()))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QmpError {
    #[error("QMP I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("QMP {command}: {desc}")]
    Command { command: &'static str, desc: String },
    #[error("QMP connect timed out (socket busy or QEMU hung)")]
    Timeout,
}

/// One QMP session. Drop it promptly: QEMU serves one client per monitor socket.
pub struct Qmp {
    service: QapiService<Writer>,
    events: tokio::task::JoinHandle<()>,
}

impl Drop for Qmp {
    fn drop(&mut self) {
        self.events.abort();
    }
}

macro_rules! command {
    ($ty:ident, $name:literal, $ok:ty) => {
        impl qapi::Command for $ty {
            type Ok = $ok;
            const NAME: &'static str = $name;
            const ALLOW_OOB: bool = false;
        }
        impl qapi::qmp::QmpCommand for $ty {}
    };
}

#[derive(Serialize)]
struct Stop {}
command!(Stop, "stop", qapi::Empty);
#[derive(Serialize)]
struct Cont {}
command!(Cont, "cont", qapi::Empty);
#[derive(Serialize)]
struct Quit {}
command!(Quit, "quit", qapi::Empty);
#[derive(Serialize)]
struct SystemPowerdown {}
command!(SystemPowerdown, "system_powerdown", qapi::Empty);
/// Every field is required; 0 is no limit.
#[derive(Serialize)]
struct BlockSetIoThrottle {
    id: &'static str,
    bps: u64,
    bps_rd: u64,
    bps_wr: u64,
    iops: u64,
    iops_rd: u64,
    iops_wr: u64,
}
command!(BlockSetIoThrottle, "block_set_io_throttle", qapi::Empty);
#[derive(Serialize)]
struct MigrateCancel {}
command!(MigrateCancel, "migrate_cancel", qapi::Empty);
#[derive(Serialize)]
struct Migrate {
    channels: [Channel; 1],
}
command!(Migrate, "migrate", qapi::Empty);
#[derive(Serialize)]
struct MigrateIncoming {
    channels: [Channel; 1],
}
command!(MigrateIncoming, "migrate-incoming", qapi::Empty);
/// A `file` migration channel: structured, so the path needs no URI escaping.
#[derive(Serialize)]
struct Channel {
    #[serde(rename = "channel-type")]
    channel_type: &'static str,
    addr: FileAddr,
}
#[derive(Serialize)]
struct FileAddr {
    transport: &'static str,
    filename: String,
    offset: u64,
}
impl Channel {
    fn file(path: &Path) -> [Self; 1] {
        [Self {
            channel_type: "main",
            addr: FileAddr {
                transport: "file",
                filename: path.display().to_string(),
                offset: 0,
            },
        }]
    }
}

/// `blockdev-add` with QEMU's `BlockdevOptions` as JSON (a union too wide to type here).
#[derive(Serialize)]
#[serde(transparent)]
struct BlockdevAdd(serde_json::Value);
command!(BlockdevAdd, "blockdev-add", qapi::Empty);
#[derive(Serialize)]
struct BlockdevSnapshot {
    node: String,
    overlay: String,
}
command!(BlockdevSnapshot, "blockdev-snapshot", qapi::Empty);
#[derive(Serialize)]
struct BlockdevDel {
    #[serde(rename = "node-name")]
    node_name: String,
}
command!(BlockdevDel, "blockdev-del", qapi::Empty);
#[derive(Serialize)]
struct BlockdevBackup {
    #[serde(rename = "job-id")]
    job_id: String,
    device: String,
    target: String,
    sync: &'static str,
    #[serde(rename = "auto-dismiss")]
    auto_dismiss: bool,
}
command!(BlockdevBackup, "blockdev-backup", qapi::Empty);

#[derive(Serialize)]
struct QueryJobs {}
command!(QueryJobs, "query-jobs", Vec<JobInfo>);
#[derive(Clone, Debug, Deserialize)]
pub struct JobInfo {
    pub id: String,
    pub status: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Serialize)]
struct JobDismiss {
    id: String,
}
command!(JobDismiss, "job-dismiss", qapi::Empty);
#[derive(Serialize)]
struct JobCancel {
    id: String,
}
command!(JobCancel, "job-cancel", qapi::Empty);

#[derive(Serialize)]
struct QueryStatus {}
command!(QueryStatus, "query-status", StatusInfo);
#[derive(Deserialize)]
pub struct StatusInfo {
    pub status: String,
}

#[derive(Serialize)]
struct QueryName {}
command!(QueryName, "query-name", NameInfo);
#[derive(Deserialize)]
pub struct NameInfo {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Serialize)]
struct QueryMigrate {}
command!(QueryMigrate, "query-migrate", MigrationInfo);
#[derive(Debug, Default, Deserialize)]
pub struct MigrationInfo {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default, rename = "error-desc")]
    pub error_desc: Option<String>,
    #[serde(default)]
    pub ram: Option<RamStats>,
}
#[derive(Debug, Default, Deserialize)]
pub struct RamStats {
    #[serde(default)]
    pub transferred: u64,
}

#[derive(Serialize)]
struct QueryCapabilities {}
command!(
    QueryCapabilities,
    "query-migrate-capabilities",
    Vec<CapabilityState>
);
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityState {
    pub capability: String,
    pub state: bool,
}
#[derive(Serialize)]
struct SetCapabilities {
    capabilities: Vec<CapabilityState>,
}
command!(SetCapabilities, "migrate-set-capabilities", qapi::Empty);

/// The migration parameters this client sets; `None` is left unset (and unread).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Parameters {
    #[serde(rename = "max-bandwidth", skip_serializing_if = "Option::is_none")]
    pub max_bandwidth: Option<u64>,
    #[serde(rename = "multifd-channels", skip_serializing_if = "Option::is_none")]
    pub multifd_channels: Option<u8>,
    /// Only sent when on: QEMU 9.0 has no `direct-io`.
    #[serde(rename = "direct-io", skip_serializing_if = "Option::is_none")]
    pub direct_io: Option<bool>,
}
command!(Parameters, "migrate-set-parameters", qapi::Empty);

#[derive(Serialize)]
struct QueryParameters {}
command!(QueryParameters, "query-migrate-parameters", Parameters);

/// How a checkpoint's memory file is written; recorded in its manifest and applied
/// again, on the loading QEMU, to read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMigration {
    /// multifd channels writing and reading RAM in parallel (0: single channel).
    pub multifd_channels: u8,
    /// RAM pages bypass the page cache (needs multifd).
    pub direct_io: bool,
}

/// Capabilities that must be off for a self-contained memory file: no compression or
/// XBZRLE deltas, no auto-converge throttling, no postcopy or return path, and RAM
/// always copied (`x-ignore-shared` off). `mapped-ram` is always on and `multifd` as
/// [`FileMigration`] says.
const OFF_CAPABILITIES: &[&str] = &[
    "xbzrle",
    "compress",
    "auto-converge",
    "postcopy-ram",
    "return-path",
    "x-ignore-shared",
    "release-ram",
    "block",
    "background-snapshot",
    "zero-copy-send",
    "postcopy-preempt",
    "pause-before-switchover",
    "late-block-activate",
    "switchover-ack",
    "dirty-limit",
];

/// A `MIGRATION` event: the migration's new `status` (QEMU's `MigrationStatus`, e.g.
/// `active`, `completed`, `failed`). QEMU sends it only while the `events` migration
/// capability is on ([`Qmp::enable_migration_events`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationEvent {
    pub status: String,
}

impl Qmp {
    /// Connects and negotiates, bounded by `timeout`. Events are discarded. With
    /// `server_uid`, the socket must be served by that uid (QEMU's, see
    /// [`orbd_vm::process::connect_unix`]).
    pub async fn connect(
        path: &Path,
        server_uid: Option<u32>,
        timeout: Duration,
    ) -> Result<Self, QmpError> {
        let fut = async {
            let neg = open(path, server_uid).await?;
            let stream = neg.negotiate().await?;
            let (service, events) = stream.spawn_tokio();
            Ok::<_, std::io::Error>(Self { service, events })
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => Ok(r?),
            Err(_) => Err(QmpError::Timeout),
        }
    }

    /// Like [`Qmp::connect`], and delivers this session's `MIGRATION` events. Other
    /// events are discarded; the receiver ends when the session does.
    pub async fn connect_with_events(
        path: &Path,
        server_uid: Option<u32>,
        timeout: Duration,
    ) -> Result<(Self, mpsc::UnboundedReceiver<MigrationEvent>), QmpError> {
        let fut = async {
            let neg = open(path, server_uid).await?;
            let (service, events) = neg.negotiate().await?.into_parts();
            let (tx, rx) = mpsc::unbounded_channel();
            let events = tokio::spawn(forward_events(events, tx));
            Ok::<_, std::io::Error>((Self { service, events }, rx))
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => Ok(r?),
            Err(_) => Err(QmpError::Timeout),
        }
    }

    async fn run<C>(&self, c: C) -> Result<C::Ok, QmpError>
    where
        C: qapi::Command + qapi::qmp::QmpCommand,
    {
        self.service.execute(c).await.map_err(|e| match e {
            qapi::ExecuteError::Io(e) => QmpError::Io(e),
            qapi::ExecuteError::Qapi(e) => QmpError::Command {
                command: C::NAME,
                desc: e.desc,
            },
        })
    }

    pub async fn status(&self) -> Result<String, QmpError> {
        Ok(self.run(QueryStatus {}).await?.status)
    }

    pub async fn name(&self) -> Result<Option<String>, QmpError> {
        Ok(self.run(QueryName {}).await?.name)
    }

    pub async fn stop(&self) -> Result<(), QmpError> {
        self.run(Stop {}).await.map(drop)
    }

    pub async fn cont(&self) -> Result<(), QmpError> {
        self.run(Cont {}).await.map(drop)
    }

    /// Asks QEMU to exit. The reply may be lost when QEMU closes the socket first.
    pub async fn quit(&self) -> Result<(), QmpError> {
        match self.run(Quit {}).await {
            Ok(_) | Err(QmpError::Io(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn system_powerdown(&self) -> Result<(), QmpError> {
        self.run(SystemPowerdown {}).await.map(drop)
    }

    /// Limits what the guest reads from and writes to its disk, together (reads and
    /// writes of the host, e.g. a block job's, are not). Not part of a saved VM.
    pub async fn limit_disk(&self, bytes_per_sec: u64) -> Result<(), QmpError> {
        self.run(BlockSetIoThrottle {
            // The device behind `disk0dev` (see `launch::Machine`): a virtio-blk-pci
            // itself has no block backend.
            id: "/machine/peripheral/disk0dev/virtio-backend",
            bps: bytes_per_sec,
            bps_rd: 0,
            bps_wr: 0,
            iops: 0,
            iops_rd: 0,
            iops_wr: 0,
        })
        .await
        .map(drop)
    }

    /// Saves the VM into `path` (QEMU creates or truncates it).
    pub async fn migrate_to_file(&self, path: &Path) -> Result<(), QmpError> {
        self.run(Migrate {
            channels: Channel::file(path),
        })
        .await
        .map(drop)
    }

    /// Loads the VM from `path` (QEMU started with `-incoming defer`).
    pub async fn migrate_incoming_file(&self, path: &Path) -> Result<(), QmpError> {
        self.run(MigrateIncoming {
            channels: Channel::file(path),
        })
        .await
        .map(drop)
    }

    pub async fn migrate_cancel(&self) -> Result<(), QmpError> {
        self.run(MigrateCancel {}).await.map(drop)
    }

    pub async fn query_migrate(&self) -> Result<MigrationInfo, QmpError> {
        self.run(QueryMigrate {}).await
    }

    /// Every migration capability this QEMU knows, with its state.
    pub async fn query_migrate_capabilities(&self) -> Result<Vec<CapabilityState>, QmpError> {
        self.run(QueryCapabilities {}).await
    }

    /// Turns on the `events` capability, so QEMU sends `MIGRATION` events (see
    /// [`Qmp::connect_with_events`]). It does not change the migration stream.
    pub async fn enable_migration_events(&self) -> Result<(), QmpError> {
        self.run(SetCapabilities {
            capabilities: vec![CapabilityState {
                capability: "events".into(),
                state: true,
            }],
        })
        .await
        .map(drop)
    }

    /// Adds a block node; `options` is QEMU's `BlockdevOptions` object.
    pub async fn blockdev_add(&self, options: serde_json::Value) -> Result<(), QmpError> {
        self.run(BlockdevAdd(options)).await.map(drop)
    }

    /// Makes the node `overlay` (added without a backing file) the active layer over
    /// `node`, which becomes its read-only backing.
    pub async fn blockdev_snapshot(&self, node: &str, overlay: &str) -> Result<(), QmpError> {
        self.run(BlockdevSnapshot {
            node: node.into(),
            overlay: overlay.into(),
        })
        .await
        .map(drop)
    }

    /// Removes a block node that no device or job uses.
    pub async fn blockdev_del(&self, node: &str) -> Result<(), QmpError> {
        self.run(BlockdevDel {
            node_name: node.into(),
        })
        .await
        .map(drop)
    }

    /// Starts a full point-in-time copy of `device` into the newly created, all-zero
    /// `target`. The job remains after it concludes so its error can be observed with
    /// [`Qmp::query_jobs`] before [`Qmp::job_dismiss`] removes it.
    pub async fn blockdev_backup(
        &self,
        job: &str,
        device: &str,
        target: &str,
    ) -> Result<(), QmpError> {
        self.run(BlockdevBackup {
            job_id: job.into(),
            device: device.into(),
            target: target.into(),
            sync: "full",
            auto_dismiss: false,
        })
        .await
        .map(drop)
    }

    pub async fn query_jobs(&self) -> Result<Vec<JobInfo>, QmpError> {
        self.run(QueryJobs {}).await
    }

    pub async fn job_dismiss(&self, id: &str) -> Result<(), QmpError> {
        self.run(JobDismiss { id: id.into() }).await.map(drop)
    }

    pub async fn job_cancel(&self, id: &str) -> Result<(), QmpError> {
        self.run(JobCancel { id: id.into() }).await.map(drop)
    }

    /// Applies file-migration settings on either side of a save/restore and checks
    /// they took: `mapped-ram` (and `multifd` if asked) on, every other format-changing
    /// capability off, and `max_bandwidth` bytes/s (0: unlimited).
    pub async fn configure_migration(
        &self,
        m: FileMigration,
        max_bandwidth: u64,
    ) -> Result<(), QmpError> {
        let want = |name: &str| match name {
            "mapped-ram" => Some(true),
            "multifd" => Some(m.multifd_channels > 0),
            n if OFF_CAPABILITIES.contains(&n) => Some(false),
            _ => None,
        };
        let current = self.run(QueryCapabilities {}).await?;
        if !current.iter().any(|c| c.capability == "mapped-ram") {
            return Err(QmpError::Command {
                command: "query-migrate-capabilities",
                desc: "this QEMU has no mapped-ram capability (needs QEMU 9.0 or newer)".into(),
            });
        }
        let changes: Vec<CapabilityState> = current
            .iter()
            .filter_map(|c| {
                let state = want(&c.capability)?;
                (state != c.state).then(|| CapabilityState {
                    capability: c.capability.clone(),
                    state,
                })
            })
            .collect();
        if !changes.is_empty() {
            self.run(SetCapabilities {
                capabilities: changes,
            })
            .await?;
        }
        let params = Parameters {
            max_bandwidth: Some(max_bandwidth),
            multifd_channels: (m.multifd_channels > 0).then_some(m.multifd_channels),
            direct_io: m.direct_io.then_some(true),
        };
        self.run(params.clone()).await?;
        let caps = self.run(QueryCapabilities {}).await?;
        if let Some(c) = caps
            .iter()
            .find(|c| want(&c.capability).is_some_and(|w| w != c.state))
        {
            return Err(QmpError::Command {
                command: "migrate-set-capabilities",
                desc: format!("{} is {}", c.capability, if c.state { "on" } else { "off" }),
            });
        }
        let now = self.run(QueryParameters {}).await?;
        if now.max_bandwidth != params.max_bandwidth
            || now.direct_io.unwrap_or(false) != m.direct_io
            || (m.multifd_channels > 0 && now.multifd_channels != params.multifd_channels)
        {
            return Err(QmpError::Command {
                command: "migrate-set-parameters",
                desc: format!("wanted {params:?}, QEMU has {now:?}"),
            });
        }
        Ok(())
    }
}

/// Reads the session's messages: responses complete their commands inside `qapi`;
/// `MIGRATION` events are forwarded, even when nobody listens any more.
/// Connects and reads up to QEMU's greeting itself, then hands the session to `qapi`.
/// A line before the greeting is logged and skipped rather than failing the session:
/// a drain once lost an orb's checkpoint to a 133-byte non-greeting first line
/// (`missing field QMP`), and a fresh greeting may still follow it.
async fn open(
    path: &Path,
    server_uid: Option<u32>,
) -> std::io::Result<qapi::futures::QmpStreamNegotiation<Reader, Writer>> {
    let stream = match server_uid {
        Some(uid) => orbd_vm::process::connect_unix(path, uid).await?,
        None => UnixStream::connect(path).await?,
    };
    let (read, write) = tokio::io::split(stream);
    let mut read = BufReader::new(LineLimit {
        inner: read,
        line: 0,
    });
    let mut skipped = 0;
    let greeting = loop {
        let mut line = Vec::new();
        if read.read_until(b'\n', &mut line).await? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "QMP greeting expected",
            ));
        }
        if serde_json::from_slice::<qapi::qmp::QapiCapabilities>(&line).is_ok() {
            break line;
        }
        let text = String::from_utf8_lossy(&line);
        tracing::warn!(
            socket = %path.display(),
            line = %text.trim_end().chars().take(512).collect::<String>(),
            "QMP: skipping a line before the greeting"
        );
        skipped += 1;
        if skipped >= MAX_SKIPPED_LINES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("no QMP greeting in the first {skipped} lines"),
            ));
        }
    };
    QmpStreamTokio::open_split(std::io::Cursor::new(greeting).chain(read), write).await
}

async fn forward_events(mut events: QapiEvents<Reader>, tx: mpsc::UnboundedSender<MigrationEvent>) {
    // Ends this stream when the service drops, as `spawn_tokio` does.
    if events.release().is_err() {
        return;
    }
    while let Some(Ok(event)) = events.next().await {
        if let qapi::qmp::Event::MIGRATION { data, .. } = event
            && let Ok(serde_json::Value::String(status)) = serde_json::to_value(data.status)
        {
            let _ = tx.send(MigrationEvent { status });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    /// A QMP server that answers every command with `{}` and sends a `MIGRATION` event
    /// before answering `blockdev-snapshot`; returns that command's arguments.
    async fn fake_qemu(listener: tokio::net::UnixListener) -> serde_json::Value {
        fake_qemu_after(listener, b"").await
    }

    /// [`fake_qemu`], writing `before` ahead of its greeting.
    async fn fake_qemu_after(
        listener: tokio::net::UnixListener,
        before: &[u8],
    ) -> serde_json::Value {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = stream.into_split();
        w.write_all(before).await.unwrap();
        w.write_all(
            br#"{"QMP":{"version":{"qemu":{"major":9,"minor":2,"micro":0},"package":""},"capabilities":[]}}
"#,
        )
        .await
        .unwrap();
        let mut lines = BufReader::new(r).lines();
        while let Some(line) = lines.next_line().await.unwrap() {
            let cmd: serde_json::Value = serde_json::from_str(&line).unwrap();
            if cmd["execute"] == "blockdev-snapshot" {
                w.write_all(
                    br#"{"event":"MIGRATION","data":{"status":"completed"},"timestamp":{"seconds":1,"microseconds":0}}
"#,
                )
                .await
                .unwrap();
                w.write_all(b"{\"return\":{}}\n").await.unwrap();
                return cmd["arguments"].clone();
            }
            w.write_all(b"{\"return\":{}}\n").await.unwrap();
        }
        panic!("no blockdev-snapshot");
    }

    #[tokio::test]
    async fn events_arrive_while_commands_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qmp.sock");
        let server = tokio::spawn(fake_qemu(tokio::net::UnixListener::bind(&path).unwrap()));
        let (qmp, mut events) = Qmp::connect_with_events(&path, None, Duration::from_secs(5))
            .await
            .unwrap();
        qmp.blockdev_snapshot("disk0", "snap1").await.unwrap();
        assert_eq!(
            server.await.unwrap(),
            serde_json::json!({"node": "disk0", "overlay": "snap1"})
        );
        assert_eq!(
            events.recv().await,
            Some(MigrationEvent {
                status: "completed".into()
            })
        );
    }

    /// n100 lost an orb's checkpoint to a non-greeting first line (`missing field QMP
    /// at line 1 column 133`): the client skips such a line and finds the greeting.
    #[tokio::test]
    async fn a_line_before_the_greeting_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qmp.sock");
        let stray = b"{\"timestamp\": {\"seconds\": 1793912345, \"microseconds\": 12345}, \"event\": \"SHUTDOWN\", \"data\": {\"guest\": false, \"reason\": \"host-signal\"}}\r\n";
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move { fake_qemu_after(listener, stray).await });
        let qmp = Qmp::connect(&path, None, Duration::from_secs(5))
            .await
            .unwrap();
        qmp.blockdev_snapshot("disk0", "snap1").await.unwrap();
        assert_eq!(
            server.await.unwrap(),
            serde_json::json!({"node": "disk0", "overlay": "snap1"})
        );
    }

    /// A line longer than [`MAX_LINE`] fails the session instead of being buffered,
    /// and a socket served by another uid than QEMU's is refused.
    #[tokio::test]
    async fn long_lines_and_foreign_servers_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qmp.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let line = vec![b'x'; MAX_LINE + 2];
            let _ = s.write_all(&line).await;
            let _ = s.write_all(b"\n").await;
        });
        let err = Qmp::connect(&path, None, Duration::from_secs(5))
            .await
            .err();
        assert!(
            matches!(&err, Some(QmpError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData),
            "{err:?}"
        );
        server.await.unwrap();
        let me = nix::unistd::geteuid().as_raw();
        let listener = tokio::net::UnixListener::bind(dir.path().join("q2.sock")).unwrap();
        let err = Qmp::connect(
            &dir.path().join("q2.sock"),
            Some(me + 1),
            Duration::from_secs(5),
        )
        .await
        .err();
        drop(listener);
        assert!(
            matches!(&err, Some(QmpError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
    }
}
