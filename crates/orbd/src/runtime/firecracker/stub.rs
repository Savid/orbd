//! Sleeps of orbs whose Firecracker and guest are stubs: what a real one does only at its
//! limits (a disk that is slow for minutes) or not at all (another build of itself).

use super::stored::tests::{header, orb};
use super::*;
use crate::runtime::vm::SAVES;
use orbd_proto::guest::v1 as gpb;
use prost::Message;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;

/// [`SAVES`] is one for all tests.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const MEMORY: u64 = 512 * MIB;

#[derive(Default)]
struct Vm {
    paused: bool,
    /// How often it was paused.
    pauses: u32,
    /// Its guest synced its files.
    synced: bool,
    /// Its guest does not answer when asked for that.
    deaf: bool,
}

/// An agent's host, with Firecracker build "1".
struct Host {
    dir: tempfile::TempDir,
    rt: FirecrackerRuntime,
}

/// An orb that runs there.
struct Orb {
    def: OrbDefinition,
    vm: Arc<Mutex<Vm>>,
    /// Stands for the VMM's process, which orbd kills.
    process: std::process::Child,
}

impl Drop for Orb {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Orb {
    fn pauses(&self) -> u32 {
        self.vm.lock().unwrap().pauses
    }
}

fn build(v: &str) -> VmmIdentity {
    VmmIdentity {
        path: "/fc".into(),
        version: v.into(),
        sha256: v.into(),
    }
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let rt = FirecrackerRuntime {
            config: Default::default(),
            state_dir: dir.path().join("s"),
            run_dir: dir.path().join("r"),
            images: Arc::new(crate::runtime::vm::images::StaticImages(Vec::new())),
            firecracker: build("1"),
            cpu: CpuIdentity::host(),
            jail: None,
            locks: OrbLocks::default(),
            held: Default::default(),
            save_rate: Default::default(),
        };
        Self { dir, rt }
    }

    /// Orb `n`, in a VM of Firecracker build `built` whose snapshot takes `write`.
    fn runs(&self, n: u128, built: &str, write: Duration) -> Orb {
        let def = OrbDefinition {
            id: OrbId(uuid::Uuid::from_u128(n)),
            ..orb()
        };
        let (files, sockets) = (self.rt.orb_paths(def.id), self.rt.run_paths(def.id));
        for d in [
            &files.checkpoints,
            &sockets.dir,
            &self.dir.path().join("s/trash"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&files.disk, "disk").unwrap();
        let recipe = header(&def, |_| {}, &[]).meta["recipe"].to_string();
        std::fs::write(&files.recipe, recipe).unwrap();
        let machine = Machine {
            firecracker: build(built),
            cpu: CpuIdentity::host(),
            kernel: KernelIdentity {
                path: "/k".into(),
                sha256: "k".into(),
            },
            vcpus: 2,
            memory_mib: MEMORY / MIB,
            boot_args: String::new(),
        };
        let mut record = LaunchRecord::new(LaunchKind::Boot, machine);
        let process = std::process::Command::new("sh")
            .args(["-c", "read end", "sh", &marker(&record)])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        record.pid = Some(process.id() as i32);
        record.start_time = process::start_time(process.id() as i32);
        write_json_atomic(&sockets.launch, &record).unwrap();

        let vm = Arc::new(Mutex::new(Vm::default()));
        let (api, id) = (UnixListener::bind(&sockets.api).unwrap(), marker(&record));
        // One request after the other, as Firecracker: whoever asks during a snapshot waits.
        std::thread::spawn({
            let vm = vm.clone();
            move || {
                for c in api.incoming().flatten() {
                    let _ = answer(c, &id, &vm, write);
                }
            }
        });
        let vsock = UnixListener::bind(&sockets.vsock).unwrap();
        std::thread::spawn({
            let vm = vm.clone();
            move || {
                for c in vsock.incoming().flatten() {
                    let _ = guest(c, &vm);
                }
            }
        });
        Orb { def, vm, process }
    }

    async fn sleep(&self, orb: &Orb, sleep: Sleep, work: Duration) -> Result<(), RuntimeError> {
        let ctx = within(work);
        let r = self.rt.checkpoint_and_stop(&orb.def, 3, sleep, &ctx).await;
        r.map(|_| ())
    }

    /// The guest runs on in the same VM, and nothing is left of a checkpoint.
    async fn assert_runs_on(&self, orb: &mut Orb) {
        let ended = orb.process.try_wait().unwrap();
        assert!(ended.is_none(), "the VMM lives");
        assert!(!orb.vm.lock().unwrap().paused);
        let files = std::fs::read_dir(self.rt.orb_paths(orb.def.id).checkpoints).unwrap();
        assert_eq!(files.count(), 0);
        let seen = self.rt.inspect(orb.def.id).await.unwrap();
        assert_eq!(seen, RuntimeObservation::Running);
    }
}

fn within(work: Duration) -> OpContext {
    let now = Instant::now();
    OpContext {
        operation_id: crate::model::OperationId::generate(),
        generation: 1,
        work_deadline: now + work,
        cleanup_deadline: now + work + Duration::from_millis(300),
        cancel: Default::default(),
        log: tokio::sync::mpsc::channel(64).0,
    }
}

fn answer(c: UnixStream, id: &str, vm: &Mutex<Vm>, write: Duration) -> std::io::Result<()> {
    let mut c = BufReader::new(c);
    let (mut head, mut length) = (String::new(), 0);
    loop {
        let mut line = String::new();
        c.read_line(&mut line)?;
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
        if line.trim().is_empty() {
            break;
        }
        head += &line;
    }
    let mut body = vec![0; length];
    c.read_exact(&mut body)?;
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut said = "{}".to_owned();
    if head.starts_with("GET ") {
        let state = ["Running", "Paused"][usize::from(vm.lock().unwrap().paused)];
        said = serde_json::json!({"id": id, "state": state}).to_string();
    } else if head.starts_with("PATCH ") {
        let mut vm = vm.lock().unwrap();
        vm.paused = body["state"] == "Paused";
        vm.pauses += u32::from(vm.paused);
    } else {
        let file = |f: &str| {
            std::fs::File::options()
                .write(true)
                .open(body[f].as_str().unwrap())
        };
        file("mem_file_path")?.set_len(MEMORY)?;
        std::thread::sleep(write);
        file("snapshot_path")?.write_all(b"state")?;
    }
    let length = said.len();
    write!(
        c.get_mut(),
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{said}"
    )
}

/// `orbd-guest`, as far as a sleep needs it.
fn guest(c: UnixStream, vm: &Mutex<Vm>) -> std::io::Result<()> {
    use gpb::{guest_message::Body as Says, host_message::Body as Asks};
    let mut c = BufReader::new(c);
    c.read_line(&mut String::new())?;
    c.get_mut().write_all(b"OK 1\n")?;
    loop {
        let mut length = [0; 4];
        c.read_exact(&mut length)?;
        let mut asked = vec![0; u32::from_be_bytes(length) as usize];
        c.read_exact(&mut asked)?;
        let asked = gpb::HostMessage::decode(&asked[..]).unwrap();
        let body = match asked.body.unwrap() {
            Asks::Hello(_) => Says::Hello(gpb::HelloReply {
                boot_id: "boot".into(),
                ..Default::default()
            }),
            Asks::PrepareSleep(_) => {
                let mut vm = vm.lock().unwrap();
                if vm.deaf {
                    return Ok(());
                }
                assert!(!vm.paused, "a paused guest syncs nothing");
                vm.synced = true;
                Says::Ack(Default::default())
            }
            _ => Says::Ack(Default::default()),
        };
        let said = gpb::GuestMessage {
            request_id: asked.request_id,
            body: Some(body),
        }
        .encode_to_vec();
        c.get_mut().write_all(&(said.len() as u32).to_be_bytes())?;
        c.get_mut().write_all(&said)?;
    }
}

const fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// The write ends long after every deadline: an orb that must keep its processes stands still
/// until then, and runs on. The next is not begun on such a disk.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_comes_too_late_costs_no_processes() {
    let _one = ONE_AT_A_TIME.lock().await;
    let host = Host::new();
    let mut orb = host.runs(7, "1", secs(6));
    let began = Instant::now();
    let r = host.sleep(&orb, Sleep::OrRunOn, secs(3)).await;
    assert!(matches!(r, Err(RuntimeError::DeadlineExceeded)), "{r:?}");
    assert!(began.elapsed() >= secs(6), "returned during the write");
    assert_eq!(orb.pauses(), 1);
    host.assert_runs_on(&mut orb).await;

    let r = host.sleep(&orb, Sleep::OrRunOn, secs(4)).await;
    let why = r.unwrap_err().to_string();
    assert!(why.contains("would come too late"), "{why}");
    assert_eq!(orb.pauses(), 1);
    host.assert_runs_on(&mut orb).await;
}

/// The write of an orb that is to be moved hangs. Amp pauses another one meanwhile, which
/// would lose its processes if it had to wait for that.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_hangs_keeps_no_other_orb_waiting() {
    let _one = ONE_AT_A_TIME.lock().await;
    let host = Host::new();
    let mut moved = host.runs(7, "1", secs(14));
    let mut other = host.runs(8, "1", Duration::ZERO);
    let began = Instant::now();
    let pause = |after: u64, work: u64| {
        let (host, other) = (&host, &other);
        async move {
            tokio::time::sleep(secs(after)).await;
            (
                host.sleep(other, Sleep::Write, secs(work)).await,
                began.elapsed(),
            )
        }
    };
    // As both have the same time in all, and it begins a second later.
    let (hung, (paused, at)) =
        tokio::join!(host.sleep(&moved, Sleep::OrRunOn, secs(8)), pause(1, 6));
    paused.unwrap();
    assert!(at < secs(7), "{at:?}");
    assert!(
        matches!(hung, Err(RuntimeError::DeadlineExceeded)),
        "{hung:?}"
    );
    assert!(began.elapsed() >= secs(14));
    host.assert_runs_on(&mut moved).await;
    assert!(other.process.wait().is_ok());
    let seen = host.rt.inspect(other.def.id).await.unwrap();
    let checkpoint = Some(SleepCheckpointRef { generation: 3 });
    assert_eq!(seen, RuntimeObservation::Stopped { checkpoint });
}

/// Another orb's memory is written first, and leaves too little time: the orb does not even
/// stand still.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_would_come_too_late_is_not_begun() {
    let _one = ONE_AT_A_TIME.lock().await;
    let host = Host::new();
    let mut orb = host.runs(7, "1", Duration::ZERO);
    let other = SAVES.acquire().await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(2300)).await;
        drop(other);
    });
    let r = host.sleep(&orb, Sleep::OrRunOn, secs(3)).await;
    // The second on a machine so busy that nothing is left of the time.
    let late = |m: &str| m.contains("would come too late");
    assert!(
        matches!(&r, Err(RuntimeError::CheckpointFailed(m)) if late(m))
            || matches!(r, Err(RuntimeError::DeadlineExceeded)),
        "{r:?}"
    );
    assert_eq!(orb.pauses(), 0);
    host.assert_runs_on(&mut orb).await;
    let r = host.sleep(&orb, Sleep::OrRunOn, secs(30)).await;
    r.unwrap();
}

/// The agent was given another Firecracker while the orb ran: it could not restore what this
/// VM saves.
#[tokio::test(flavor = "multi_thread")]
async fn memory_that_its_host_could_not_restore_is_not_saved_for_a_move() {
    let _one = ONE_AT_A_TIME.lock().await;
    let host = Host::new();
    let mut orb = host.runs(7, "0", Duration::ZERO);
    let r = host.sleep(&orb, Sleep::OrRunOn, secs(30)).await;
    let why = r.unwrap_err().to_string();
    assert!(why.contains("could not restore its memory"), "{why}");
    assert_eq!(orb.pauses(), 0);
    host.assert_runs_on(&mut orb).await;
}

/// The agent stops, and has others to save first.
#[tokio::test(flavor = "multi_thread")]
async fn an_orb_stands_still_for_its_turn_once_its_files_are_synced() {
    let _one = ONE_AT_A_TIME.lock().await;
    let host = Host::new();
    let saved = host.runs(7, "1", Duration::ZERO);
    let mut late = host.runs(8, "1", Duration::ZERO);
    let mut deaf = host.runs(9, "1", Duration::ZERO);
    deaf.vm.lock().unwrap().deaf = true;
    for orb in [&saved, &late] {
        host.rt
            .stand_still(orb.def.id, &within(secs(30)))
            .await
            .unwrap();
        let vm = orb.vm.lock().unwrap();
        assert!(vm.synced && vm.paused);
    }
    // It may still be at it: it needs its vCPUs for that.
    let r = host.rt.stand_still(deaf.def.id, &within(secs(1))).await;
    assert!(r.is_err(), "{r:?}");
    assert_eq!(deaf.pauses(), 0);
    host.assert_runs_on(&mut deaf).await;

    // Its turn comes.
    host.sleep(&saved, Sleep::Write, secs(30)).await.unwrap();
    let seen = host.rt.inspect(saved.def.id).await.unwrap();
    let checkpoint = Some(SleepCheckpointRef { generation: 3 });
    assert_eq!(seen, RuntimeObservation::Stopped { checkpoint });
    // It does not, and the VMM ends with the agent: the files are there to boot from.
    assert!(late.vm.lock().unwrap().paused);
    late.process.kill().unwrap();
    late.process.wait().unwrap();
    let seen = host.rt.inspect(late.def.id).await.unwrap();
    assert_eq!(seen, RuntimeObservation::Stopped { checkpoint: None });
}

/// The agent has no time left, and Firecracker still writes: nothing waits for that or ends the
/// VMM. If it outlives the agent, the orb runs on with the next one.
#[tokio::test(flavor = "multi_thread")]
async fn an_orb_that_a_stopping_agent_cannot_save_is_left_alone() {
    let _one = ONE_AT_A_TIME.lock().await;
    let host = Host::new();
    let mut orb = host.runs(7, "1", secs(4));
    let began = Instant::now();
    let r = host.sleep(&orb, Sleep::OrStandStill, secs(1)).await;
    assert!(matches!(r, Err(RuntimeError::DeadlineExceeded)), "{r:?}");
    assert!(began.elapsed() < secs(3), "it waited for the write");
    assert!(orb.process.try_wait().unwrap().is_none(), "the VMM lives");
    assert!(orb.vm.lock().unwrap().paused);
    let seen = host.rt.inspect(orb.def.id).await.unwrap();
    assert_eq!(seen, RuntimeObservation::Running);
    host.assert_runs_on(&mut orb).await;
}
