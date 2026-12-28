//! Passes the contents of an orb being moved from its source agent (`SendOrb`) to its
//! target (`FetchOrb`), part by part, as fast as the target takes them. Nothing is
//! stored or looked into here: at most [`PARTS`] parts are in memory, and each of the
//! two calls runs on a connection of its own, away from the agents' sessions.
//!
//! A transfer exists only between [`Transfers::open`] and [`Transfers::close`], for the
//! one source and one target the core named, each of which may take its end once.

use crate::model::{AgentId, MoveId};
use futures::StreamExt;
use orbd_proto::control::v1 as pb;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::{Status, Streaming};

/// Parts (of about 1 MiB) waiting for the target.
const PARTS: usize = 4;
/// How long the source may take to say which move it sends.
const FIRST_PART: Duration = Duration::from_secs(10);

type Part = Result<pb::OrbPart, Status>;

struct Transfer {
    source: AgentId,
    target: AgentId,
    tx: Option<mpsc::Sender<Part>>,
    rx: Option<mpsc::Receiver<Part>>,
    cancel: CancellationToken,
    bytes: Arc<AtomicU64>,
    parts: Arc<AtomicU64>,
}

#[derive(Default)]
pub(super) struct Transfers(Mutex<HashMap<MoveId, Transfer>>);

/// The same answer whatever is wrong, so that it tells an agent nothing about moves
/// that are not its own.
fn not_yours() -> Status {
    Status::permission_denied("no such transfer for this agent")
}

impl Transfers {
    fn lock(&self) -> MutexGuard<'_, HashMap<MoveId, Transfer>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn open(&self, id: MoveId, source: AgentId, target: AgentId) {
        let (tx, rx) = mpsc::channel(PARTS);
        self.lock().insert(
            id,
            Transfer {
                source,
                target,
                tx: Some(tx),
                rx: Some(rx),
                cancel: CancellationToken::new(),
                bytes: Arc::default(),
                parts: Arc::default(),
            },
        );
    }

    /// Ends the transfer, cutting off whoever is still sending or fetching.
    pub fn close(&self, id: MoveId) {
        if let Some(t) = self.lock().remove(&id) {
            t.cancel.cancel();
        }
    }

    /// Bytes, and parts, passed on so far.
    pub fn progress(&self, id: MoveId) -> Option<(u64, u64)> {
        self.lock().get(&id).map(|t| {
            let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
            (get(&t.bytes), get(&t.parts))
        })
    }

    /// `agent` sends: returns once the target has taken everything, or it cannot.
    pub async fn send(
        &self,
        agent: &AgentId,
        mut from: Streaming<pb::OrbPart>,
    ) -> Result<(), Status> {
        let first = tokio::time::timeout(FIRST_PART, from.message())
            .await
            .map_err(|_| Status::deadline_exceeded("no data"))??
            .ok_or_else(|| Status::invalid_argument("no data"))?;
        let id = MoveId::parse(&first.move_id).map_err(|_| not_yours())?;
        let (tx, cancel, bytes, parts) = {
            let mut all = self.lock();
            let t = all
                .get_mut(&id)
                .filter(|t| t.source == *agent)
                .ok_or_else(not_yours)?;
            let tx = t.tx.take().ok_or_else(not_yours)?;
            (tx, t.cancel.clone(), t.bytes.clone(), t.parts.clone())
        };
        let gone = || Status::aborted("the other agent stopped taking the orb");
        let pass = async {
            let mut part = first;
            loop {
                let len = part.data.len() as u64;
                let data = pb::OrbPart {
                    move_id: String::new(),
                    data: part.data,
                };
                tx.send(Ok(data)).await.map_err(|_| gone())?;
                // An empty part says that the source reads on, through zeros.
                bytes.fetch_add(len, Ordering::Relaxed);
                parts.fetch_add(1, Ordering::Relaxed);
                part = match from.message().await {
                    Ok(Some(p)) => p,
                    Ok(None) => return Ok(()),
                    Err(e) => {
                        // Never a clean end: the target must not take it for one.
                        let cut = Status::aborted("the other agent stopped sending the orb");
                        let _ = tx.send(Err(cut)).await;
                        return Err(e);
                    }
                };
            }
        };
        tokio::select! {
            r = pass => r,
            _ = cancel.cancelled() => Err(Status::cancelled("the move was given up")),
        }
    }

    /// `agent` fetches: the parts as they come. A transfer that is closed ends early,
    /// which the target notices by the missing end of the export.
    pub fn fetch(
        &self,
        agent: &AgentId,
        move_id: &str,
    ) -> Result<impl futures::Stream<Item = Part> + Send + 'static, Status> {
        let id = MoveId::parse(move_id).map_err(|_| not_yours())?;
        let mut all = self.lock();
        let t = all
            .get_mut(&id)
            .filter(|t| t.target == *agent)
            .ok_or_else(not_yours)?;
        let rx = t.rx.take().ok_or_else(not_yours)?;
        let cancel = t.cancel.clone();
        Ok(ReceiverStream::new(rx).take_until(cancel.cancelled_owned()))
    }
}
