//! Coordinator configuration (`orbd coordinator`, default `/etc/orbd/orbd.yaml`).
//!
//! It describes what orbs need; orbd picks where they run:
//!
//! ```yaml
//! config_version: v2
//! public_url: https://coordinator.example:7443
//! provider: { token_file: /etc/orbd/tokens/provider }
//! orb_types:                      # named as orb types in Amp; the first is the default
//!   - { id: 2vcpu-4gb, vcpus: 2, memory_mib: 4096, disk_gib: 40 }
//!   - { id: kvm-4vcpu-8gb, vcpus: 4, memory_mib: 8192, disk_gib: 40, kvm: true }
//!   - id: untrusted-4vcpu-8gb       # restricted egress: only what `egress` lists
//!     vcpus: 4
//!     memory_mib: 8192
//!     disk_gib: 40
//!     egress: { domains: [ampcode.com, "*.ampcode.com"], allow: ["tcp:140.82.112.0/20:22"] }
//! ```
//!
//! The coordinator serves one Amp endpoint, one agent fleet and optionally Boat (`boat:`).
//! Each orb type is an [`Offering`] for each place its orbs can run in, see
//! [`CoordinatorConfig::offerings`].

use super::{ConfigError, load_yaml};
use crate::model::{
    AmpEndpointId, Arch, BackendId, BackendProfileId, CapabilityRequirements,
    CheckpointFailurePolicy, ExecutionTarget, GIB, MIB, NestedKvmRequirement, Offering, OfferingId,
    PausePolicy, PoolId, Resources, RuntimeKind, SnapshotRequirement, SpecTemplate,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Id of the single Amp endpoint (orb identity is scoped by it).
pub const AMP_ENDPOINT: &str = "amp";
/// Id of the single agent-fleet backend (recorded in every orb's location).
pub const FLEET_BACKEND: &str = "fleet";
/// Id of the Boat backend (recorded in the location of every Boat orb).
pub const BOAT_BACKEND: &str = "boat";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorConfig {
    pub config_version: ConfigVersion,
    /// URL agents dial, e.g. `https://coordinator.example:7443`. Join tokens carry it, and
    /// its host is the name on the coordinator's certificate.
    pub public_url: String,
    /// Other URLs that reach the same listener, for agents that cannot dial `public_url`
    /// (e.g. a Tailscale or VPN address). Their hosts are also named on the certificate.
    /// `orbd join-token --url` puts one in a token; `ORBD_COORDINATOR_URL` moves an
    /// enrolled agent to one without enrolling again.
    #[serde(default)]
    pub extra_urls: Vec<String>,
    /// AgentControl listener (TLS).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Database, keys, CA and the local dispatch/admin sockets.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_amp_url")]
    pub amp_url: String,
    /// An Amp personal access token with the scope `amp.api:threads.meta:read`. With it,
    /// orbd asks Amp which sleeping orbs' threads are archived and shows them in `orbd
    /// orb list` and `orbd status`; it deletes none for it.
    pub amp_api_token_file: Option<PathBuf>,
    /// Prometheus listener, e.g. `127.0.0.1:9464`. Disabled when absent.
    pub metrics_listen: Option<SocketAddr>,
    /// Heartbeat interval sent to agents in `Welcome`.
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    /// Executable the generated `orbd-dispatch` wrapper runs as `<exe> dispatch`.
    /// Defaults to the running orbd binary; set it to a stable path (e.g.
    /// `/usr/local/bin/orbd`) if the binary is replaced in place on upgrade.
    pub dispatch_exe: Option<PathBuf>,
    /// Amp CLI used for `amp orb provider` children.
    #[serde(default = "default_amp_cli")]
    pub amp_cli: PathBuf,
    /// How often to run `amp update` for `amp_cli` (seconds; 0 disables). Providers are
    /// restarted onto a new version between jobs. The CLI never self-updates.
    #[serde(default = "default_amp_cli_update_interval")]
    pub amp_cli_update_interval_secs: u64,
    /// Disk held free on its host for each running orb to grow into (capped at the
    /// orb's disk size), on top of its next memory checkpoint. Sleeping orbs hold none.
    #[serde(default = "default_running_orb_disk_headroom_gib")]
    pub running_orb_disk_headroom_gib: u64,
    /// Orbs asleep longer than this many days are deleted (0 never deletes). Amp sends
    /// no delete when a thread is archived, only a pause, so this is what frees the
    /// disks of abandoned orbs. An orb woken after it was deleted starts fresh from the
    /// image: its files and processes are gone and Amp runs setup again.
    #[serde(default = "default_idle_orb_ttl_days")]
    pub idle_orb_ttl_days: u64,
    /// Boat (boat.dev) sandboxes: a last place for new orbs of the orb types of its pool that
    /// Boat can run.
    pub boat: Option<BoatConfig>,
    /// Backups of the agents' orbs in an S3-compatible store.
    pub backup: Option<BackupConfig>,
    /// Commands that start and stop the agents' hosts.
    pub wake: Option<WakeConfig>,
    /// What there is to say of pools, by name.
    #[serde(default)]
    pub pools: BTreeMap<PoolId, PoolConfig>,
    /// The Amp orb provider serving every orb type. Without it the coordinator takes no jobs
    /// from Amp, as while a lost one is set up anew.
    pub provider: Option<ProviderConfig>,
    /// What threads can ask for, named as orb types in Amp; the first is used when a spawn
    /// has none.
    pub orb_types: Vec<OrbTypeConfig>,
}

/// One of `pools:`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    /// Orbs of the orb types of this pool, new ones and those that wake from the store, go to
    /// the agents of that one when none of this pool can take them.
    pub overflow: PoolId,
}

/// `backup:`: where orbs at rest are backed up to (see `backend::fleet::backup`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    /// The store as the coordinator and every agent's host reach it, e.g.
    /// `https://s3.example:443`: agents send to it themselves.
    pub endpoint: String,
    /// An existing bucket that nothing else uses.
    pub bucket: String,
    #[serde(default = "default_region")]
    pub region: String,
    /// They need to read, write, list and delete. Agents never get them.
    pub access_key_id: String,
    pub secret_access_key_file: PathBuf,
    /// The key everything is encrypted with; made at the first start with an empty bucket.
    /// Default `backup.key` in `state_dir`.
    pub key_file: Option<PathBuf>,
    /// PEM: the authorities that sign the certificate of an `https` store, and no others.
    /// Agents get it from the coordinator. Default: those each host trusts.
    pub ca_file: Option<PathBuf>,
    /// How long an orb has been at rest before it is backed up. Sooner if anything needs it in the
    /// store: a move, a drain, a start that its host has no room for, or a disk that is nearly
    /// full; and after two minutes at most if it stopped instead of falling asleep. Until then a
    /// host that is lost takes with it what the orb did since its last backup. 0: at once.
    ///
    /// Each backup reads all that the orb has on its disk, however little has changed.
    #[serde(default = "default_backup_after")]
    pub after_secs: u64,
    /// An orb whose last whole backup is older than this is backed up after two minutes at rest
    /// instead of `after_secs`, as one that is always woken before that would never be. Until twice
    /// this time only once its sleep is on disk, if its agent holds that in RAM. 0: no such limit.
    #[serde(default = "default_backup_every")]
    pub at_least_every_secs: u64,
    /// How long a host keeps its copy of an orb that is in the store: a wake there then fetches
    /// nothing. It goes earlier if its room is needed, and never before the store has shown that
    /// it has all of the orb. 0: as soon as the orb is stored.
    #[serde(default = "default_keep_copy")]
    pub keep_copy_secs: u64,
    /// `orbd status` warns when the store holds more: it cannot say how much room it has left.
    /// Default 0: it does not.
    #[serde(default)]
    pub warn_gib: u64,
}

impl BackupConfig {
    /// A day or more is never too short: that is the default, beside any `after_secs`.
    fn check_times(&self) -> Result<(), ConfigError> {
        let (every, after) = (self.at_least_every_secs, self.after_secs);
        if every > 0 && every < after.min(default_backup_every()) {
            return Err(ConfigError::Invalid(format!(
                "backup.at_least_every_secs ({every}) is shorter than backup.after_secs ({after}), \
                 which would then hardly count: make it longer, or 0 for no limit"
            )));
        }
        Ok(())
    }
}

fn default_region() -> String {
    "us-east-1".into()
}

fn default_backup_after() -> u64 {
    3600
}

fn default_backup_every() -> u64 {
    86400
}

fn default_keep_copy() -> u64 {
    3600
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigVersion {
    V2,
}

/// `provider:`: one Amp orb provider with orb types.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// `AMP_ORB_PROVIDER_TOKEN` of the provider.
    pub token_file: PathBuf,
    /// Tokens of providers being retired. They are still served so their threads keep
    /// their orbs; a spawn of a new orb from one gets the default orb type. Drop them
    /// once those threads are gone.
    #[serde(default)]
    pub retired_token_files: Vec<PathBuf>,
}

/// One orb type: what an orb gets, not where it runs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrbTypeConfig {
    pub id: OfferingId,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    /// `/dev/kvm` in the orb: runs only in QEMU on the agents.
    #[serde(default)]
    pub kvm: bool,
    /// CPU architectures a new orb may get, in order: `amd64` (the default), `arm64`,
    /// or a list such as `[amd64, arm64]`. An orb keeps the one it was placed with for
    /// life. arm64 orbs run on arm64 agents (Apple Silicon Macs) in QEMU, without kvm;
    /// Amp's amp-orb image becomes amp-orb-arm64 there.
    #[serde(default = "default_archs", deserialize_with = "one_or_many")]
    pub arch: Vec<Arch>,
    /// Restricted egress: the orb reaches only names matching `domains` (resolved by its
    /// agent's DNS proxy) on `ports` (default `[tcp:443]`), the destinations `allow`
    /// names (private ones only where the agent's own `ORBD_EGRESS_ALLOW` allows them
    /// too), and nothing else. Runs only on agents that enforce it (Linux VM runtimes),
    /// never on Boat. See [`crate::model::egress`].
    #[serde(default)]
    pub egress: Option<crate::model::EgressPolicy>,
    /// New orbs of this type go only to agents of this pool (`ORBD_POOL`), then to those of the
    /// pool that it overflows into (`pools`), and last to Boat if it is in it (`boat.pool`). Without it they go to the pool `default`, in which agents and
    /// Boat are that name none.
    #[serde(default)]
    pub pool: Option<PoolId>,
    /// For tests: its orbs run in the agents' `fake` runtime.
    #[serde(default)]
    pub fake: bool,
}

fn default_archs() -> Vec<Arch> {
    vec![Arch::Amd64]
}

/// `arch: arm64` or `arch: [amd64, arm64]`.
fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Arch>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(Arch),
        Many(Vec<Arch>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(a) => vec![a],
        OneOrMany::Many(v) => v,
    })
}

/// `boat:`: runs orbs as Boat sandboxes, driven by the coordinator over Boat's API.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoatConfig {
    /// File holding the Boat API key (`boat_...`).
    pub api_key_file: PathBuf,
    /// Boat is the last place for new orbs of the orb types of this pool, after its agents;
    /// the pool `default` without it.
    #[serde(default)]
    pub pool: PoolId,
    /// What running Boat orbs may hold together (sleeping ones hold nothing): the
    /// spending cap. Keep it within the plan's "sandboxes at once".
    pub capacity: BoatCapacity,
    /// Boat stops a sandbox this long after it was created or resumed, busy or not, in case
    /// Amp never pauses it (0 never stops it). The free trial needs 1 to 7200.
    #[serde(default = "default_boat_auto_stop")]
    pub auto_stop_secs: u64,
    #[serde(default = "default_boat_api_url")]
    pub api_url: String,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoatCapacity {
    pub vcpus: u32,
    pub memory_mib: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeConfig {
    /// Argv, no shell. Run when a spawn finds no agent; the spawn waits for one.
    pub command: Vec<String>,
    /// At most 200, to fit Amp's job budget.
    #[serde(default = "default_wake_timeout")]
    pub timeout_secs: u64,
    /// Sleeping orbs do not count as activity.
    pub sleep_command: Option<Vec<String>>,
    #[serde(default)]
    pub sleep_after_idle_secs: u64,
    /// Either command is killed after this long.
    #[serde(default = "default_hook_timeout")]
    pub hook_timeout_secs: u64,
}

fn default_hook_timeout() -> u64 {
    120
}

fn default_wake_timeout() -> u64 {
    180
}

/// Longest `wake.timeout_secs`: Amp's job budget, less time to start the orb.
pub const MAX_WAKE_TIMEOUT_SECS: u64 = 200;

fn default_boat_auto_stop() -> u64 {
    24 * 60 * 60
}

fn default_boat_api_url() -> String {
    "https://boat.dev/api/v1".into()
}

fn default_running_orb_disk_headroom_gib() -> u64 {
    10
}

fn default_idle_orb_ttl_days() -> u64 {
    30
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 7443))
}

pub(crate) fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/orbd")
}

fn default_amp_url() -> String {
    "https://ampcode.com".into()
}

fn default_heartbeat_ms() -> u64 {
    5_000
}

fn default_amp_cli_update_interval() -> u64 {
    6 * 60 * 60
}

fn default_amp_cli() -> PathBuf {
    PathBuf::from("amp")
}

fn check_pool(pool: &PoolId, of: &str) -> Result<(), ConfigError> {
    let bad = |e: &str| ConfigError::Invalid(format!("{of}: {e}"));
    if pool.as_str().is_empty() {
        return Err(bad("pool is empty"));
    }
    PoolId::parse(pool.as_str()).map_err(|e| bad(&e))?;
    Ok(())
}

/// None for the default pool, however it is named.
fn named(pool: &Option<PoolId>) -> Option<&PoolId> {
    pool.as_ref().filter(|p| !p.is_default())
}

impl OrbTypeConfig {
    fn check(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(format!("orb type {}: {m}", self.id)));
        if self.vcpus == 0 || self.memory_mib == 0 || self.disk_gib == 0 {
            return bad("vcpus, memory_mib and disk_gib must be non-zero");
        }
        if let Some(Err(e)) = self.egress.as_ref().map(|p| p.check_config()) {
            return bad(&e);
        }
        let mut archs = HashSet::new();
        if self.arch.is_empty() || !self.arch.iter().all(|a| archs.insert(a)) {
            return bad("arch lists amd64 and arm64, each at most once");
        }
        if self.kvm && archs.contains(&Arch::Arm64) {
            return bad("kvm orbs are amd64 only (Apple Silicon does not nest)");
        }
        match &self.pool {
            Some(p) => check_pool(p, &format!("orb type {}", self.id)),
            None => Ok(()),
        }
    }

    fn pool(&self) -> PoolId {
        self.pool.clone().unwrap_or_default()
    }

    /// See [`CoordinatorConfig::places`].
    fn places(
        &self,
        overflow: Option<&PoolId>,
        boat: Option<&BoatConfig>,
    ) -> Result<Vec<Offering>, ConfigError> {
        let pool = self.pool();
        let too_big = || ConfigError::Invalid(format!("orb type {}: its size overflows", self.id));
        let resources = Resources {
            vcpus: self.vcpus,
            memory_bytes: self.memory_mib.checked_mul(MIB).ok_or_else(too_big)?,
            disk_bytes: self.disk_gib.checked_mul(GIB).ok_or_else(too_big)?,
        };
        let requirements = |arch| CapabilityRequirements {
            release_compute_when_paused: true,
            nested_kvm: match self.kvm {
                true => NestedKvmRequirement::GuestDevice,
                false => NestedKvmRequirement::NotRequired,
            },
            project_snapshots: SnapshotRequirement::NotRequired,
            arch,
            egress: self.egress.clone(),
        };
        let place = |backend, name: &str, target, arch, pause_policy| {
            (
                name.to_owned(),
                Offering {
                    id: self.id.clone(),
                    amp_endpoint: AmpEndpointId::new(AMP_ENDPOINT),
                    backend_id: BackendId::new(backend),
                    spill_to: vec![],
                    pool: pool.clone(),
                    overflow: overflow.cloned(),
                    spec: SpecTemplate {
                        target,
                        resources,
                        requirements: requirements(arch),
                        pause_policy,
                    },
                },
            )
        };
        let on_agents = self.arch.iter().map(|&arch| {
            // Hypervisor.framework does not nest, and Firecracker gives no /dev/kvm.
            let (runtime, name) = match arch {
                _ if self.fake => (RuntimeKind::Fake, "fake"),
                Arch::Amd64 if !self.kvm => (RuntimeKind::Firecracker, "firecracker"),
                _ => (RuntimeKind::Qemu, "qemu"),
            };
            let name = match arch {
                Arch::Arm64 => arch.as_str(),
                Arch::Amd64 => name,
            };
            let keeps_memory = PausePolicy::MemoryPreserving {
                on_failure: CheckpointFailurePolicy::ColdStop,
            };
            let target = ExecutionTarget::Fleet { runtime };
            place(FLEET_BACKEND, name, target, arch, keeps_memory)
        });
        let mut places: Vec<_> = on_agents.collect();
        if let Some(to) = overflow {
            let there = places.clone().into_iter().map(|(name, o)| {
                let pool = to.clone();
                (format!("{to}/{name}"), Offering { pool, ..o })
            });
            places.extend(there);
        }
        if boat.is_some_and(|b| b.pool == pool)
            && self.arch.contains(&Arch::Amd64)
            && let Some(size) = crate::backend::boat::size_for(
                &requirements(Arch::Amd64),
                self.vcpus,
                self.memory_mib,
            )
        {
            let target = ExecutionTarget::Provider {
                profile: BackendProfileId::new(size.name),
            };
            places.push(place(
                BOAT_BACKEND,
                "boat",
                target,
                Arch::Amd64,
                PausePolicy::DiskOnly,
            ));
        }
        for (name, o) in places.iter_mut().skip(1) {
            o.id = OfferingId::new(format!("{}@{name}", self.id));
        }
        let mut places: Vec<_> = places.into_iter().map(|(_, o)| o).collect();
        places[0].spill_to = places[1..].iter().map(|o| o.id.clone()).collect();
        Ok(places)
    }
}

/// Whether what is sent to `url` cannot be read on the way: https, or this host.
fn private_url(url: &str) -> bool {
    let Ok(uri) = url.parse::<tonic::transport::Uri>() else {
        return false;
    };
    let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
    let loopback = host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    uri.scheme_str() == Some("https") || host == "localhost" || loopback
}

impl CoordinatorConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let cfg: Self = load_yaml(path).map_err(|e| {
            let m = e.to_string();
            let gone = ["upload_mbit", "download_mbit"];
            match gone
                .iter()
                .any(|k| m.contains(&format!("unknown field `{k}`")))
            {
                true => ConfigError::Invalid(format!(
                    "{m}. `backup.upload_mbit` and `backup.download_mbit` are gone, also as 0: \
                     remove them. Each agent has its own limit now, ORBD_STORE_UPLOAD_MBIT and \
                     ORBD_STORE_DOWNLOAD_MBIT; without one there is none"
                )),
                false => e,
            }
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Where new orbs of type `t` go, in order: the agents of its pool, for each of its `arch`,
    /// those of the pool that this overflows into, then Boat, if that is in its pool and can run
    /// it. The first has the type's id, and the others spill from it: `<id>@arm64`,
    /// `<id>@desktop/arm64`, `<id>@boat`.
    pub fn places(&self, t: &OrbTypeConfig) -> Result<Vec<Offering>, ConfigError> {
        let overflow = self.pools.get(&t.pool()).map(|p| &p.overflow);
        t.places(overflow, self.boat.as_ref())
    }

    fn check_pools(&self) -> Result<(), ConfigError> {
        for (name, PoolConfig { overflow: to }) in &self.pools {
            check_pool(name, "pools")?;
            check_pool(to, &format!("pools: overflow of {name}"))?;
            // Itself included.
            if self.pools.contains_key(to) {
                return Err(ConfigError::Invalid(format!(
                    "pools: {name} cannot overflow into {to}, which overflows too: orbs go one \
                     step only"
                )));
            }
        }
        Ok(())
    }

    /// The places of every orb type. An orb records the type it was created as, wherever it
    /// was placed.
    pub fn offerings(&self) -> Result<Vec<Offering>, ConfigError> {
        let mut all = Vec::new();
        for t in &self.orb_types {
            all.extend(self.places(t)?);
        }
        Ok(all)
    }

    /// The names, in logs and metrics, and token files of the provider and the retired ones.
    /// Each serves every orb type.
    pub fn providers(&self) -> Vec<(String, &Path)> {
        let Some(p) = &self.provider else {
            return vec![];
        };
        let retired = p.retired_token_files.iter().zip(1..);
        std::iter::once(("provider".into(), p.token_file.as_path()))
            .chain(retired.map(|(f, i)| (format!("retired-{i}"), f.as_path())))
            .collect()
    }

    /// Every URL agents may dial: `public_url` first, then `extra_urls` (duplicates dropped).
    pub fn agent_urls(&self) -> Vec<String> {
        let mut urls = vec![self.public_url.clone()];
        for u in &self.extra_urls {
            if !urls.contains(u) {
                urls.push(u.clone());
            }
        }
        urls
    }

    /// Structural validation. Capability validation against the backend happens when
    /// it is constructed (see `coordinator`).
    pub fn validate(&self) -> Result<(), ConfigError> {
        let inv = |m: String| Err(ConfigError::Invalid(m));
        crate::pki::url_host(&self.public_url)
            .map_err(|e| ConfigError::Invalid(format!("public_url: {e}")))?;
        for u in &self.extra_urls {
            crate::pki::url_host(u)
                .map_err(|e| ConfigError::Invalid(format!("extra_urls: {e}")))?;
        }
        if self.amp_api_token_file.is_some() && !private_url(&self.amp_url) {
            return inv(format!(
                "amp_api_token_file: amp_url {} would send the token unencrypted; use https",
                self.amp_url
            ));
        }
        if self.heartbeat_interval_ms == 0 {
            return inv("heartbeat_interval_ms must be > 0".into());
        }
        if self.orb_types.is_empty() {
            return inv("orb_types is empty".into());
        }
        let mut ids = HashSet::new();
        for t in &self.orb_types {
            t.check()?;
            for o in self.places(t)? {
                if let Some(twice) = ids.replace(o.id) {
                    return inv(format!("orb type {twice} is there twice"));
                }
            }
        }
        self.check_pools()?;
        if let Some(b) = &self.backup {
            b.check_times()?;
        }
        if let Some(b) = &self.boat {
            check_pool(&b.pool, "boat")?;
            if b.capacity.vcpus == 0 || b.capacity.memory_mib == 0 {
                return inv("boat.capacity must be non-zero".into());
            }
        }
        if let Some(w) = &self.wake {
            let typed = self.orb_types.iter().find(|t| named(&t.pool).is_some());
            let has = typed.map(|t| format!("{} has one", t.id));
            let there = (!self.pools.is_empty()).then(|| "`pools`".to_owned());
            if let Some(what) = has.or(there) {
                return inv(format!(
                    "wake cannot be used with pools ({what}): its command is for all agents, \
                     whatever pool a new orb needs"
                ));
            }
            if w.command.is_empty() {
                return inv("wake.command is empty".into());
            }
            if !(1..=MAX_WAKE_TIMEOUT_SECS).contains(&w.timeout_secs) {
                return inv(format!(
                    "wake.timeout_secs must be between 1 and {MAX_WAKE_TIMEOUT_SECS}"
                ));
            }
            if !(1..=3600).contains(&w.hook_timeout_secs) {
                return inv("wake.hook_timeout_secs must be between 1 and 3600".into());
            }
            match (&w.sleep_command, w.sleep_after_idle_secs) {
                (Some(c), _) if c.is_empty() => {
                    return inv("wake.sleep_command is empty".into());
                }
                (Some(_), 0) => {
                    return inv("wake.sleep_command needs sleep_after_idle_secs".into());
                }
                (None, s) if s > 0 => {
                    return inv("wake.sleep_after_idle_secs needs sleep_command".into());
                }
                _ => {}
            }
        }
        // Amp splits one token's jobs between all the providers polling with it.
        let mut tokens = HashSet::new();
        for (_, t) in self.providers() {
            if !tokens.insert(t) {
                return inv(format!(
                    "provider token file {} is used twice; each provider needs its own token",
                    t.display()
                ));
            }
        }
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join("coordinator.sqlite")
    }

    /// Local socket for `orbd dispatch`.
    pub fn dispatch_socket(&self) -> PathBuf {
        self.state_dir.join("dispatch.sock")
    }

    /// Local socket for `orbd join-token` and `orbd agent list/remove`.
    pub fn admin_socket(&self) -> PathBuf {
        self.state_dir.join("admin.sock")
    }
}

#[cfg(test)]
mod tests {
    use super::super::from_yaml;
    use super::*;

    #[test]
    fn orbs_are_backed_up_after_an_hour_at_rest_or_as_set() {
        let yaml = "endpoint: http://192.0.2.20:8333\nbucket: b\naccess_key_id: i\n\
                    secret_access_key_file: /s\n";
        let times = |more: &str| {
            let b: BackupConfig = from_yaml(&format!("{yaml}{more}")).unwrap();
            let fine = b.check_times().map_err(|e| e.to_string());
            (b.after_secs, b.at_least_every_secs, fine)
        };
        let ok = |after, every| (after, every, Ok(()));
        assert_eq!(times(""), ok(3600, 86400));
        assert_eq!(times("after_secs: 0\n"), ok(0, 86400));
        assert_eq!(times("at_least_every_secs: 0\n"), ok(3600, 0));
        assert_eq!(times("at_least_every_secs: 3600\n"), ok(3600, 3600));
        // Who waits longer than a day need not know of the other.
        assert_eq!(times("after_secs: 200000\n"), ok(200_000, 86400));
        let (.., e) = times("at_least_every_secs: 24\n");
        let e = e.unwrap_err();
        assert!(
            e.contains("backup.at_least_every_secs (24) is shorter"),
            "{e}"
        );
    }

    #[test]
    fn a_token_is_only_sent_encrypted_or_to_this_host() {
        for url in [
            "https://ampcode.com",
            "http://127.0.0.1:80",
            "http://[::1]:80",
            "http://localhost",
        ] {
            assert!(private_url(url), "{url}");
        }
        for url in [
            "http://ampcode.com",
            "http://127.0.0.1.example",
            "ampcode.com",
            "",
        ] {
            assert!(!private_url(url), "{url}");
        }
    }

    #[test]
    fn extra_urls_are_checked_and_follow_public_url() {
        let load = |extra: &str| {
            let yaml = format!(
                "config_version: v2\npublic_url: https://c.example:7443\n{extra}\
                 provider: {{ token_file: /t/p }}\n\
                 orb_types:\n  - {{ id: a, vcpus: 2, memory_mib: 2048, disk_gib: 10 }}\n"
            );
            let c = from_yaml::<CoordinatorConfig>(&yaml).unwrap();
            c.validate().map(|()| c.agent_urls())
        };
        assert_eq!(load("").unwrap(), vec!["https://c.example:7443".to_owned()]);
        assert_eq!(
            load("extra_urls: [https://100.64.0.1:7443, https://c.example:7443]\n").unwrap(),
            vec![
                "https://c.example:7443".to_owned(),
                "https://100.64.0.1:7443".to_owned()
            ]
        );
        let err = load("extra_urls: [http://c.ts.net:7443]\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("extra_urls"), "{err}");
    }

    fn load_str(yaml: &str) -> Result<CoordinatorConfig, String> {
        let c: CoordinatorConfig = from_yaml(yaml).map_err(|e| e.to_string())?;
        c.validate().map_err(|e| e.to_string())?;
        Ok(c)
    }

    #[test]
    fn numbers_and_booleans_may_be_quoted() {
        let yaml = |days: &str, vcpus: &str, kvm: &str| {
            format!(
                "config_version: v2\npublic_url: https://c.example:7443\n\
                 idle_orb_ttl_days: {days}\n\
                 orb_types:\n  - {{ id: a, vcpus: {vcpus}, memory_mib: 2048, disk_gib: 10, kvm: {kvm} }}\n"
            )
        };
        let plain = load_str(&yaml("7", "2", "true")).unwrap();
        let quoted = load_str(&yaml("\"7\"", "'2'", "\"true\"")).unwrap();
        assert_eq!(format!("{plain:?}"), format!("{quoted:?}"));
        assert!(load_str(&yaml("7", "\"two\"", "true")).is_err());
    }

    #[test]
    fn the_limits_that_moved_to_the_agents() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("orbd.yaml");
        for gone in ["upload_mbit", "download_mbit"] {
            std::fs::write(&file, format!("backup:\n  {gone}: 0\n")).unwrap();
            let e = CoordinatorConfig::load(&file).unwrap_err().to_string();
            assert!(e.contains("ORBD_STORE_UPLOAD_MBIT"), "{e}");
        }
    }

    /// Id, runtime on the agents or Boat's size, architecture and what it spills to.
    fn places(c: &CoordinatorConfig) -> Vec<String> {
        let all = c.offerings().unwrap().into_iter().map(|o| {
            let on = match &o.spec.target {
                ExecutionTarget::Fleet { runtime } => format!("{runtime:?}"),
                ExecutionTarget::Provider { profile } => profile.to_string(),
            };
            let arch = o.spec.requirements.arch.as_str();
            let spill: Vec<_> = o.spill_to.iter().map(|s| s.as_str()).collect();
            format!("{} {on} {arch} [{}]", o.id, spill.join(" "))
        });
        all.collect()
    }

    fn requirements(c: &CoordinatorConfig, id: &str) -> CapabilityRequirements {
        let mut all = c.offerings().unwrap().into_iter();
        all.find(|o| o.id.as_str() == id).unwrap().spec.requirements
    }

    const V2: &str = "config_version: v2\npublic_url: https://c.example:7443\n\
        boat: { api_key_file: /t/boat, capacity: { vcpus: 8, memory_mib: 16384 } }\n\
        provider: { token_file: /t/p, retired_token_files: [/t/old-a, /t/old-b] }\n";

    /// Each orb type can run on the agents and then on Boat; kvm runs only in QEMU, Boat only
    /// takes its own sizes.
    #[test]
    fn orb_types_and_their_places() {
        let types = "orb_types:\n\
             \x20 - { id: small, vcpus: 2, memory_mib: 4096, disk_gib: 20 }\n\
             \x20 - { id: odd, vcpus: 1, memory_mib: 2048, disk_gib: 20 }\n\
             \x20 - { id: kvm, vcpus: 4, memory_mib: 8192, disk_gib: 30, kvm: true }\n";
        let c = load_str(&format!("{V2}{types}")).unwrap();
        assert_eq!(
            places(&c),
            [
                "small Firecracker amd64 [small@boat]",
                "small@boat small amd64 []",
                "odd Firecracker amd64 []",
                "kvm Qemu amd64 []",
            ]
        );
        let kvm = requirements(&c, "kvm").nested_kvm;
        assert_eq!(kvm, NestedKvmRequirement::GuestDevice);
        let providers = c.providers().into_iter();
        let providers: Vec<_> = providers
            .map(|(id, f)| format!("{id} {}", f.display()))
            .collect();
        let want = ["provider /t/p", "retired-1 /t/old-a", "retired-2 /t/old-b"];
        assert_eq!(providers, want);

        // Without a provider it takes no jobs.
        let line = V2.lines().find(|l| l.contains("provider:")).unwrap();
        let c = load_str(&(V2.replace(line, "") + types)).unwrap();
        assert!(c.providers().is_empty());

        // Amp splits the jobs of a token between those that poll with it.
        let twice = V2.replace("/t/old-a", "/t/p");
        let e = load_str(&format!("{twice}{types}")).unwrap_err();
        assert!(e.contains("/t/p is used twice"), "{e}");
        for twice in ["small", "small@boat"] {
            let e = load_str(&format!("{V2}{types}").replace("id: odd", &format!("id: {twice}")));
            let e = e.unwrap_err();
            assert!(
                e.contains(&format!("orb type {twice} is there twice")),
                "{e}"
            );
        }
        let e = load_str(&format!("{V2}{types}").replace("vcpus: 1", "vcpus: 0")).unwrap_err();
        assert!(
            e.contains("orb type odd: ") && e.contains("non-zero"),
            "{e}"
        );
        assert!(load_str(&format!("{V2}orb_types: []\n")).is_err());
    }

    /// `arch` lists the architectures a new orb may get, in order: arm64 in QEMU without kvm,
    /// Boat (amd64 only) after the agents. amd64 specs have no `arch` key: recorded orbs' specs
    /// must keep their digests.
    #[test]
    fn orb_type_archs() {
        let yaml = format!(
            "{V2}orb_types:\n\
             \x20 - {{ id: small, vcpus: 2, memory_mib: 4096, disk_gib: 20, arch: [amd64, arm64] }}\n\
             \x20 - {{ id: mac, vcpus: 2, memory_mib: 4096, disk_gib: 20, arch: arm64 }}\n\
             \x20 - {{ id: any, vcpus: 1, memory_mib: 4096, disk_gib: 20, arch: [arm64, amd64] }}\n"
        );
        let c = load_str(&yaml).unwrap();
        assert_eq!(
            places(&c),
            [
                "small Firecracker amd64 [small@arm64 small@boat]",
                "small@arm64 Qemu arm64 []",
                "small@boat small amd64 []",
                "mac Qemu arm64 []",
                "any Qemu arm64 [any@firecracker]",
                "any@firecracker Firecracker amd64 []",
            ]
        );
        let mac = requirements(&c, "mac").nested_kvm;
        assert_eq!(mac, NestedKvmRequirement::NotRequired);
        let json = serde_json::to_string(&requirements(&c, "small")).unwrap();
        assert!(!json.contains("arch"), "{json}");

        for bad in ["[]", "[arm64, arm64]", "x86", "arm64, kvm: true"] {
            let yaml = format!(
                "{V2}orb_types:\n  - {{ id: a, vcpus: 2, memory_mib: 4096, disk_gib: 20, arch: {bad} }}\n"
            );
            assert!(load_str(&yaml).is_err(), "{bad}");
        }
    }

    /// A pool overflows one step into another: its types get places there, before Boat;
    /// other pools and those of the other one do not.
    #[test]
    fn pools_overflow() {
        let of = |id: &str, more: &str| {
            format!("  - {{ id: {id}, vcpus: 2, memory_mib: 4096, disk_gib: 20{more} }}\n")
        };
        let load = |pools: &str| {
            let types = of("a", ", arch: [amd64, arm64]") + &of("d", ", pool: desk");
            load_str(&format!("{V2}pools: {pools}\norb_types:\n{types}"))
        };
        let c = load("{ default: { overflow: desk } }").unwrap();
        let all = c.offerings().unwrap().into_iter();
        let all: Vec<_> = all.map(|o| format!("{} {}", o.id, o.pool)).collect();
        let places = [
            "a default",
            "a@arm64 default",
            "a@desk/firecracker desk",
            "a@desk/arm64 desk",
            "a@boat default",
            "d desk",
        ];
        assert_eq!(all, places);
        for (bad, why) in [
            ("{ desk: { overflow: desk } }", "one step only"),
            (
                "{ default: { overflow: desk }, desk: { overflow: spot } }",
                "one step only",
            ),
            ("{ default: { overflow: Desk } }", "invalid pool"),
            ("{ default: { spill: desk } }", "spill"),
        ] {
            let e = load(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    /// An orb type's `pool` holds for all its places; Boat is one only for the types of its
    /// own pool. Without either, or with `default`, it is for all of them.
    #[test]
    fn orb_type_pools() {
        let small = |more: &str| {
            format!("orb_types:\n  - {{ id: a, vcpus: 2, memory_mib: 4096, disk_gib: 20{more} }}\n")
        };
        let places = |yaml: &str| -> Vec<(String, String)> {
            let c = load_str(yaml).unwrap();
            let all = c.offerings().unwrap().into_iter();
            all.map(|o| (o.id.to_string(), o.pool.to_string()))
                .collect()
        };
        let is = |id: &str, pool: &str| (id.to_owned(), pool.to_owned());
        let boat_in = |pool: &str| V2.replace("boat: {", &format!("boat: {{ pool: {pool},"));
        for own in ["", ", pool: default"] {
            for v2 in [V2, &boat_in("default")] {
                assert_eq!(
                    places(&format!("{v2}{}", small(own))),
                    [is("a", "default"), is("a@boat", "default")]
                );
            }
        }
        let spot = small(", pool: spot, arch: [amd64, arm64]");
        let on_agents = [is("a", "spot"), is("a@arm64", "spot")];
        assert_eq!(places(&format!("{V2}{spot}")), on_agents);
        assert_eq!(
            places(&format!("{}{}", boat_in("cloud"), small(""))),
            [is("a", "default")]
        );
        let all = [&on_agents[..], &[is("a@boat", "spot")]].concat();
        assert_eq!(places(&format!("{}{spot}", boat_in("spot"))), all);
        let any: Vec<_> = (0..40).map(|i| format!("p{i}")).collect();
        let types = any.iter().map(|p| {
            format!("  - {{ id: t-{p}, vcpus: 2, memory_mib: 4096, disk_gib: 20, pool: {p} }}\n")
        });
        let got = places(&format!("{V2}orb_types:\n{}", types.collect::<String>()));
        assert_eq!(got.len(), 40, "any number of pools, nowhere declared");

        for bad in ["\"\"", "Spot", "a b", "-a", "a_b", "\"a\\nb\""] {
            let e = load_str(&format!("{V2}{}", small(&format!(", pool: {bad}")))).unwrap_err();
            assert!(e.contains("orb type a") && e.contains("pool"), "{bad}: {e}");
        }
        let e = load_str(&format!("{}{}", boat_in("Spot"), small(""))).unwrap_err();
        assert!(e.contains("boat: ") && e.contains("pool"), "{e}");
    }

    /// One wake command cannot tell which pool's hosts are needed.
    #[test]
    fn wake_and_named_pools_exclude_each_other() {
        let load = |pool: &str| {
            load_str(&format!(
                "{V2}wake: {{ command: [up] }}\norb_types:\n  \
                 - {{ id: a, vcpus: 2, memory_mib: 4096, disk_gib: 20{pool} }}\n"
            ))
        };
        assert!(load("").is_ok());
        assert!(load(", pool: default").is_ok());
        let e = load(", pool: spot").unwrap_err();
        assert!(
            e.contains("wake cannot be used with pools (a has one)"),
            "{e}"
        );
    }

    /// An orb type's `egress` is validated when the file is loaded and recorded in the specs of
    /// all its places. It keeps the orb type off Boat. Without it the specs have no such key.
    #[test]
    fn orb_type_egress() {
        let yaml = format!(
            "{V2}orb_types:\n\
             \x20 - id: untrusted\n    vcpus: 2\n    memory_mib: 4096\n    disk_gib: 20\n    \
             arch: [amd64, arm64]\n    egress:\n      domains: [ampcode.com, \"*.ampcode.com\"]\n      \
             allow: [\"tcp:203.0.113.0/24:443\"]\n\
             \x20 - {{ id: open, vcpus: 2, memory_mib: 4096, disk_gib: 20 }}\n"
        );
        let c = load_str(&yaml).unwrap();
        assert_eq!(
            places(&c),
            [
                "untrusted Firecracker amd64 [untrusted@arm64]",
                "untrusted@arm64 Qemu arm64 []",
                "open Firecracker amd64 [open@boat]",
                "open@boat small amd64 []",
            ]
        );
        let req = |id: &str| requirements(&c, id);
        let policy = req("untrusted").egress.unwrap();
        assert_eq!(req("untrusted@arm64").egress.as_ref(), Some(&policy));
        let (domains, ports, allow) = policy.parts();
        assert_eq!(domains, ["ampcode.com", "*.ampcode.com"]);
        assert_eq!(ports, ["tcp:443"], "the default");
        assert_eq!(allow, ["tcp:203.0.113.0/24:443"]);
        assert_eq!(req("open").egress, None);
        let json = serde_json::to_string(&req("open")).unwrap();
        assert!(!json.contains("egress"), "{json}");

        let bad = |egress: &str, want: &str| {
            let yaml = format!(
                "{V2}orb_types:\n  - {{ id: a, vcpus: 2, memory_mib: 4096, disk_gib: 20, \
                 egress: {egress} }}\n"
            );
            let e = load_str(&yaml).expect_err(egress);
            assert!(e.contains(want), "{egress}: {e}");
        };
        bad("{ domains: [\"*\"] }", "egress.domains");
        bad("{ domains: [\"*.com\"] }", "wildcard");
        bad("{ domains: [\"*.co.uk\"] }", "anyone can have names");
        bad("{ domains: [\"*.ts.net\"] }", "orb type a: egress.domains");
        bad("{ domains: [a.com, A.com] }", "twice");
        bad("{ domains: [a.com], ports: [] }", "ports is empty");
        bad("{ domains: [a.com], ports: [\"icmp:1\"] }", "egress.ports");
        bad("{ allow: [\"tcp:169.254.169.254\"] }", "link-local");
        bad("{ domain: [a.com] }", "unknown field");
        // `egress: {}` reaches nothing but the proxy, which answers nothing.
        let yaml = format!(
            "{V2}orb_types:\n  - {{ id: a, vcpus: 2, memory_mib: 4096, disk_gib: 20, egress: {{}} }}\n"
        );
        let c = load_str(&yaml).unwrap();
        let p = c.orb_types[0].egress.as_ref().unwrap();
        assert!(p.domains.is_empty() && p.allow.is_empty());
    }
    #[test]
    fn wake_needs_a_command_and_sleep_settings_together() {
        let check = |wake: &str| {
            load_str(&format!(
                "config_version: v2\npublic_url: https://c.example:7443\n\
                 orb_types:\n  - {{ id: a, vcpus: 2, memory_mib: 2048, disk_gib: 4 }}\n\
                 wake:\n{wake}"
            ))
            .err()
        };
        assert_eq!(check("  command: [start-host]\n"), None);
        assert_eq!(
            check(
                "  command: [start-host]\n  sleep_command: [stop-host]\n  \
                 sleep_after_idle_secs: 7200\n"
            ),
            None
        );
        let err = |wake: &str, want: &str| {
            let e = check(wake).expect("refused");
            assert!(e.contains(want), "{e}");
        };
        err("  command: []\n", "wake.command is empty");
        err(
            "  command: [start-host]\n  hook_timeout_secs: 0\n",
            "hook_timeout_secs must be between 1 and 3600",
        );
        err(
            "  command: [start-host]\n  timeout_secs: 0\n",
            "between 1 and 200",
        );
        err(
            "  command: [start-host]\n  timeout_secs: 300\n",
            "between 1 and 200",
        );
        err(
            "  command: [start-host]\n  sleep_command: [stop-host]\n",
            "needs sleep_after_idle_secs",
        );
        err(
            "  command: [start-host]\n  sleep_after_idle_secs: 60\n",
            "needs sleep_command",
        );
        err(
            "  command: [start-host]\n  sleep_command: []\n  sleep_after_idle_secs: 60\n",
            "wake.sleep_command is empty",
        );
    }
}
