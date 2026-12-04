//! The display decision: the one owner of "does the booth kiosk run on this
//! DRM card" (invariant I-D of the kiosk display design).
//!
//! > The kiosk for a card runs if and only if the decision finds, after a
//! > [`DEBOUNCE`] with no change, at least one connected connector on that
//! > card. It runs with the connector signature (status and EDID hash per
//! > connector) of that decision. When the signature changes, the kiosk is
//! > restarted. Only this module decides; udev events, the device pull and
//! > systemd's `Restart=` only ask it again.
//!
//! It runs root-side (`dbnode display-decide`) in two ways:
//! - [`check`], the kiosk unit's `ExecCondition=+`, on every start of the
//!   kiosk, systemd's own restarts included: exit 0 lets the kiosk start,
//!   exit 1 skips it quietly (no failure, no restart);
//! - [`reconcile`], the oneshot `dbnode-display-reconcile@<card>.service` that
//!   udev starts on a connector hotplug: it starts, stops or restarts the kiosk
//!   with `systemctl`.
//!
//! Both write the decision to [`DECISION_FILE`] (root-owned). The agent reads
//! it, with systemd and kernel facts, for its telemetry ([`display_state`]).
//! It reads only `/sys/class/drm/<card>-*/{status,enabled,edid}` and the
//! card's driver link.

use db_wire as wire;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The kiosk unit template; an instance per DRM card (`dbnode-display@card0.service`).
pub const KIOSK_TEMPLATE: &str = "dbnode-display@.service";
/// The directory of [`DECISION_FILE`]: root-owned, 0755
/// (`tmpfiles.d/darkbloom-display.conf`), outside the kiosk's view.
pub const DECISION_DIR: &str = "/run/darkbloom/display-decision";
/// The decision file's name in [`DECISION_DIR`].
pub const DECISION_NAME: &str = "decision.json";
/// Where the decision is written: root-owned, mode 0644.
pub const DECISION_FILE: &str = "/run/darkbloom/display-decision/decision.json";
/// A connector state must hold this long, unchanged, before it is decided on.
pub const DEBOUNCE: Duration = Duration::from_secs(2);
/// The page's console line at load (cog writes it to the kiosk's stdout as
/// `CONSOLE ... [gridlive] start: page ...`).
pub const PAGE_START_MARK: &str = "[gridlive] start: page ";
/// How often [`settle`] reads again before it takes the last read (30 s).
const SETTLE_ROUNDS: usize = 15;
/// How often [`reconcile`] acts before it leaves the rest to the next event.
const RECONCILE_ROUNDS: usize = 8;
/// The least time between two kiosk starts that [`reconcile`] causes: the
/// kiosk unit's `RestartSec=`, so monitor changes start the kiosk no faster
/// than systemd's own first restart.
pub const START_HOLD: Duration = Duration::from_secs(5);
/// EDID is at most 256 blocks of 128 bytes.
const EDID_MAX: u64 = 32 * 1024;
const DECISION_MAX: u64 = 64 * 1024;
/// The prefix of a writer's own temporary file (`.decision.json.<pid>.<random>.tmp`).
const DECISION_TMP: &str = ".decision.json.";
/// How much of the kiosk's diagnostics file, from its start, is searched for
/// [`PAGE_START_MARK`]: the page prints it at load, right after cage's and
/// cog's start messages.
const PAGE_SEARCH_MAX: u64 = 16 * 1024;
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Whether `name` is a DRM card node's kernel name (`card0` .. `card999`).
pub fn card_name(name: &str) -> bool {
    name.starts_with("card") && wire::drm_node_name(name)
}

fn card_number(name: &str) -> Option<u32> {
    name.strip_prefix("card").filter(|_| card_name(name))?.parse().ok()
}

/// The display card: the amdgpu card with the lowest number under `drm`
/// (normally `/sys/class/drm`), and its device directory. The one card
/// selection, used by the decision and by the agent's telemetry.
pub fn display_card(drm: &Path) -> Option<(String, PathBuf)> {
    let mut cards: Vec<(u32, String)> = std::fs::read_dir(drm)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().and_then(|n| card_number(n).map(|k| (k, n.to_owned()))))
        .collect();
    cards.sort();
    cards.into_iter().map(|(_, name)| (drm.join(&name).join("device"), name)).find(|(dev, _)| amdgpu(dev)).map(|(dev, name)| (name, dev))
}

fn amdgpu(device: &Path) -> bool {
    std::fs::read_link(device.join("driver")).ok().is_some_and(|d| d.file_name().is_some_and(|n| n == "amdgpu"))
}

/// One connector's part of the signature.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Connector {
    /// The connector's sysfs name (`card0-HDMI-A-1`).
    pub name: String,
    /// Its `status`: `connected`, `disconnected` or `unknown` (an unreadable
    /// status is `unknown`).
    pub status: String,
    /// SHA-256 of its `edid` (hex); empty when it has none.
    pub edid_sha256: String,
}

/// The state of every connector of a card, sorted by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Signature(pub Vec<Connector>);

impl Signature {
    /// The connectors whose status is `connected` (`unknown` is not).
    pub fn connected(&self) -> Vec<String> {
        self.0.iter().filter(|c| c.status == "connected").map(|c| c.name.clone()).collect()
    }
}

fn read_word(path: &Path) -> Option<String> {
    Some(std::fs::read_to_string(path).ok()?.trim().to_owned())
}

/// Whether `name` is a connector of `card` (`<card>-<type>-<n>`), safe to
/// join to a sysfs path.
fn connector_of(card: &str, name: &str) -> bool {
    name.strip_prefix(card)
        .and_then(|r| r.strip_prefix('-'))
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && !r.starts_with('-'))
}

/// Reads the signature of `card`'s connectors under `drm` now. The
/// connectors are listed again on every read (DP MST connectors come and go).
pub fn read_signature(drm: &Path, card: &str) -> Signature {
    let Ok(entries) = std::fs::read_dir(drm) else { return Signature::default() };
    let mut connectors: Vec<Connector> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().filter(|n| connector_of(card, n)).map(str::to_owned))
        .map(|name| {
            let dir = drm.join(&name);
            let status = read_word(&dir.join("status")).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".to_owned());
            let mut edid = Vec::new();
            let _ = std::fs::File::open(dir.join("edid")).and_then(|f| f.take(EDID_MAX).read_to_end(&mut edid));
            let edid_sha256 = if edid.is_empty() { String::new() } else { hex::encode(Sha256::digest(&edid)) };
            Connector { name, status, edid_sha256 }
        })
        .collect();
    connectors.sort_by(|a, b| a.name.cmp(&b.name));
    Signature(connectors)
}

/// Time for the decision: real time, or a test's scripted time.
pub trait Clock {
    /// Waits `d`.
    fn sleep(&mut self, d: Duration);
    /// Unix milliseconds.
    fn now_ms(&self) -> i64;
}

/// The real clock.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }
}

/// Reads `card`'s signature until two reads [`DEBOUNCE`] apart agree (at
/// most [`SETTLE_ROUNDS`] times; then the last read counts).
pub fn settle(drm: &Path, card: &str, clock: &mut dyn Clock) -> Signature {
    let mut last = read_signature(drm, card);
    for _ in 0..SETTLE_ROUNDS {
        clock.sleep(DEBOUNCE);
        let now = read_signature(drm, card);
        if now == last {
            return now;
        }
        last = now;
    }
    last
}

/// The decision, as written to [`DECISION_FILE`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Decision {
    /// Version (1).
    pub v: i64,
    /// The display card (`card0`).
    pub card: String,
    /// At least one connector is connected: the kiosk may run.
    pub show: bool,
    /// The connected connectors (the kiosk's outputs).
    pub connected: Vec<String>,
    /// The signature the decision was made on.
    pub connectors: Vec<Connector>,
    /// When (unix ms).
    pub decided_ms: i64,
    /// `check` (a kiosk start) or `reconcile` (a stop after a hotplug).
    pub by: String,
}

impl Decision {
    fn new(card: &str, signature: Signature, by: &str, at_ms: i64) -> Self {
        let connected = signature.connected();
        Self {
            v: 1,
            card: card.to_owned(),
            show: !connected.is_empty(),
            connected,
            connectors: signature.0,
            decided_ms: at_ms,
            by: by.to_owned(),
        }
    }
}

/// Writes `decision` into `dir` as [`DECISION_NAME`]: a new temporary file
/// with a name of its own (`check` and `reconcile` may write at the same
/// time), mode 0644, then a rename, so a reader never sees a partial
/// decision and the last rename wins.
pub fn write_decision(dir: &Path, decision: &Decision) -> std::io::Result<()> {
    let body = serde_json::to_vec(decision).map_err(std::io::Error::other)?;
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
    let tmp = dir.join(format!("{DECISION_TMP}{}.{}.tmp", std::process::id(), hex::encode(nonce)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o644);
    }
    let written = options.open(&tmp).and_then(|mut f| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        f.write_all(&body)?;
        f.write_all(b"\n")
    });
    let renamed = written.and_then(|()| std::fs::rename(&tmp, dir.join(DECISION_NAME)));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    renamed
}

/// Reads the decision in `dir`: only a regular, root-owned file of at most
/// 64 KiB that parses; anything else is no decision. With `any_owner` the
/// owner is not checked (tests run unprivileged).
pub fn read_decision(dir: &Path, any_owner: bool) -> Option<Decision> {
    let path = dir.join(DECISION_NAME);
    let before = std::fs::symlink_metadata(&path).ok().filter(std::fs::Metadata::is_file)?;
    let file = std::fs::File::open(&path).ok()?;
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (meta.dev(), meta.ino()) != (before.dev(), before.ino()) || (!any_owner && meta.uid() != 0) {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = (before, any_owner);
    if !meta.is_file() || meta.len() > DECISION_MAX {
        return None;
    }
    let mut body = Vec::new();
    file.take(DECISION_MAX).read_to_end(&mut body).ok()?;
    serde_json::from_slice::<Decision>(&body).ok().filter(|d| d.v == 1 && card_name(&d.card))
}

/// Where the decision reads and writes: the DRM class directory, the
/// decision directory and the clock. Tests point it at a fake tree.
pub struct Env<'a> {
    /// `/sys/class/drm`.
    pub drm: &'a Path,
    /// [`DECISION_DIR`].
    pub dir: &'a Path,
    /// The clock.
    pub clock: &'a mut dyn Clock,
    /// Accept a decision file not owned by root (tests only).
    pub any_owner: bool,
}

impl std::fmt::Debug for Env<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env").field("drm", &self.drm).field("dir", &self.dir).finish_non_exhaustive()
    }
}

fn record(env: &Env<'_>, decision: &Decision) {
    if let Err(e) = write_decision(env.dir, decision) {
        eprintln!("display-decide: {}: {e}", env.dir.join(DECISION_NAME).display());
    }
}

/// The kiosk's `ExecCondition=`: whether the kiosk for `card` may start now.
/// Only the display card ([`display_card`]) with a connected connector,
/// after [`settle`], may. The decision is written for every answer on the
/// display card; another card never writes it.
pub fn check(env: &mut Env<'_>, card: &str) -> bool {
    if !card_name(card) || display_card(env.drm).is_none_or(|(c, _)| c != card) {
        return false;
    }
    let signature = settle(env.drm, card, env.clock);
    let decision = Decision::new(card, signature, "check", env.clock.now_ms());
    record(env, &decision);
    decision.show
}

/// A systemd job for the kiosk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// `systemctl start`.
    Start,
    /// `systemctl stop`.
    Stop,
    /// `systemctl restart`.
    Restart,
}

/// A unit's state, as the reconcile step reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnitState {
    /// `ActiveState` is `active`.
    pub active: bool,
    /// `SubState` (`running`, `auto-restart`, `dead`, ...).
    pub substate: String,
    /// `InactiveExitTimestamp`, unix ms: when the unit last began to start.
    pub started_ms: Option<i64>,
}

/// systemd, as the reconcile step uses it.
pub trait Units {
    /// `unit`'s state.
    fn state(&mut self, unit: &str) -> UnitState;
    /// Runs `job` on `unit` and waits for it to finish.
    fn run(&mut self, job: Job, unit: &str);
}

/// Parses `systemctl show --timestamp=unix --property=ActiveState,SubState,InactiveExitTimestamp`.
pub fn parse_unit_state(text: &str) -> UnitState {
    let mut state = UnitState::default();
    for line in text.lines() {
        match line.split_once('=') {
            Some(("ActiveState", v)) => state.active = v.trim() == "active",
            Some(("SubState", v)) => v.trim().clone_into(&mut state.substate),
            Some(("InactiveExitTimestamp", v)) => {
                state.started_ms =
                    v.trim().strip_prefix('@').and_then(|t| t.parse::<i64>().ok()).filter(|t| *t > 0).map(|t| t.saturating_mul(1000));
            }
            _ => {}
        }
    }
    state
}

/// `/usr/bin/systemctl` on the system manager.
#[derive(Debug, Default)]
pub struct Systemctl;

impl Systemctl {
    fn call(args: &[&str]) -> Option<std::process::Output> {
        std::process::Command::new(SYSTEMCTL)
            .args(args)
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .output()
            .map_err(|e| eprintln!("display-decide: {SYSTEMCTL}: {e}"))
            .ok()
    }
}

impl Units for Systemctl {
    fn state(&mut self, unit: &str) -> UnitState {
        let out = Self::call(&["show", "--timestamp=unix", "--property=ActiveState,SubState,InactiveExitTimestamp", "--", unit]);
        out.filter(|o| o.status.success()).and_then(|o| String::from_utf8(o.stdout).ok()).map(|t| parse_unit_state(&t)).unwrap_or_default()
    }
    fn run(&mut self, job: Job, unit: &str) {
        let verb = match job {
            Job::Start => "start",
            Job::Stop => "stop",
            Job::Restart => "restart",
        };
        let _ = Self::call(&[verb, "--", unit]);
    }
}

/// The kiosk unit for `card` (`dbnode-display@card0.service`), from the
/// template `template` (`dbnode-display@.service`).
pub fn kiosk_unit(template: &str, card: &str) -> Option<String> {
    let stem = template.strip_suffix("@.service")?;
    card_name(card).then(|| format!("{stem}@{card}.service"))
}

/// After a hotplug on `card`: makes the kiosk follow the connectors. With
/// the kiosk stopped and a connector connected, it starts it (the kiosk's
/// [`check`] decides, debounced). With the kiosk running, it waits for the
/// connectors to [`settle`] and compares them with the decision the kiosk
/// started on: no connector left, it records that and stops the kiosk;
/// another signature, it restarts it; the same, it does nothing. After each
/// job it looks again, so a change during a job is not lost.
///
/// It never bypasses systemd's restart backoff: while the kiosk waits to be
/// restarted (`auto-restart`), systemd owns the retry, whose condition asks
/// the decision again, so the step takes no job. And it starts or restarts
/// the kiosk no sooner than [`START_HOLD`] after the kiosk's last start.
pub fn reconcile(env: &mut Env<'_>, units: &mut dyn Units, template: &str, card: &str) {
    let Some(kiosk) = kiosk_unit(template, card) else { return };
    if display_card(env.drm).is_none_or(|(c, _)| c != card) {
        return;
    }
    for _ in 0..RECONCILE_ROUNDS {
        let state = units.state(&kiosk);
        if state.substate.starts_with("auto-restart") {
            return;
        }
        if !state.active {
            if read_signature(env.drm, card).connected().is_empty() {
                return;
            }
            hold(env, &state);
            units.run(Job::Start, &kiosk);
            continue;
        }
        let signature = settle(env.drm, card, env.clock);
        if signature.connected().is_empty() {
            record(env, &Decision::new(card, signature, "reconcile", env.clock.now_ms()));
            units.run(Job::Stop, &kiosk);
            continue;
        }
        let started = read_decision(env.dir, env.any_owner).filter(|d| d.card == card && d.show).map(|d| d.connectors);
        if started.as_ref() != Some(&signature.0) {
            hold(env, &state);
            units.run(Job::Restart, &kiosk);
            continue;
        }
        return;
    }
}

/// Waits until [`START_HOLD`] has passed since the kiosk's last start.
fn hold(env: &mut Env<'_>, state: &UnitState) {
    let Some(started) = state.started_ms else { return };
    let hold = i64::try_from(START_HOLD.as_millis()).unwrap_or(i64::MAX);
    let left = started.saturating_add(hold).saturating_sub(env.clock.now_ms());
    if left > 0 {
        env.clock.sleep(Duration::from_millis(u64::try_from(left.min(hold)).unwrap_or(0)));
    }
}

/// Whether a connector of `decision` is driven by a CRTC now (`enabled` is
/// `enabled`): the kernel fact that the decided monitor has a mode set.
pub fn decided_lit(drm: &Path, decision: &Decision) -> bool {
    decision
        .connected
        .iter()
        .filter(|n| connector_of(&decision.card, n))
        .any(|n| read_word(&drm.join(n).join("enabled")).is_some_and(|v| v == "enabled"))
}

/// Whether the kiosk's diagnostics file at `path` (emptied at each kiosk
/// start) holds the page's start line in cog's console form, a whole line
/// `CONSOLE <LEVEL> [gridlive] start: page ...`, in its first
/// [`PAGE_SEARCH_MAX`] bytes. Kiosk-written text: telemetry reports it as
/// `page_started`, marked as page-reported, and [`display_state`] never uses
/// it (ruling of 2026-12-04).
pub fn page_started(path: &Path) -> bool {
    let mut text = Vec::new();
    if std::fs::File::open(path).and_then(|f| f.take(PAGE_SEARCH_MAX).read_to_end(&mut text)).is_err() {
        return false;
    }
    text.split(|b| *b == b'\n').any(|line| {
        let Some(rest) = line.strip_prefix(b"CONSOLE ") else { return false };
        let level_end = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
        rest.get(level_end..).and_then(|r| r.strip_prefix(b" ")).is_some_and(|r| r.starts_with(PAGE_START_MARK.as_bytes()))
    })
}

/// The booth display's state from kernel, systemd and root facts only: the
/// kiosk unit's systemd state (`active`, `substate`), the root-written
/// decision, and whether a decided connector is lit (`enabled`). `showing`
/// is the unit active and the decided connector driven by a CRTC.
pub fn display_state(
    decision: Option<&Decision>,
    card: Option<&str>,
    active: bool,
    substate: Option<&str>,
    lit: bool,
) -> wire::DisplayState {
    if substate.is_some_and(|s| s.starts_with("auto-restart") || s == "failed") {
        return wire::DisplayState::Crashed;
    }
    if active && lit {
        return wire::DisplayState::Showing;
    }
    let decided = decision.is_some_and(|d| d.show && card == Some(d.card.as_str()));
    if active || decided { wire::DisplayState::Starting } else { wire::DisplayState::NoDisplay }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A fake sysfs DRM class directory and decision directory.
    struct Tree {
        root: PathBuf,
        drm: PathBuf,
        dir: PathBuf,
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Tree {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("darkbloom-display-decide-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let (drm, dir) = (root.join("drm"), root.join("display"));
            std::fs::create_dir_all(&drm).unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            Self { root, drm, dir }
        }
        fn card(&self, name: &str, driver: &str) {
            let dev = self.drm.join(name).join("device");
            std::fs::create_dir_all(&dev).unwrap();
            let drv = self.drm.join("drivers").join(driver);
            std::fs::create_dir_all(&drv).unwrap();
            let _ = std::fs::remove_file(dev.join("driver"));
            std::os::unix::fs::symlink(&drv, dev.join("driver")).unwrap();
        }
        fn remove(&self, name: &str) {
            for e in std::fs::read_dir(&self.drm).unwrap().filter_map(Result::ok) {
                let n = e.file_name().into_string().unwrap();
                if n == name || n.starts_with(&format!("{name}-")) {
                    std::fs::remove_dir_all(e.path()).unwrap();
                }
            }
        }
        fn connector(&self, name: &str, status: &str, edid: &[u8]) {
            let dir = self.drm.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("status"), format!("{status}\n")).unwrap();
            std::fs::write(dir.join("edid"), edid).unwrap();
            if !dir.join("enabled").exists() {
                std::fs::write(dir.join("enabled"), "disabled\n").unwrap();
            }
        }
        fn enabled(&self, name: &str, on: bool) {
            std::fs::write(self.drm.join(name).join("enabled"), if on { "enabled\n" } else { "disabled\n" }).unwrap();
        }
        fn decision(&self) -> Option<Decision> {
            read_decision(&self.dir, true)
        }
    }

    type Step = Box<dyn FnOnce(&Tree)>;

    /// Scripted time: each sleep applies the next scripted change to the tree.
    struct Script<'a> {
        tree: &'a Tree,
        steps: VecDeque<Step>,
        slept: Duration,
    }

    impl Clock for Script<'_> {
        fn sleep(&mut self, d: Duration) {
            self.slept += d;
            if let Some(step) = self.steps.pop_front() {
                step(self.tree);
            }
        }
        fn now_ms(&self) -> i64 {
            i64::try_from(self.slept.as_millis()).unwrap()
        }
    }

    fn script(tree: &Tree, steps: Vec<Step>) -> Script<'_> {
        Script { tree, steps: steps.into(), slept: Duration::ZERO }
    }

    /// systemd as the decision sees it: a start or restart runs the kiosk's
    /// ExecCondition ([`check`]); only a passed condition starts cage.
    #[derive(Default)]
    struct FakeSystemd {
        active: bool,
        /// `auto-restart`: a crash and systemd's backoff wait.
        restarting: bool,
        cage_starts: usize,
        jobs: Vec<Job>,
        /// When each start began (the clock's ms).
        starts_at: Vec<i64>,
    }

    impl FakeSystemd {
        fn start(&mut self, env: &mut Env<'_>, card: &str) {
            if self.active {
                return;
            }
            self.starts_at.push(env.clock.now_ms());
            if check(env, card) {
                self.active = true;
                self.cage_starts += 1;
            }
        }
    }

    /// [`Units`] over a [`FakeSystemd`], with the env its condition uses.
    struct Bound<'s, 'e, 'c> {
        sd: &'s mut FakeSystemd,
        drm: &'e Path,
        dir: &'e Path,
        clock: &'c mut dyn Clock,
        card: String,
    }

    impl Units for Bound<'_, '_, '_> {
        fn state(&mut self, unit: &str) -> UnitState {
            assert_eq!(unit, format!("dbnode-display@{}.service", self.card));
            let substate = if self.sd.restarting {
                "auto-restart"
            } else if self.sd.active {
                "running"
            } else {
                "dead"
            };
            UnitState { active: self.sd.active, substate: substate.to_owned(), started_ms: self.sd.starts_at.last().copied() }
        }
        fn run(&mut self, job: Job, unit: &str) {
            assert_eq!(unit, format!("dbnode-display@{}.service", self.card));
            self.sd.jobs.push(job);
            let card = self.card.clone();
            let mut env = Env { drm: self.drm, dir: self.dir, clock: &mut *self.clock, any_owner: true };
            match job {
                Job::Start => self.sd.start(&mut env, &card),
                Job::Stop => self.sd.active = false,
                Job::Restart => {
                    self.sd.active = false;
                    self.sd.start(&mut env, &card);
                }
            }
        }
    }

    /// Runs [`reconcile`] for `card` with `clock`. The reconcile step and the
    /// fake kiosk's condition share the clock, as they share real time.
    fn run_reconcile(tree: &Tree, sd: &mut FakeSystemd, clock: &mut dyn Clock, card: &str) {
        // Two handles on one clock: the step's env and the condition's env.
        let cell = ClockCell(std::cell::RefCell::new(clock));
        let (mut a, mut b) = (cell.handle(), cell.handle());
        let mut env = Env { drm: &tree.drm, dir: &tree.dir, clock: &mut a, any_owner: true };
        let mut units = Bound { sd, drm: &tree.drm, dir: &tree.dir, clock: &mut b, card: card.to_owned() };
        reconcile(&mut env, &mut units, KIOSK_TEMPLATE, card);
    }

    struct ClockCell<'c>(std::cell::RefCell<&'c mut dyn Clock>);

    impl<'c> ClockCell<'c> {
        fn handle(&self) -> ClockHandle<'_, 'c> {
            ClockHandle(&self.0)
        }
    }

    struct ClockHandle<'r, 'c>(&'r std::cell::RefCell<&'c mut dyn Clock>);

    impl Clock for ClockHandle<'_, '_> {
        fn sleep(&mut self, d: Duration) {
            self.0.borrow_mut().sleep(d);
        }
        fn now_ms(&self) -> i64 {
            self.0.borrow().now_ms()
        }
    }

    fn env<'a>(tree: &'a Tree, clock: &'a mut dyn Clock) -> Env<'a> {
        Env { drm: &tree.drm, dir: &tree.dir, clock, any_owner: true }
    }

    fn halo() -> Tree {
        let tree = Tree::new();
        tree.card("card0", "amdgpu");
        tree.connector("card0-HDMI-A-1", "disconnected", b"");
        tree.connector("card0-DP-1", "disconnected", b"");
        tree.connector("card0-Writeback-1", "unknown", b"");
        tree
    }

    const EDID_A: &[u8] = b"\x00\xff\xff\xff\xff\xff\xff\x00monitor-a";
    const EDID_B: &[u8] = b"\x00\xff\xff\xff\xff\xff\xff\x00monitor-b";

    // D01, D04, D09, D13: no monitor at boot. The device pulls the kiosk;
    // the condition refuses it; hotplug events without a monitor change
    // nothing. cage never starts, so nothing crashes or loops.
    #[test]
    fn no_connector_means_zero_kiosk_starts() {
        let tree = halo();
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        assert_eq!(sd.cage_starts, 0);
        let d = tree.decision().unwrap();
        assert_eq!((d.card.as_str(), d.show, d.connected.len(), d.by.as_str()), ("card0", false, 0, "check"));
        assert_eq!(d.connectors.len(), 3, "every connector is in the signature");
        for _ in 0..5 {
            run_reconcile(&tree, &mut sd, &mut clock, "card0");
        }
        assert_eq!((sd.cage_starts, sd.jobs.len(), sd.active), (0, 0, false));
        // A crash with the monitor gone ends at the next condition: no loop.
        let mut sd = FakeSystemd { active: false, ..FakeSystemd::default() };
        sd.start(&mut env(&tree, &mut clock), "card0");
        assert_eq!(sd.cage_starts, 0);
    }

    // D12, D13: a monitor plugged in (or woken) while the box runs.
    #[test]
    fn a_connected_monitor_starts_the_kiosk() {
        let tree = halo();
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!((sd.cage_starts, sd.active), (1, true));
        assert_eq!(sd.jobs, [Job::Start]);
        let d = tree.decision().unwrap();
        assert_eq!((d.show, d.connected.clone(), d.by.as_str()), (true, vec!["card0-HDMI-A-1".to_owned()], "check"));
        // The step looked again after the start and found the signature it started on.
        assert!(clock.slept >= DEBOUNCE * 2, "{:?}", clock.slept);
        // A second event with nothing new changes nothing.
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!((sd.cage_starts, sd.jobs.len()), (1, 1));
    }

    // D15, D16 (the box goes back to no_display): the monitor unplugged.
    #[test]
    fn a_disconnect_stops_the_kiosk() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        assert!(sd.active);
        tree.connector("card0-HDMI-A-1", "disconnected", b"");
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!((sd.active, sd.cage_starts), (false, 1));
        assert_eq!(sd.jobs, [Job::Stop]);
        let d = tree.decision().unwrap();
        assert_eq!((d.show, d.by.as_str()), (false, "reconcile"));
    }

    // D18: another monitor on the same connector; the status stays
    // `connected` and only the EDID changes.
    #[test]
    fn an_edid_change_with_the_same_status_restarts_the_kiosk() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        let first = tree.decision().unwrap();
        tree.connector("card0-HDMI-A-1", "connected", EDID_B);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!(sd.jobs, [Job::Restart]);
        assert_eq!((sd.active, sd.cage_starts), (true, 2));
        let second = tree.decision().unwrap();
        assert_eq!(first.connected, second.connected);
        assert_ne!(first.connectors, second.connectors);
    }

    // D17: the monitor moved to another connector (HDMI to DP).
    #[test]
    fn a_move_to_another_connector_restarts_the_kiosk() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        tree.connector("card0-HDMI-A-1", "disconnected", b"");
        tree.connector("card0-DP-1", "connected", EDID_A);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!(sd.jobs, [Job::Restart]);
        assert_eq!(tree.decision().unwrap().connected, ["card0-DP-1"]);
    }

    // The review's "new risks" 5: an HPD flap shorter than the debounce is
    // not a restart storm.
    #[test]
    fn a_flap_shorter_than_the_debounce_restarts_nothing() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        // The event comes with the drop; the monitor is back within one debounce.
        tree.connector("card0-HDMI-A-1", "disconnected", b"");
        let mut clock = script(&tree, vec![Box::new(|t: &Tree| t.connector("card0-HDMI-A-1", "connected", EDID_A))]);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!((sd.jobs.len(), sd.cage_starts, sd.active), (0, 1, true));
        // A flap that is over before the event's first read changes nothing either.
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!(sd.jobs.len(), 0);
        // A monitor that comes and goes again within the debounce while the
        // kiosk is stopped never starts cage.
        let tree = halo();
        let mut sd = FakeSystemd::default();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut clock = script(&tree, vec![Box::new(|t: &Tree| t.connector("card0-HDMI-A-1", "disconnected", b""))]);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!((sd.cage_starts, sd.active), (0, false));
    }

    // D08: the amdgpu card is card1 (another DRM driver registered first).
    #[test]
    fn the_card_is_named_by_the_kernel() {
        let tree = Tree::new();
        tree.card("card0", "simpledrm");
        tree.connector("card0-Unknown-1", "connected", EDID_B);
        tree.card("card1", "amdgpu");
        tree.connector("card1-HDMI-A-1", "connected", EDID_A);
        tree.card("card10", "amdgpu");
        tree.connector("card10-DP-1", "connected", EDID_B);
        assert_eq!(display_card(&tree.drm).map(|(c, _)| c).as_deref(), Some("card1"));
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        assert_eq!(sd.cage_starts, 0, "another driver's card never shows the kiosk");
        assert_eq!(tree.decision(), None, "and never writes the decision");
        sd.start(&mut env(&tree, &mut clock), "card10");
        assert_eq!(sd.cage_starts, 0, "one display card: the lowest amdgpu number");
        sd.start(&mut env(&tree, &mut clock), "card1");
        assert_eq!(sd.cage_starts, 1);
        let d = tree.decision().unwrap();
        assert_eq!((d.card.as_str(), d.connected.clone()), ("card1", vec!["card1-HDMI-A-1".to_owned()]));
        assert!(d.connectors.iter().all(|c| c.name.starts_with("card1-")), "card10's connectors are not card1's");
        assert_eq!(kiosk_unit(KIOSK_TEMPLATE, "card1").as_deref(), Some("dbnode-display@card1.service"));
        run_reconcile(&tree, &mut sd, &mut clock, "card1");
        assert_eq!(sd.jobs.len(), 0);
    }

    // D05, D06: the card goes away (unbind, GPU loss) and comes back, under
    // the same or another name. systemd stops the kiosk with its device
    // (BindsTo=) and the device starts it again (SYSTEMD_WANTS); each start
    // asks the decision again.
    #[test]
    fn a_card_removed_and_added_again_gets_a_new_decision() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        assert_eq!(sd.cage_starts, 1);
        tree.remove("card0");
        sd.active = false; // BindsTo=dev-dri-card0.device
        assert!(!check(&mut env(&tree, &mut clock), "card0"));
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!(sd.jobs.len(), 0, "nothing to act on without the card");
        // Back as card1.
        tree.card("card1", "amdgpu");
        tree.connector("card1-HDMI-A-1", "connected", EDID_A);
        sd.start(&mut env(&tree, &mut clock), "card1");
        assert_eq!((sd.cage_starts, sd.active), (2, true));
        assert_eq!(tree.decision().unwrap().card, "card1");
        // Back as card0 again, with the monitor asleep (HPD low).
        tree.remove("card1");
        sd.active = false;
        tree.card("card0", "amdgpu");
        tree.connector("card0-HDMI-A-1", "disconnected", b"");
        sd.start(&mut env(&tree, &mut clock), "card0");
        assert_eq!((sd.cage_starts, sd.active), (2, false));
        assert_eq!(tree.decision().map(|d| (d.card, d.show)), Some(("card0".to_owned(), false)));
    }

    #[test]
    fn the_settled_read_waits_for_two_equal_reads() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut clock = script(
            &tree,
            vec![
                Box::new(|t: &Tree| t.connector("card0-HDMI-A-1", "connected", EDID_B)),
                Box::new(|t: &Tree| t.connector("card0-HDMI-A-1", "disconnected", b"")),
            ],
        );
        let s = settle(&tree.drm, "card0", &mut clock);
        assert_eq!(s.connected().len(), 0);
        assert_eq!(clock.slept, DEBOUNCE * 3);
        // A connector that never settles is decided on its last read.
        let mut steps: Vec<Step> = Vec::new();
        for i in 0..40 {
            steps.push(Box::new(move |t: &Tree| {
                t.connector("card0-HDMI-A-1", if i % 2 == 0 { "disconnected" } else { "connected" }, EDID_A)
            }));
        }
        let mut clock = script(&tree, steps);
        let _ = settle(&tree.drm, "card0", &mut clock);
        assert_eq!(clock.slept, DEBOUNCE * u32::try_from(SETTLE_ROUNDS).unwrap());
    }

    #[test]
    fn the_signature_reads_status_and_edid_only() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        std::fs::remove_file(tree.drm.join("card0-DP-1/status")).unwrap();
        let s = read_signature(&tree.drm, "card0");
        let names: Vec<&str> = s.0.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["card0-DP-1", "card0-HDMI-A-1", "card0-Writeback-1"]);
        assert_eq!(s.0[0].status, "unknown", "an unreadable status is unknown, not connected");
        assert_eq!(s.0[1].edid_sha256, hex::encode(Sha256::digest(EDID_A)));
        assert_eq!(s.0[2].edid_sha256, "");
        assert_eq!(s.connected(), ["card0-HDMI-A-1"]);
        // `enabled` is not part of the signature: cage setting a mode is no change.
        tree.enabled("card0-HDMI-A-1", true);
        assert_eq!(read_signature(&tree.drm, "card0"), s);
        for (card, name, ok) in [
            ("card0", "card0-HDMI-A-1", true),
            ("card0", "card0-DP-1-1", true),
            ("card0", "card00-DP-1", false),
            ("card0", "card0-", false),
            ("card0", "card0--x", false),
            ("card0", "card0-../x", false),
            ("card1", "card10-DP-1", false),
        ] {
            assert_eq!(connector_of(card, name), ok, "{card} {name}");
        }
    }

    #[test]
    fn the_decision_file_is_replaced_whole_and_read_carefully() {
        let tree = halo();
        let d = Decision::new("card0", read_signature(&tree.drm, "card0"), "check", 5);
        let target = tree.dir.join("target");
        std::fs::write(&target, b"keep").unwrap();
        // Two writers at once (check in a start job, reconcile before a stop):
        // each uses its own temporary name, one whole decision wins, and no
        // temporary file is left.
        let other = Decision { by: "reconcile".to_owned(), ..d.clone() };
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| write_decision(&tree.dir, &d).unwrap());
                s.spawn(|| write_decision(&tree.dir, &other).unwrap());
            }
        });
        let won = tree.decision().unwrap();
        assert!(won == d || won == other);
        let names: Vec<String> = std::fs::read_dir(&tree.dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(names.iter().filter(|n| n.starts_with(DECISION_TMP)).count(), 0, "{names:?}");
        write_decision(&tree.dir, &d).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(tree.decision(), Some(d.clone()));
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let meta = std::fs::metadata(tree.dir.join(DECISION_NAME)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        // Only a root-owned file counts (unless the test asks otherwise).
        assert_eq!(read_decision(&tree.dir, false).is_some(), meta.uid() == 0);
        // A link in place of the file is no decision.
        std::fs::remove_file(tree.dir.join(DECISION_NAME)).unwrap();
        std::fs::write(&target, serde_json::to_vec(&d).unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, tree.dir.join(DECISION_NAME)).unwrap();
        assert_eq!(tree.decision(), None);
        std::fs::remove_file(tree.dir.join(DECISION_NAME)).unwrap();
        for bad in [&b"{"[..], br#"{"v":2,"card":"card0"}"#, br#"{"v":1,"card":"../x"}"#] {
            std::fs::write(tree.dir.join(DECISION_NAME), bad).unwrap();
            assert_eq!(tree.decision(), None);
        }
        std::fs::write(tree.dir.join(DECISION_NAME), vec![b' '; 70 * 1024]).unwrap();
        assert_eq!(tree.decision(), None, "over the size cap");
    }

    // D35: `showing` from kernel facts, not from the unit running.
    #[test]
    fn the_state_comes_from_the_decision_systemd_and_the_kernel() {
        use wire::DisplayState::{Crashed, NoDisplay, Showing, Starting};
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let d = Decision::new("card0", read_signature(&tree.drm, "card0"), "check", 1);
        let none = Decision::new("card0", Signature::default(), "check", 1);
        let card = Some("card0");
        assert_eq!(display_state(None, None, false, None, false), NoDisplay, "no display card");
        // Also the kiosk skipped by its condition after a crash: quiet again.
        assert_eq!(display_state(Some(&none), card, false, Some("dead"), false), NoDisplay);
        assert_eq!(display_state(Some(&d), card, false, Some("condition"), false), Starting);
        assert_eq!(display_state(Some(&d), card, true, Some("running"), false), Starting, "no mode set yet");
        // Kernel and systemd facts only: the page's own report plays no part.
        assert_eq!(display_state(Some(&d), card, true, Some("running"), true), Showing);
        assert_eq!(display_state(Some(&d), card, false, Some("dead"), true), Starting, "lit by the console, kiosk not up");
        assert_eq!(display_state(None, card, true, Some("running"), false), Starting, "a running kiosk is never no_display");
        assert_eq!(display_state(Some(&d), Some("card1"), false, Some("dead"), false), NoDisplay, "another card's decision");
        for sub in ["auto-restart", "auto-restart-queued", "failed"] {
            assert_eq!(display_state(Some(&d), card, false, Some(sub), false), Crashed, "{sub}");
        }
        // The decided connector's `enabled`, not any connector's.
        assert!(!decided_lit(&tree.drm, &d));
        tree.enabled("card0-DP-1", true);
        assert!(!decided_lit(&tree.drm, &d));
        tree.enabled("card0-HDMI-A-1", true);
        assert!(decided_lit(&tree.drm, &d));
        let odd = Decision { connected: vec!["../card0-HDMI-A-1".to_owned()], ..d.clone() };
        assert!(!decided_lit(&tree.drm, &odd));
        // The page's start line in the kiosk's diagnostics file.
        let err = tree.dir.join("kiosk.err");
        assert!(!page_started(&err));
        std::fs::write(&err, "00:00:00.000 [ERROR] [../cage.c:535] Cannot create XWayland server\n").unwrap();
        assert!(!page_started(&err));
        std::fs::write(&err, "x\nCONSOLE WARN [gridlive] start: page file:///usr/share/darkbloom/display/index.html | WPE\n").unwrap();
        assert!(page_started(&err));
        // Only the whole line in cog's console form counts, not the mark inside
        // another line (a page message that echoes coordinator text).
        std::fs::write(&err, "CONSOLE WARN [gridlive] feed read failed: x [gridlive] start: page y\n").unwrap();
        assert!(!page_started(&err));
        std::fs::write(&err, "junk [gridlive] start: page y\n[gridlive] start: page z\n").unwrap();
        assert!(!page_started(&err));
        // Only near the start of the file (it is emptied at each kiosk start).
        let late = format!("{}\nCONSOLE WARN [gridlive] start: page z\n", "y".repeat(20 * 1024));
        std::fs::write(&err, late).unwrap();
        assert!(!page_started(&err));
    }

    // Security review finding 2: a hotplug never bypasses systemd's backoff.
    #[test]
    fn a_hotplug_during_the_restart_backoff_takes_no_job() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd { restarting: true, ..FakeSystemd::default() };
        let mut clock = script(&tree, vec![]);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!((sd.jobs.len(), sd.cage_starts), (0, 0), "systemd owns the retry");
        assert_eq!(clock.slept, Duration::ZERO);
    }

    #[test]
    fn monitor_changes_start_the_kiosk_no_faster_than_the_hold() {
        let tree = halo();
        tree.connector("card0-HDMI-A-1", "connected", EDID_A);
        let mut sd = FakeSystemd::default();
        let mut clock = script(&tree, vec![]);
        sd.start(&mut env(&tree, &mut clock), "card0");
        // Right after the start (2 s of debounce), the monitor is swapped.
        tree.connector("card0-HDMI-A-1", "connected", EDID_B);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!(sd.jobs, [Job::Restart]);
        let hold = i64::try_from(START_HOLD.as_millis()).unwrap();
        assert!(sd.starts_at[1] - sd.starts_at[0] >= hold, "{:?}", sd.starts_at);
        // Unplugged and plugged in again at once: the stop is immediate, the
        // next start waits for the hold.
        tree.connector("card0-HDMI-A-1", "disconnected", b"");
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        tree.connector("card0-HDMI-A-1", "connected", EDID_B);
        run_reconcile(&tree, &mut sd, &mut clock, "card0");
        assert_eq!(sd.jobs, [Job::Restart, Job::Stop, Job::Start]);
        for pair in sd.starts_at.windows(2) {
            assert!(pair[1] - pair[0] >= hold, "{:?}", sd.starts_at);
        }
    }

    #[test]
    fn unit_state_from_systemctl_show() {
        let s = parse_unit_state("ActiveState=activating\nSubState=auto-restart\nInactiveExitTimestamp=@1796403792\n");
        assert_eq!(s, UnitState { active: false, substate: "auto-restart".to_owned(), started_ms: Some(1_796_403_792_000) });
        let s = parse_unit_state("ActiveState=active\nSubState=running\nInactiveExitTimestamp=\n");
        assert_eq!((s.active, s.started_ms), (true, None));
        assert_eq!(parse_unit_state(""), UnitState::default());
    }

    #[test]
    fn kiosk_unit_names() {
        assert_eq!(kiosk_unit(KIOSK_TEMPLATE, "card0").as_deref(), Some("dbnode-display@card0.service"));
        assert_eq!(kiosk_unit("dbnode-display.service", "card0"), None);
        assert_eq!(kiosk_unit(KIOSK_TEMPLATE, "renderD128"), None);
        assert_eq!(kiosk_unit(KIOSK_TEMPLATE, "card0;x"), None);
        assert!(crate::live::valid_unit(&kiosk_unit(KIOSK_TEMPLATE, "card12").unwrap()));
    }
}
