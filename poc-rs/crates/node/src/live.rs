//! Display support for the booth screen: GPU and monitor telemetry read
//! from amdgpu sysfs, and the coordinator's live snapshot written for the local kiosk
//! page. Display data only: nothing here changes what the agent serves.

use db_wire as wire;
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::path::Path;

/// Where DRM devices are listed.
pub const DRM_CLASS: &str = "/sys/class/drm";
/// The kiosk's display directory (created by the Node OS, never by the agent).
pub const DISPLAY_DIR: &str = "/run/darkbloom/display";
/// The display asset manifest a kiosk image carries (sorted `sha256  path`
/// lines). Its SHA-256 is reported in the attested runtime.
pub const DISPLAY_MANIFEST: &str = "/usr/share/darkbloom/display-assets.sha256";
/// The snapshot file in [`DISPLAY_DIR`].
pub const LIVE_FILE: &str = "live.json";
/// systemd's own client. As an unprivileged user it reads unit properties
/// over the system bus, which allows that to every user by default.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// How long one kiosk state query may take.
const KIOSK_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const LIVE_TMP: &str = ".live.json.tmp";

fn read_i64(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn read_word(path: &Path) -> Option<String> {
    Some(std::fs::read_to_string(path).ok()?.trim().to_owned())
}

/// The monitor state of `card`'s connectors (`<card>-<type>-<n>` under
/// `drm`): whether any has `status` `connected`, and whether any of those
/// has `enabled` `enabled` (a CRTC drives it, so a mode was set). `None`
/// when no connector status is readable.
fn read_display(drm: &Path, card: &str) -> Option<(bool, bool)> {
    let prefix = format!("{card}-");
    let (mut readable, mut connected, mut lit) = (false, false, false);
    for e in std::fs::read_dir(drm).ok()?.filter_map(Result::ok) {
        if !e.file_name().to_str().is_some_and(|n| n.len() > prefix.len() && n.starts_with(&prefix)) {
            continue;
        }
        let Some(status) = read_word(&e.path().join("status")) else { continue };
        readable = true;
        if status == "connected" {
            connected = true;
            lit |= read_word(&e.path().join("enabled")).is_some_and(|v| v == "enabled");
        }
    }
    readable.then_some((connected, lit))
}

/// Reads GPU load, memory and monitor state of the display card under `drm`
/// (normally [`DRM_CLASS`]; [`crate::display::display_card`], the card the
/// kiosk decision uses). Memory is VRAM plus GTT, as the Halo has
/// unified memory. Absent files are left out; `None` when there is no
/// amdgpu card or it exposes none of them.
pub fn read_telemetry(drm: &Path) -> Option<wire::Telemetry> {
    let (card, dev) = crate::display::display_card(drm)?;
    let sum = |a: &str, b: &str| match (read_i64(&dev.join(a)), read_i64(&dev.join(b))) {
        (None, None) => None,
        (x, y) => Some(x.unwrap_or(0).saturating_add(y.unwrap_or(0))),
    };
    let display = read_display(drm, &card);
    let t = wire::Telemetry {
        msg_type: wire::msg::TELEMETRY.to_owned(),
        gpu_busy_pct: read_i64(&dev.join("gpu_busy_percent")),
        mem_used_bytes: sum("mem_info_vram_used", "mem_info_gtt_used"),
        mem_total_bytes: sum("mem_info_vram_total", "mem_info_gtt_total"),
        display_connected: display.map(|(c, _)| c),
        display_lit: display.map(|(_, l)| l),
        ..wire::Telemetry::default()
    };
    (t.gpu_busy_pct.is_some() || t.mem_used_bytes.is_some() || t.mem_total_bytes.is_some() || display.is_some()).then_some(t)
}

/// Whether `unit` is a plain unit name with `suffix`, safe to pass to
/// systemctl. Device unit names carry systemd's `\x2d` escapes.
fn valid_unit_name(unit: &str, suffix: &str, extra: &[u8]) -> bool {
    unit.len() <= 128
        && unit.strip_suffix(suffix).is_some_and(|stem| {
            !stem.is_empty()
                && !stem.starts_with('-')
                && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@:".contains(&b) || extra.contains(&b))
        })
}

/// Whether `unit` is a plain service unit name (it is passed to systemctl).
pub fn valid_unit(unit: &str) -> bool {
    valid_unit_name(unit, ".service", b"")
}

/// The kiosk unit's state as systemd reports it (`systemctl show`): facts
/// systemd keeps, never text the kiosk writes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KioskState {
    /// `ActiveState` is `active`.
    pub active: bool,
    /// `NRestarts`.
    pub restarts: i64,
    /// `SubState` (`running`, `auto-restart`, ...).
    pub substate: Option<String>,
    /// `Result` (`success`, `exit-code`, `signal`, ...).
    pub result: Option<String>,
    /// `ExecMainCode` as a name: `exited`, `killed` or `dumped`; `None`
    /// before the main process first ended.
    pub exit_code: Option<String>,
    /// `ExecMainStatus`: the exit status or signal number, with `exit_code`.
    pub exit_status: Option<i64>,
    /// The first `.device` unit in `BindsTo` (the display node).
    pub device: Option<String>,
}

/// The kiosk properties dbnode reads.
const KIOSK_PROPERTIES: &str = "--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts,BindsTo";

/// Undoes systemd's quoting of one array word in `systemctl show` output
/// (`shell_maybe_quote`: a word with a backslash, such as the `\x2d` of a
/// device unit name, is printed in double quotes with `"`, `\`, `` ` `` and
/// `$` backslash-escaped).
fn unquote_show_word(word: &str) -> Option<String> {
    let Some(inner) = word.strip_prefix('"').and_then(|w| w.strip_suffix('"')) else {
        return Some(word.to_owned());
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' { chars.next()? } else { c });
    }
    Some(out)
}

/// The name of a `siginfo` `si_code` for a child (`ExecMainCode`).
fn exit_code_name(code: &str) -> Option<&'static str> {
    match code {
        "1" | "exited" => Some("exited"),
        "2" | "killed" => Some("killed"),
        "3" | "dumped" => Some("dumped"),
        "4" | "trapped" => Some("trapped"),
        "5" | "stopped" => Some("stopped"),
        "6" | "continued" => Some("continued"),
        _ => None,
    }
}

/// Parses `systemctl show` output for [`KIOSK_PROPERTIES`]. `None` unless
/// `ActiveState` and `NRestarts` are present.
pub fn parse_kiosk_state(text: &str) -> Option<KioskState> {
    let word = |v: &str| Some(v.trim().to_owned()).filter(|v| !v.is_empty());
    let (mut active, mut restarts, mut state) = (None, None, KioskState::default());
    let mut status = None;
    for line in text.lines() {
        let Some((key, v)) = line.split_once('=') else { continue };
        match key {
            "ActiveState" => active = Some(v.trim() == "active"),
            "NRestarts" => restarts = v.trim().parse::<i64>().ok().filter(|n| *n >= 0),
            "SubState" => state.substate = word(v),
            "Result" => state.result = word(v),
            "ExecMainCode" => state.exit_code = exit_code_name(v.trim()).map(str::to_owned),
            "ExecMainStatus" => status = v.trim().parse::<i64>().ok(),
            "BindsTo" => {
                state.device = v.split_whitespace().filter_map(unquote_show_word).find(|u| valid_unit_name(u, ".device", b"\\"));
            }
            _ => {}
        }
    }
    state.exit_status = state.exit_code.as_ref().and(status);
    (state.active, state.restarts) = (active?, restarts?);
    Some(state)
}

/// Runs `systemctl show` read-only for `unit` with `properties`.
async fn systemctl_show(unit: &str, properties: &str) -> Option<String> {
    let query = tokio::process::Command::new(SYSTEMCTL)
        .args(["show", "--no-pager", properties, "--", unit])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(KIOSK_QUERY_TIMEOUT, query).await.ok()?.ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Parses `systemctl show --property=MemoryCurrent` output: bytes, or `None`
/// for `[not set]` or anything else.
pub fn parse_memory_current(text: &str) -> Option<i64> {
    text.trim().strip_prefix("MemoryCurrent=")?.parse::<i64>().ok().filter(|n| *n >= 0)
}

/// The engine unit's `MemoryCurrent`, read-only through `systemctl show`.
pub async fn read_memory_current(unit: &str) -> Option<i64> {
    if !valid_unit(unit) {
        return None;
    }
    parse_memory_current(&systemctl_show(unit, "--property=MemoryCurrent").await?)
}

/// The engine's facts as telemetry ([`wire::Telemetry::engine`]).
pub fn engine_telemetry(f: &db_engine::EngineFacts, mem_current_bytes: Option<i64>) -> wire::EngineTelemetry {
    let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let r = f.restarts;
    wire::EngineTelemetry {
        generation: f.generation.map(n),
        jobs_in_generation: i64::from(f.jobs_in_generation),
        generation_age_s: f.generation_age.map(|d| n(d.as_secs())),
        restarts: wire::EngineRestarts {
            start: n(r.start),
            error: n(r.error),
            cancel: n(r.cancel),
            timeout: n(r.timeout),
            health: n(r.health),
            jobs: n(r.jobs),
            age: n(r.age),
            crash: n(r.crash),
        },
        mem_current_bytes,
    }
}

/// The display node's device unit as systemd reports it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisplayDevice {
    /// `ActiveState` is `active`.
    pub active: Option<bool>,
    /// The node's kernel name (`card0`): the last part of `SysFSPath`, the
    /// instance name of the kiosk unit.
    pub node: Option<String>,
}

/// Parses `systemctl show --property=ActiveState,SysFSPath` output.
pub fn parse_display_device(text: &str) -> DisplayDevice {
    let mut device = DisplayDevice::default();
    for line in text.lines() {
        match line.split_once('=') {
            Some(("ActiveState", v)) => device.active = Some(v.trim() == "active"),
            Some(("SysFSPath", v)) => {
                device.node = v.trim().rsplit('/').next().filter(|n| wire::drm_node_name(n)).map(str::to_owned);
            }
            _ => {}
        }
    }
    device
}

/// The kiosk unit's state, read-only from systemd, and the state of the
/// display node's device unit it binds to (`None` if it names none).
/// `None` when the query fails or times out.
pub async fn read_kiosk(unit: &str) -> Option<(KioskState, Option<DisplayDevice>)> {
    if !valid_unit(unit) {
        return None;
    }
    let state = parse_kiosk_state(&systemctl_show(unit, KIOSK_PROPERTIES).await?)?;
    let device = match state.device.as_deref() {
        Some(device) => systemctl_show(device, "--property=ActiveState,SysFSPath").await.map(|t| parse_display_device(&t)),
        None => None,
    };
    Some((state, device))
}

/// The end of the kiosk's stderr file (`StandardError=truncate:` of the kiosk
/// unit): its last [`wire::KIOSK_STDERR_MAX`] bytes, printable ASCII and
/// newlines only. `None` when the file is unreadable.
pub fn read_stderr_tail(path: &Path) -> Option<String> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let max = u64::try_from(wire::KIOSK_STDERR_MAX).unwrap_or(u64::MAX);
    file.seek(SeekFrom::Start(len.saturating_sub(max))).ok()?;
    let mut tail = Vec::new();
    file.take(max).read_to_end(&mut tail).ok()?;
    Some(wire::kiosk_stderr_tail(&tail))
}

/// A capture's identity: its modification time (unix ms) and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureStamp(pub i64, pub u64);

fn capture_stamp(meta: &std::fs::Metadata) -> Option<CaptureStamp> {
    let mtime = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(CaptureStamp(i64::try_from(mtime.as_millis()).ok()?, meta.len()))
}

/// The screen capture at `path` when it differs from `last` and is one whole
/// PNG within [`wire::SCREEN_MAX_BYTES`] ([`wire::screen_png_complete`]),
/// with its stamp. The capture unit rewrites the file in place, so a read
/// that overlaps a rewrite (the stamp changed meanwhile) or meets a capture
/// still being written gives `None`, and the next call tries again.
pub fn read_screen(path: &Path, last: Option<CaptureStamp>) -> Option<(CaptureStamp, Vec<u8>)> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let before = file.metadata().ok().filter(std::fs::Metadata::is_file).and_then(|m| capture_stamp(&m))?;
    let max = u64::try_from(wire::SCREEN_MAX_BYTES).unwrap_or(u64::MAX);
    if Some(before) == last || before.1 > max {
        return None;
    }
    let mut png = Vec::new();
    std::io::Read::take(&mut file, max + 1).read_to_end(&mut png).ok()?;
    let after = file.metadata().ok().and_then(|m| capture_stamp(&m))?;
    (after == before && wire::screen_png_complete(&png)).then_some((before, png))
}

/// How the agent's `live.json` writes went, for telemetry: the number of
/// writes since the agent started and the last reason one failed or was
/// skipped (kept after later writes succeed, so a past failure stays visible).
#[derive(Debug, Default)]
pub struct FeedStats {
    writes: std::sync::atomic::AtomicI64,
    error: std::sync::Mutex<Option<String>>,
}

impl FeedStats {
    /// Records one write attempt: `Ok(true)` written, `Ok(false)` skipped
    /// because the display directory is missing, `Err` the reason it failed.
    pub fn record(&self, outcome: Result<bool, String>) {
        let error = match outcome {
            Ok(true) => {
                self.writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            }
            Ok(false) => "display directory missing".to_owned(),
            Err(e) => e,
        };
        *self.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(wire::short_text(&error, wire::FEED_ERROR_MAX));
    }

    /// (writes, last error).
    pub fn report(&self) -> (i64, Option<String>) {
        let error = self.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        (self.writes.load(std::sync::atomic::Ordering::Relaxed), error)
    }
}

/// The kiosk's restart count for telemetry, monotonic. systemd resets a
/// unit's `NRestarts` to 0 when a job starts it (measured on systemd 257:
/// `systemctl start` and `restart` both do), and the display decision's
/// reconcile step starts and stops the kiosk when the monitor changes. Each
/// drop of `NRestarts` adds the count before it, so the reported value never
/// goes down. Restarts between two reports that also span a reset are not
/// counted.
#[derive(Debug, Default)]
pub struct RestartTotal {
    /// (last `NRestarts` seen, restarts before its last reset).
    seen: std::sync::Mutex<(i64, i64)>,
}

impl RestartTotal {
    /// The total after a report of `n_restarts`.
    pub fn total(&self, n_restarts: i64) -> i64 {
        let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (last, base) = *seen;
        let base = if n_restarts < last { base.saturating_add(last) } else { base };
        *seen = (n_restarts, base);
        base.saturating_add(n_restarts)
    }
}

/// The kiosk's `live.json`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveFile {
    /// Version (1).
    pub v: i64,
    /// This machine's provider ID.
    #[serde(rename = "self")]
    pub self_id: String,
    /// When the agent received the snapshot (this machine's clock, unix ms).
    pub received_ms: i64,
    /// The coordinator's snapshot.
    pub snapshot: wire::LiveSnapshot,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Writes `live.json` into `dir` atomically (a temporary file in `dir`, then
/// rename), mode 0640 with the directory's group. Returns `Ok(false)` and
/// writes nothing when `dir` does not exist: this boot has no display.
pub fn write_live(dir: &Path, self_id: &str, snapshot: wire::LiveSnapshot) -> std::io::Result<bool> {
    let dir_meta = match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => m,
        _ => return Ok(false),
    };
    let file = LiveFile { v: 1, self_id: self_id.to_owned(), received_ms: now_ms(), snapshot };
    let body = db_gojson::to_vec(&file).map_err(std::io::Error::other)?;
    let tmp = dir.join(LIVE_TMP);
    let written = write_new(&tmp, &body, &dir_meta).and_then(|()| std::fs::rename(&tmp, dir.join(LIVE_FILE)));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map(|()| true)
}

/// Creates `tmp` afresh with mode 0640 and the group of `dir_meta`, and
/// writes `body`.
fn write_new(tmp: &Path, body: &[u8], dir_meta: &std::fs::Metadata) -> std::io::Result<()> {
    // A temporary file left by a crash is replaced; create_new never
    // follows a planted symlink.
    let _ = std::fs::remove_file(tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o640);
    }
    let mut f = options.open(tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        // The kiosk reads through the directory's group. Without a setgid
        // directory the file gets the agent's group; move it to the
        // directory's group (this works when the agent is a member).
        if f.metadata()?.gid() != dir_meta.gid() {
            let _ = std::os::unix::fs::fchown(&f, None, Some(dir_meta.gid()));
        }
    }
    #[cfg(not(unix))]
    let _ = dir_meta;
    f.write_all(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("darkbloom-live-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[cfg(unix)]
    fn card(drm: &Path, name: &str, driver: &str, files: &[(&str, &str)]) {
        let dev = drm.join(name).join("device");
        std::fs::create_dir_all(&dev).unwrap();
        let drv = drm.join("drivers").join(driver);
        std::fs::create_dir_all(&drv).unwrap();
        std::os::unix::fs::symlink(&drv, dev.join("driver")).unwrap();
        for (f, v) in files {
            std::fs::write(dev.join(f), format!("{v}\n")).unwrap();
        }
    }

    #[test]
    fn kiosk_state_is_parsed_from_systemctl_show() {
        let running = parse_kiosk_state(
            "NRestarts=0\nActiveState=active\nSubState=running\nResult=success\nExecMainCode=0\nExecMainStatus=0\nBindsTo=dev-darkbloom\\x2ddisplay.device\n",
        )
        .unwrap();
        assert_eq!(
            running,
            KioskState {
                active: true,
                restarts: 0,
                substate: Some("running".to_owned()),
                result: Some("success".to_owned()),
                exit_code: None,
                exit_status: None,
                device: Some("dev-darkbloom\\x2ddisplay.device".to_owned()),
            }
        );
        // A crash loop: cage returned its client's 128 + signal 31 (SIGSYS).
        let looping = parse_kiosk_state(
            "ActiveState=activating\nSubState=auto-restart\nResult=exit-code\nExecMainCode=1\nExecMainStatus=159\nNRestarts=13\nBindsTo=\n",
        )
        .unwrap();
        assert_eq!((looping.active, looping.restarts), (false, 13));
        assert_eq!((looping.exit_code.as_deref(), looping.exit_status), (Some("exited"), Some(159)));
        assert_eq!(
            (looping.result.as_deref(), looping.substate.as_deref(), looping.device),
            (Some("exit-code"), Some("auto-restart"), None)
        );
        let killed = parse_kiosk_state("ActiveState=failed\nNRestarts=1\nExecMainCode=2\nExecMainStatus=31\nResult=signal").unwrap();
        assert_eq!((killed.exit_code.as_deref(), killed.exit_status, killed.result.as_deref()), (Some("killed"), Some(31), Some("signal")));
        assert_eq!(parse_kiosk_state("ActiveState=active\n"), None, "missing NRestarts");
        assert_eq!(parse_kiosk_state("NRestarts=x\nActiveState=active\n"), None, "unparsable NRestarts");
        assert_eq!(parse_kiosk_state(""), None);
        // systemctl quotes a name with a backslash (`shell_maybe_quote`); the
        // hardware run's display_device_active stayed null until this was undone.
        let quoted = parse_kiosk_state("ActiveState=active\nNRestarts=0\nBindsTo=\"dev-darkbloom\\\\x2ddisplay.device\"\n").unwrap();
        assert_eq!(quoted.device.as_deref(), Some("dev-darkbloom\\x2ddisplay.device"));
        assert_eq!(unquote_show_word("\"a\\\"b\\$c\""), Some("a\"b$c".to_owned()));
        assert_eq!(unquote_show_word("\"dangling\\\""), None);
        // Only a plain device unit name is kept (it is queried next).
        let odd = parse_kiosk_state("ActiveState=active\nNRestarts=0\nBindsTo=x.service --all.device a;b.device\n").unwrap();
        assert_eq!(odd.device, None);
    }

    #[test]
    fn engine_memory_and_facts_become_telemetry() {
        assert_eq!(parse_memory_current("MemoryCurrent=12345\n"), Some(12345));
        assert_eq!(parse_memory_current("MemoryCurrent=[not set]\n"), None);
        assert_eq!(parse_memory_current("ActiveState=active\n"), None);
        let facts = db_engine::EngineFacts {
            unit: "dbnode-llama.service",
            generation: Some(7),
            jobs_in_generation: 3,
            generation_age: Some(std::time::Duration::from_millis(61_500)),
            restarts: db_engine::RestartCounts { start: 1, jobs: 2, age: 1, ..Default::default() },
        };
        let t = engine_telemetry(&facts, Some(5));
        assert_eq!((t.generation, t.jobs_in_generation, t.generation_age_s, t.mem_current_bytes), (Some(7), 3, Some(61), Some(5)));
        assert_eq!((t.restarts.start, t.restarts.jobs, t.restarts.age, t.restarts.error), (1, 2, 1, 0));
    }

    #[test]
    fn only_plain_service_names_reach_systemctl() {
        assert!(valid_unit("dbnode-display.service"));
        for bad in ["", ".service", "dbnode-display", "-x.service", "a b.service", "a.service;b", "--all.service", "x.socket"] {
            assert!(!valid_unit(bad), "{bad:?}");
        }
    }

    #[test]
    fn stderr_tail_is_the_bounded_printable_end_of_the_file() {
        let dir = scratch("stderr");
        let file = dir.join("kiosk.err");
        assert_eq!(read_stderr_tail(&file), None, "missing file");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(read_stderr_tail(&file).as_deref(), Some(""));
        let mut body = b"\x1b[0mstart\n".to_vec();
        body.extend(std::iter::repeat_n(b'z', 3000));
        body.extend(b"\n00:00:01.000 [render/allocator/allocator.c:133] Failed to create allocator\r\n");
        std::fs::write(&file, &body).unwrap();
        let tail = read_stderr_tail(&file).unwrap();
        assert!(tail.len() <= db_wire::KIOSK_STDERR_MAX);
        assert!(tail.ends_with("Failed to create allocator\n"), "{tail:?}");
        assert!(!tail.contains("start") && !tail.contains('\r'));
    }

    #[test]
    fn only_new_complete_captures_are_read() {
        let dir = scratch("screen");
        let file = dir.join("frame.png");
        assert_eq!(read_screen(&file, None), None, "no capture yet");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(read_screen(&file, None), None, "emptied at the start of a capture");
        let png = [b"\x89PNG\r\n\x1a\n".as_slice(), b"pixels", b"\0\0\0\0IEND\xaeB`\x82"].concat();
        std::fs::write(&file, &png[..png.len() - 4]).unwrap();
        assert_eq!(read_screen(&file, None), None, "still being written");
        std::fs::write(&file, &png).unwrap();
        let (stamp, read) = read_screen(&file, None).unwrap();
        assert_eq!((read, stamp.1), (png.clone(), png.len() as u64));
        assert_eq!(read_screen(&file, Some(stamp)), None, "sent once");
        let big = [&png[..8], &vec![0u8; db_wire::SCREEN_MAX_BYTES], &png[png.len() - 12..]].concat();
        std::fs::write(&file, &big).unwrap();
        assert_eq!(read_screen(&file, None), None, "over the size cap");
    }

    #[test]
    fn the_restart_count_never_goes_down() {
        let r = RestartTotal::default();
        assert_eq!([0, 2, 3].map(|n| r.total(n)), [0, 2, 3]);
        // The reconcile step started the kiosk: NRestarts is 0 again.
        assert_eq!([0, 1, 1].map(|n| r.total(n)), [3, 4, 4]);
        assert_eq!([0, 5].map(|n| r.total(n)), [4, 9]);
    }

    #[test]
    fn feed_stats_count_writes_and_keep_the_last_failure() {
        let stats = FeedStats::default();
        assert_eq!(stats.report(), (0, None));
        stats.record(Ok(true));
        stats.record(Ok(true));
        assert_eq!(stats.report(), (2, None));
        stats.record(Ok(false));
        assert_eq!(stats.report(), (2, Some("display directory missing".to_owned())));
        stats.record(Err("Permission denied (os error 13)\n".to_owned()));
        stats.record(Ok(true));
        assert_eq!(stats.report(), (3, Some("Permission denied (os error 13)".to_owned())));
        stats.record(Err("x".repeat(500)));
        assert_eq!(stats.report().1.unwrap().len(), db_wire::FEED_ERROR_MAX);
        // A real write into a missing directory is reported, not silent.
        let dir = scratch("feed-missing").join("display");
        stats.record(write_live(&dir, "p", db_wire::LiveSnapshot::default()).map_err(|e| e.to_string()));
        assert_eq!(stats.report().1.as_deref(), Some("display directory missing"));
    }

    #[test]
    fn display_device_names_its_kernel_node() {
        let d = parse_display_device("ActiveState=active\nSysFSPath=/sys/devices/pci0000:00/0000:00:08.1/0000:c2:00.0/drm/card0\n");
        assert_eq!(d, DisplayDevice { active: Some(true), node: Some("card0".to_owned()) });
        let d = parse_display_device("SysFSPath=/sys/devices/x/drm/card1\nActiveState=inactive\n");
        assert_eq!((d.active, d.node.as_deref()), (Some(false), Some("card1")));
        assert_eq!(parse_display_device("ActiveState=active\nSysFSPath=\n").node, None);
        assert_eq!(parse_display_device("SysFSPath=/sys/devices/x/not a node\n").node, None);
        assert_eq!(parse_display_device("SysFSPath=/sys/devices/x/card01234\n").node, None);
    }

    #[tokio::test]
    async fn an_invalid_unit_is_never_queried() {
        assert_eq!(read_kiosk("not a unit").await, None);
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_from_the_amdgpu_card() {
        let drm = scratch("drm");
        assert_eq!(read_telemetry(&drm), None, "no card");
        // A connector entry and another vendor's card are skipped.
        card(&drm, "card0", "i915", &[("gpu_busy_percent", "99")]);
        card(&drm, "card0-eDP-1", "amdgpu", &[("gpu_busy_percent", "98")]);
        card(&drm, "card1", "amdgpu", &[]);
        assert_eq!(read_telemetry(&drm), None, "an amdgpu card without counters");
        let dev = drm.join("card1/device");
        for (f, v) in [
            ("gpu_busy_percent", "87"),
            ("mem_info_vram_used", "100"),
            ("mem_info_vram_total", "1000"),
            ("mem_info_gtt_used", "20"),
            ("mem_info_gtt_total", "2000"),
        ] {
            std::fs::write(dev.join(f), format!("{v}\n")).unwrap();
        }
        let t = read_telemetry(&drm).unwrap();
        assert_eq!(t.msg_type, "telemetry");
        assert_eq!((t.gpu_busy_pct, t.mem_used_bytes, t.mem_total_bytes), (Some(87), Some(120), Some(3000)));
        // Absent or unreadable fields are left out.
        std::fs::remove_file(dev.join("mem_info_gtt_used")).unwrap();
        std::fs::remove_file(dev.join("mem_info_gtt_total")).unwrap();
        std::fs::write(dev.join("gpu_busy_percent"), "n/a\n").unwrap();
        let t = read_telemetry(&drm).unwrap();
        assert_eq!((t.gpu_busy_pct, t.mem_used_bytes, t.mem_total_bytes), (None, Some(100), Some(1000)));
        assert_eq!(
            String::from_utf8(wire::marshal(&t).unwrap()).unwrap(),
            r#"{"type":"telemetry","mem_used_bytes":100,"mem_total_bytes":1000}"#
        );
        std::fs::remove_dir_all(&drm).unwrap();
    }

    #[cfg(unix)]
    fn connector(drm: &Path, name: &str, status: &str, enabled: Option<&str>) {
        let dir = drm.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("status"), format!("{status}\n")).unwrap();
        if let Some(e) = enabled {
            std::fs::write(dir.join("enabled"), format!("{e}\n")).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn monitor_state_from_the_amdgpu_connectors() {
        let drm = scratch("drm-display");
        card(&drm, "card0", "i915", &[]);
        card(&drm, "card1", "amdgpu", &[]);
        // Another card's lit monitor and a card named card10 never count.
        connector(&drm, "card0-HDMI-A-1", "connected", Some("enabled"));
        connector(&drm, "card10-DP-1", "connected", Some("enabled"));
        assert_eq!(read_telemetry(&drm), None, "no readable amdgpu connector and no counters");
        // A connector without a status file is unreadable.
        std::fs::create_dir_all(drm.join("card1-Writeback-1")).unwrap();
        assert_eq!(read_telemetry(&drm), None);

        connector(&drm, "card1-DP-1", "disconnected", Some("disabled"));
        let t = read_telemetry(&drm).unwrap();
        assert_eq!((t.gpu_busy_pct, t.display_connected, t.display_lit), (None, Some(false), Some(false)));
        assert_eq!(
            String::from_utf8(wire::marshal(&t).unwrap()).unwrap(),
            r#"{"type":"telemetry","display_connected":false,"display_lit":false}"#
        );

        // Connected, but no mode set yet (the kiosk has not started).
        connector(&drm, "card1-DP-3", "connected", Some("disabled"));
        let t = read_telemetry(&drm).unwrap();
        assert_eq!((t.display_connected, t.display_lit), (Some(true), Some(false)));
        // A disconnected connector that reports enabled does not light it.
        connector(&drm, "card1-DP-1", "disconnected", Some("enabled"));
        assert_eq!(read_telemetry(&drm).unwrap().display_lit, Some(false));
        // The kiosk set a mode on the connected monitor.
        connector(&drm, "card1-DP-3", "connected", Some("enabled"));
        std::fs::write(drm.join("card1/device/gpu_busy_percent"), "5\n").unwrap();
        let t = read_telemetry(&drm).unwrap();
        assert_eq!((t.gpu_busy_pct, t.display_connected, t.display_lit), (Some(5), Some(true), Some(true)));
        std::fs::remove_dir_all(&drm).unwrap();
    }

    #[test]
    fn live_file_is_written_atomically_or_not_at_all() {
        let base = scratch("display");
        let missing = base.join("display");
        let snap = wire::LiveSnapshot { v: 1, now_ms: 5, ..wire::LiveSnapshot::default() };
        assert!(!write_live(&missing, "prov-1", snap.clone()).unwrap());
        assert!(!missing.exists(), "the agent created the display directory");

        std::fs::create_dir(&missing).unwrap();
        // A stale temporary file from a crash does not block the write.
        std::fs::write(missing.join(LIVE_TMP), b"stale").unwrap();
        assert!(write_live(&missing, "prov-1", snap.clone()).unwrap());
        let raw = std::fs::read(missing.join(LIVE_FILE)).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["received_ms", "self", "snapshot", "v"]);
        let back: LiveFile = serde_json::from_slice(&raw).unwrap();
        assert_eq!((back.v, back.self_id.as_str(), back.snapshot), (1, "prov-1", snap));
        assert!(back.received_ms > 0);
        assert!(!missing.join(LIVE_TMP).exists(), "temporary file left behind");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(missing.join(LIVE_FILE)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
        // A newer snapshot replaces the file.
        let newer = wire::LiveSnapshot { v: 1, now_ms: 6, ..wire::LiveSnapshot::default() };
        assert!(write_live(&missing, "prov-1", newer).unwrap());
        let back: LiveFile = serde_json::from_slice(&std::fs::read(missing.join(LIVE_FILE)).unwrap()).unwrap();
        assert_eq!(back.snapshot.now_ms, 6);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
