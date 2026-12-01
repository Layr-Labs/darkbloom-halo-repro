//! Display support for the booth screen: GPU and monitor telemetry read
//! from amdgpu sysfs, and the coordinator's live snapshot written for the local kiosk
//! page. Display data only: nothing here changes what the agent serves.

use db_wire as wire;
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::path::{Path, PathBuf};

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

/// The first `cardN` whose driver is amdgpu: its name and PCI device.
fn amdgpu_card(drm: &Path) -> Option<(String, PathBuf)> {
    let is_card = |name: &str| name.strip_prefix("card").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let mut cards: Vec<(String, PathBuf)> = std::fs::read_dir(drm)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().filter(|n| is_card(n)).map(|n| (n.to_owned(), e.path().join("device"))))
        .collect();
    cards.sort();
    let amdgpu = |(_, dev): &(String, PathBuf)| {
        std::fs::read_link(dev.join("driver")).ok().is_some_and(|d| d.file_name().is_some_and(|n| n == "amdgpu"))
    };
    cards.into_iter().find(amdgpu)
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

/// Reads GPU load, memory and monitor state of the amdgpu card under `drm`
/// (normally [`DRM_CLASS`]). Memory is VRAM plus GTT, as the Halo has
/// unified memory. Absent files are left out; `None` when there is no
/// amdgpu card or it exposes none of them.
pub fn read_telemetry(drm: &Path) -> Option<wire::Telemetry> {
    let (card, dev) = amdgpu_card(drm)?;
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

/// Whether `unit` is a plain service unit name (it is passed to systemctl).
pub fn valid_unit(unit: &str) -> bool {
    unit.len() <= 128
        && unit.strip_suffix(".service").is_some_and(|stem| {
            !stem.is_empty() && !stem.starts_with('-') && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@:".contains(&b))
        })
}

/// Parses `systemctl show --property=ActiveState,NRestarts` output into
/// (active, restarts). `None` unless both properties are present.
pub fn parse_kiosk_state(text: &str) -> Option<(bool, i64)> {
    let (mut active, mut restarts) = (None, None);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("ActiveState", v)) => active = Some(v.trim() == "active"),
            Some(("NRestarts", v)) => restarts = v.trim().parse::<i64>().ok().filter(|n| *n >= 0),
            _ => {}
        }
    }
    Some((active?, restarts?))
}

/// The kiosk unit's state, read-only from systemd: whether it is active and
/// how often it restarted. `None` when the query fails or times out.
pub async fn read_kiosk(unit: &str) -> Option<(bool, i64)> {
    if !valid_unit(unit) {
        return None;
    }
    let query = tokio::process::Command::new(SYSTEMCTL)
        .args(["show", "--no-pager", "--property=ActiveState,NRestarts", "--", unit])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(KIOSK_QUERY_TIMEOUT, query).await.ok()?.ok()?;
    if !out.status.success() {
        return None;
    }
    parse_kiosk_state(std::str::from_utf8(&out.stdout).ok()?)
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
        assert_eq!(parse_kiosk_state("NRestarts=0\nActiveState=active\n"), Some((true, 0)));
        assert_eq!(parse_kiosk_state("ActiveState=activating\nNRestarts=3\n"), Some((false, 3)));
        assert_eq!(parse_kiosk_state("ActiveState=failed\nNRestarts=12"), Some((false, 12)));
        assert_eq!(parse_kiosk_state("ActiveState=active\n"), None, "missing NRestarts");
        assert_eq!(parse_kiosk_state("NRestarts=x\nActiveState=active\n"), None, "unparsable NRestarts");
        assert_eq!(parse_kiosk_state(""), None);
    }

    #[test]
    fn only_plain_service_names_reach_systemctl() {
        assert!(valid_unit("dbnode-display.service"));
        for bad in ["", ".service", "dbnode-display", "-x.service", "a b.service", "a.service;b", "--all.service", "x.socket"] {
            assert!(!valid_unit(bad), "{bad:?}");
        }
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
        assert_eq!(String::from_utf8(wire::marshal(&t).unwrap()).unwrap(), r#"{"type":"telemetry","mem_used_bytes":100,"mem_total_bytes":1000}"#);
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
