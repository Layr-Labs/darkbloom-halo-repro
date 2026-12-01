//! Display support for the booth screen: GPU telemetry read from amdgpu
//! sysfs, and the coordinator's live snapshot written for the local kiosk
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
const LIVE_TMP: &str = ".live.json.tmp";

fn read_i64(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// The PCI device of the first `cardN` whose driver is amdgpu.
fn amdgpu_device(drm: &Path) -> Option<PathBuf> {
    let is_card = |name: &str| name.strip_prefix("card").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let mut cards: Vec<PathBuf> = std::fs::read_dir(drm)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(is_card))
        .map(|e| e.path().join("device"))
        .collect();
    cards.sort();
    let amdgpu = |dev: &PathBuf| std::fs::read_link(dev.join("driver")).ok().is_some_and(|d| d.file_name().is_some_and(|n| n == "amdgpu"));
    cards.into_iter().find(amdgpu)
}

/// Reads GPU load and memory under `drm` (normally [`DRM_CLASS`]). Memory
/// is VRAM plus GTT, as the Halo has unified memory. Absent files are left
/// out; `None` when there is no amdgpu card or it exposes none of them.
pub fn read_gpu(drm: &Path) -> Option<wire::Telemetry> {
    let dev = amdgpu_device(drm)?;
    let sum = |a: &str, b: &str| match (read_i64(&dev.join(a)), read_i64(&dev.join(b))) {
        (None, None) => None,
        (x, y) => Some(x.unwrap_or(0).saturating_add(y.unwrap_or(0))),
    };
    let t = wire::Telemetry {
        msg_type: wire::msg::TELEMETRY.to_owned(),
        gpu_busy_pct: read_i64(&dev.join("gpu_busy_percent")),
        mem_used_bytes: sum("mem_info_vram_used", "mem_info_gtt_used"),
        mem_total_bytes: sum("mem_info_vram_total", "mem_info_gtt_total"),
    };
    (t.gpu_busy_pct.is_some() || t.mem_used_bytes.is_some() || t.mem_total_bytes.is_some()).then_some(t)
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

    #[cfg(unix)]
    #[test]
    fn telemetry_from_the_amdgpu_card() {
        let drm = scratch("drm");
        assert_eq!(read_gpu(&drm), None, "no card");
        // A connector entry and another vendor's card are skipped.
        card(&drm, "card0", "i915", &[("gpu_busy_percent", "99")]);
        card(&drm, "card0-eDP-1", "amdgpu", &[("gpu_busy_percent", "98")]);
        card(&drm, "card1", "amdgpu", &[]);
        assert_eq!(read_gpu(&drm), None, "an amdgpu card without counters");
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
        let t = read_gpu(&drm).unwrap();
        assert_eq!(t.msg_type, "telemetry");
        assert_eq!((t.gpu_busy_pct, t.mem_used_bytes, t.mem_total_bytes), (Some(87), Some(120), Some(3000)));
        // Absent or unreadable fields are left out.
        std::fs::remove_file(dev.join("mem_info_gtt_used")).unwrap();
        std::fs::remove_file(dev.join("mem_info_gtt_total")).unwrap();
        std::fs::write(dev.join("gpu_busy_percent"), "n/a\n").unwrap();
        let t = read_gpu(&drm).unwrap();
        assert_eq!((t.gpu_busy_pct, t.mem_used_bytes, t.mem_total_bytes), (None, Some(100), Some(1000)));
        assert_eq!(String::from_utf8(wire::marshal(&t).unwrap()).unwrap(), r#"{"type":"telemetry","mem_used_bytes":100,"mem_total_bytes":1000}"#);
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
