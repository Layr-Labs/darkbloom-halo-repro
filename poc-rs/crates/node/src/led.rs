//! Best-effort Halo light bar driven by aggregate activity and lifecycle events.

use db_log::{Logger, logf};
use std::f32::consts::{PI, TAU};
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

pub const DEFAULT_LED_DIR: &str = "/sys/class/leds/amd_halo:multicolor:status";
pub const DEFAULT_NET_CLASS: &str = "/sys/class/net";
pub const FRAME_INTERVAL: Duration = Duration::from_millis(40);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    Darkbloom,
    Aurora,
    Ocean,
    Ember,
}

impl Theme {
    pub const ALL: &'static [Theme] = &[Self::Darkbloom, Self::Aurora, Self::Ocean, Self::Ember];

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|theme| s.trim().eq_ignore_ascii_case(theme.as_str()))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Darkbloom => "darkbloom",
            Self::Aurora => "aurora",
            Self::Ocean => "ocean",
            Self::Ember => "ember",
        }
    }
}

fn unit(value: f32) -> f32 {
    if value.is_nan() { 0.0 } else { value.clamp(0.0, 1.0) }
}

fn perceptual_brightness(level: f32) -> f32 {
    let l = unit(level);
    l * l
}

fn ring_envelope(phase: f32) -> f32 {
    let u = phase.rem_euclid(1.0);
    let primary = if u < 0.22 {
        let x = u / 0.22;
        (0.5 * PI * x).sin().powf(1.4)
    } else {
        let x = (u - 0.22) / 0.78;
        (0.5 + 0.5 * (PI * x).cos()).powf(1.65)
    };
    let d = (u - 0.58) / 0.11;
    let echo = 0.22 * (-d * d).exp();
    unit(primary + echo * (1.0 - primary))
}

fn core_surge_envelope(u: f32) -> f32 {
    let u = u.rem_euclid(1.0);
    if u < 0.35 { (0.5 * PI * (u / 0.35)).sin().powf(1.6) } else { (0.5 + 0.5 * (PI * (u - 0.35) / 0.65).cos()).powf(1.85) }
}

fn mix(from: f32, to: f32, t: f32) -> f32 {
    from + (to - from) * t
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgb {
    pub r: f32,
    pub g: f32,
    pub b: f32,
}

/// Darkbloom brand blue (#0B44FF) from darkbloom-lockup.svg.
pub const DARKBLOOM_BLUE: Rgb = Rgb { r: 0.043, g: 0.267, b: 1.0 };
const DARKBLOOM_CORE_LIFT: f32 = 0.22;

fn darkbloom_core_color(lift: f32) -> Rgb {
    DARKBLOOM_BLUE.lerp(Rgb::new(1.0, 1.0, 1.0), unit(lift) * DARKBLOOM_CORE_LIFT)
}

impl Rgb {
    pub fn new(r: f32, g: f32, b: f32) -> Self {
        Self { r: unit(r), g: unit(g), b: unit(b) }
    }

    pub fn lerp(self, other: Self, t: f32) -> Self {
        let t = unit(t);
        Self::new(mix(self.r, other.r, t), mix(self.g, other.g, t), mix(self.b, other.b, t))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Frame {
    pub rgb: Rgb,
    /// Linear brightness sent to the LED device.
    pub brightness: f32,
}

impl Frame {
    pub fn new(rgb: Rgb, brightness: f32) -> Self {
        Self { rgb, brightness: unit(brightness) }
    }

    pub fn lerp(self, other: Self, t: f32) -> Self {
        Self::new(self.rgb.lerp(other.rgb, t), mix(self.brightness, other.brightness, unit(t)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedInfo {
    pub dir: PathBuf,
    pub channels: Vec<String>,
    pub channel_maxima: Vec<u32>,
    pub max_brightness: u32,
    pub multi_intensity: Vec<u32>,
    pub brightness: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedState {
    multi_intensity: Vec<u32>,
    brightness: u32,
}

impl SavedState {
    fn read(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            multi_intensity: read_levels(&fs::read_to_string(dir.join("multi_intensity"))?)?,
            brightness: read_number(&dir.join("brightness"))?,
        })
    }
}

#[derive(Debug)]
pub struct LedHardware {
    dir: PathBuf,
    channels: Vec<String>,
    channel_maxima: Vec<u32>,
    max_brightness: u32,
    saved: SavedState,
    applied: Option<SavedState>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_number<T: std::str::FromStr>(path: &Path) -> io::Result<T> {
    fs::read_to_string(path)?.trim().parse().map_err(|_| invalid("invalid sysfs number"))
}

fn read_levels(value: &str) -> io::Result<Vec<u32>> {
    value.split_whitespace().map(|s| s.parse().map_err(|_| invalid("invalid LED channel intensity"))).collect()
}

fn quantize(value: f32, max: u32) -> u32 {
    (f64::from(unit(value)) * f64::from(max)).round() as u32
}

impl LedHardware {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let channels: Vec<String> = fs::read_to_string(dir.join("multi_index"))?.split_whitespace().map(str::to_owned).collect();
        if !["red", "green", "blue"].iter().all(|color| channels.iter().any(|channel| channel == color)) {
            return Err(invalid("LED must expose red, green and blue channels"));
        }
        let max_brightness = read_number(&dir.join("max_brightness"))?;
        if max_brightness == 0 {
            return Err(invalid("LED max_brightness must be positive"));
        }
        let channel_maxima = match fs::read_to_string(dir.join("multi_max_intensity")) {
            Ok(s) => read_levels(&s)?,
            Err(_) => vec![max_brightness; channels.len()],
        };
        let saved = SavedState::read(dir)?;
        if channel_maxima.len() != channels.len() || saved.multi_intensity.len() != channels.len() {
            return Err(invalid("LED channel count does not match multi_index"));
        }
        Ok(Self { dir: dir.to_owned(), channels, channel_maxima, max_brightness, saved, applied: None })
    }

    pub fn info(&self) -> io::Result<LedInfo> {
        let SavedState { multi_intensity, brightness } = SavedState::read(&self.dir)?;
        Ok(LedInfo {
            dir: self.dir.clone(),
            channels: self.channels.clone(),
            channel_maxima: self.channel_maxima.clone(),
            max_brightness: self.max_brightness,
            multi_intensity,
            brightness,
        })
    }

    fn ordered(&self, level: impl Fn(&str, u32) -> u32) -> Vec<u32> {
        self.channels.iter().zip(&self.channel_maxima).map(|(name, max)| level(name, *max)).collect()
    }

    fn write(&mut self, state: SavedState, write_brightness: bool) -> io::Result<()> {
        // A partial write invalidates the cache so the next frame retries both attributes.
        self.applied = None;
        let levels: Vec<String> = state.multi_intensity.iter().map(u32::to_string).collect();
        self.write_attribute("multi_intensity", &levels.join(" "))?;
        if write_brightness {
            self.write_attribute("brightness", &state.brightness.to_string())?;
        }
        self.applied = Some(state);
        Ok(())
    }

    fn write_attribute(&self, name: &str, value: &str) -> io::Result<()> {
        OpenOptions::new().write(true).truncate(true).open(self.dir.join(name))?.write_all(format!("{value}\n").as_bytes())
    }

    pub fn apply(&mut self, frame: Frame) -> io::Result<bool> {
        let level = unit(frame.brightness);
        let multi_intensity = self.ordered(|name, max| {
            let value = match name {
                "red" => frame.rgb.r,
                "green" => frame.rgb.g,
                "blue" => frame.rgb.b,
                _ => 0.0,
            };
            quantize(value * level, max)
        });
        let brightness = self.max_brightness;
        let state = SavedState { multi_intensity, brightness };
        if self.applied.as_ref() == Some(&state) {
            return Ok(false);
        }
        // led-class-multicolor reapplies the current brightness on a multi_intensity write,
        // triggering one Halo WMI update. Pin brightness at max and animate the channel levels.
        let write_brightness = self.applied.as_ref().is_none_or(|previous| previous.brightness != brightness);
        self.write(state, write_brightness)?;
        Ok(true)
    }

    pub fn apply_raw(&mut self, r: u32, g: u32, b: u32, brightness: u32) -> io::Result<()> {
        let multi_intensity = self.ordered(|name, max| {
            let value = match name {
                "red" => r,
                "green" => g,
                "blue" => b,
                _ => 0,
            };
            value.min(max)
        });
        self.write(SavedState { multi_intensity, brightness: brightness.min(self.max_brightness) }, true)
    }

    pub fn restore(&mut self) -> io::Result<()> {
        self.write(self.saved.clone(), true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    #[default]
    Connecting,
    Attesting,
    Idle,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurstKind {
    Arrival,
    TokenPulse,
    Receipt,
    Error,
}

impl BurstKind {
    pub fn duration_secs(self) -> f32 {
        match self {
            Self::Arrival => 0.18,
            Self::TokenPulse => 0.20,
            Self::Receipt => 0.80,
            Self::Error => 0.70,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub phase: Phase,
    pub active_jobs: usize,
    pub queued_jobs: usize,
    pub gpu_busy_pct: u8,
    pub traffic_intensity: f32,
    pub burst: Option<(BurstKind, f32)>,
}

#[derive(Debug)]
pub struct Choreographer {
    theme: Theme,
    previous: Option<Frame>,
    ring_phase: f32,
}

fn wave(cycles: f32) -> f32 {
    0.5 - 0.5 * (TAU * cycles).cos()
}

fn breathe(elapsed: f32, period: f32, from: Rgb, to: Rgb, dim: f32, bright: f32) -> (Rgb, f32) {
    let w = wave(elapsed / period);
    (from.lerp(to, w), mix(dim, bright, w))
}

fn attack_decay(progress: f32) -> f32 {
    if progress < 0.2 { wave(progress / 0.4) } else { 1.0 - wave((progress - 0.2) / 1.6) }
}

impl Choreographer {
    pub fn new(theme: Theme) -> Self {
        Self { theme, previous: None, ring_phase: 0.0 }
    }

    fn idle(&self, elapsed: f32) -> (Rgb, f32) {
        let rgb = Rgb::new;
        match self.theme {
            Theme::Darkbloom => (DARKBLOOM_BLUE, 0.52),
            Theme::Aurora => breathe(elapsed, 6.0, rgb(0.06, 0.16, 0.42), rgb(0.14, 0.08, 0.46), 0.45, 0.60),
            Theme::Ocean => breathe(elapsed, 5.8, rgb(0.0, 0.08, 0.44), rgb(0.0, 0.18, 0.52), 0.45, 0.62),
            Theme::Ember => breathe(elapsed, 5.0, rgb(0.22, 0.06, 0.44), rgb(0.10, 0.12, 0.50), 0.45, 0.62),
        }
    }

    fn active_freq(&self, intensity: f32) -> f32 {
        match self.theme {
            Theme::Darkbloom => 0.83 + 0.35 * intensity,
            Theme::Aurora => 0.55 + 1.05 * intensity,
            Theme::Ocean => 0.60 + 1.10 * intensity,
            Theme::Ember => 0.80 + 1.25 * intensity,
        }
    }

    fn active(&self, phase: f32, intensity: f32) -> (Rgb, f32) {
        let rgb = Rgb::new;
        let (color, ring) = match self.theme {
            Theme::Darkbloom => {
                let e = core_surge_envelope(phase);
                return (darkbloom_core_color(e.powf(2.4)), mix(0.16, 1.0, e));
            }
            Theme::Aurora => {
                let sapphire = rgb(0.04, 0.32, 1.0);
                let aqua = rgb(0.0, 0.92, 0.85);
                let violet = rgb(0.45, 0.18, 1.0);
                let color = if phase < 1.0 / 3.0 {
                    sapphire.lerp(aqua, wave(phase * 1.5))
                } else if phase < 2.0 / 3.0 {
                    aqua.lerp(violet, wave((phase - 1.0 / 3.0) * 1.5))
                } else {
                    violet.lerp(sapphire, wave((phase - 2.0 / 3.0) * 1.5))
                };
                (color, ring_envelope(phase))
            }
            Theme::Ocean => {
                let ring = ring_envelope(phase);
                (rgb(0.0, 0.22, 1.0).lerp(rgb(0.0, 0.86, 0.96), ring), ring)
            }
            Theme::Ember => {
                let ring = ring_envelope(phase);
                (rgb(0.0, 0.30, 1.0).lerp(rgb(0.55, 0.95, 1.0), ring * mix(0.25, 1.0, intensity)), ring)
            }
        };
        (color, mix(mix(0.42, 0.52, intensity), 1.0, ring))
    }

    pub fn target_frame(&self, snap: &Snapshot, elapsed_secs: f32) -> Frame {
        let ring_phase = (elapsed_secs * self.active_freq(unit(snap.traffic_intensity))).rem_euclid(1.0);
        self.target_frame_with_ring(snap, elapsed_secs, ring_phase)
    }

    fn target_frame_with_ring(&self, snap: &Snapshot, elapsed_secs: f32, ring_phase: f32) -> Frame {
        let rgb = Rgb::new;
        let (color, level) = match snap.phase {
            Phase::Connecting if self.theme == Theme::Darkbloom => (DARKBLOOM_BLUE, mix(0.15, 0.55, wave(elapsed_secs / 3.5))),
            Phase::Connecting => (rgb(1.0, 0.42, 0.0), mix(0.18, 0.58, wave(elapsed_secs / 3.2))),
            Phase::Attesting if self.theme == Theme::Darkbloom => (DARKBLOOM_BLUE, mix(0.22, 0.70, wave(elapsed_secs / 2.0))),
            Phase::Attesting => {
                let w = wave(elapsed_secs * 1.2);
                (rgb(0.58, 0.12, 1.0).lerp(rgb(0.0, 0.88, 1.0), w), mix(0.80, 1.0, w))
            }
            Phase::Idle => self.idle(elapsed_secs),
            Phase::Active => self.active(ring_phase, unit(snap.traffic_intensity)),
        };
        let (color, level) = match snap.burst {
            Some((kind, age)) if (0.0..kind.duration_secs()).contains(&age) => {
                self.apply_burst(kind, age / kind.duration_secs(), color, level)
            }
            _ => (color, level),
        };
        Frame::new(color, if self.theme == Theme::Darkbloom { level } else { perceptual_brightness(level) })
    }

    fn apply_burst(&self, kind: BurstKind, progress: f32, base_color: Rgb, base_level: f32) -> (Rgb, f32) {
        let rgb = Rgb::new;
        let darkbloom = self.theme == Theme::Darkbloom;
        let (color, level, blend) = match kind {
            BurstKind::Arrival => {
                let color = if darkbloom { darkbloom_core_color(1.0) } else { rgb(0.35, 0.94, 1.0) };
                (color, 1.0, attack_decay(progress))
            }
            BurstKind::TokenPulse if darkbloom => return (base_color, base_level),
            BurstKind::TokenPulse => {
                let bell = (PI * progress).sin();
                return (base_color.lerp(rgb(0.18, 0.95, 1.0), 0.40 * bell), mix(base_level, 1.0, bell));
            }
            BurstKind::Receipt => {
                let color = match self.theme {
                    Theme::Darkbloom => darkbloom_core_color(1.0),
                    Theme::Aurora => rgb(0.10, 1.0, 0.72),
                    Theme::Ocean => rgb(0.05, 1.0, 0.78),
                    Theme::Ember => rgb(0.0, 1.0, 0.56),
                };
                (color, 1.0, attack_decay(progress))
            }
            BurstKind::Error if darkbloom => (DARKBLOOM_BLUE, 0.05, wave(progress * 2.0)),
            BurstKind::Error => (rgb(1.0, 0.10, 0.06), 0.95, (TAU * progress).sin().abs()),
        };
        (base_color.lerp(color, blend), mix(base_level, level, blend))
    }

    pub fn step(&mut self, snap: &Snapshot, elapsed_secs: f32, dt_secs: f32) -> Frame {
        let dt = dt_secs.max(0.0);
        if snap.phase == Phase::Active {
            self.ring_phase = (self.ring_phase + dt * self.active_freq(unit(snap.traffic_intensity))).rem_euclid(1.0);
        }
        let target = self.target_frame_with_ring(snap, elapsed_secs, self.ring_phase);
        let frame = self.previous.map_or(target, |prev| {
            let darkbloom = self.theme == Theme::Darkbloom;
            let visible_burst = snap.burst.is_some_and(|(kind, _)| !darkbloom || kind != BurstKind::TokenPulse);
            let tau = if darkbloom {
                match snap.phase {
                    _ if visible_burst => 0.025,
                    Phase::Active => 0.035,
                    Phase::Idle => 0.28,
                    Phase::Connecting | Phase::Attesting => 0.16,
                }
            } else if snap.phase == Phase::Active || visible_burst || target.brightness > prev.brightness {
                0.04
            } else {
                0.20
            };
            prev.lerp(target, 1.0 - (-dt / tau).exp())
        });
        self.previous = Some(frame);
        frame
    }
}

#[derive(Debug, Default)]
struct InnerState {
    base_phase: Phase,
    leased: bool,
    active_jobs: usize,
    queued_jobs: usize,
    gpu_busy_pct: u8,
    explicit_active: bool,
    explicit_intensity: f32,
    burst: Option<(BurstKind, Instant)>,
    last_token: Option<Instant>,
}

impl InnerState {
    fn burst_at(&self, now: Instant) -> Option<(BurstKind, f32)> {
        let (kind, start) = self.burst?;
        let age = now.saturating_duration_since(start).as_secs_f32();
        (age < kind.duration_secs()).then_some((kind, age))
    }

    fn trigger(&mut self, kind: BurstKind, now: Instant) {
        if kind == BurstKind::TokenPulse {
            if self.last_token.is_some_and(|last| now.duration_since(last) < Duration::from_millis(180))
                || self.burst_at(now).is_some_and(|(kind, _)| kind != BurstKind::TokenPulse)
            {
                return;
            }
            self.last_token = Some(now);
        }
        self.burst = Some((kind, now));
    }
}

#[derive(Debug, Clone, Default)]
pub struct LedHandle(Arc<Mutex<InnerState>>);

impl LedHandle {
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, InnerState> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn set_connecting(&self) {
        let mut state = self.state();
        state.base_phase = Phase::Connecting;
        state.leased = false;
        state.gpu_busy_pct = 0;
        state.burst = None;
        state.last_token = None;
    }

    pub fn set_attesting(&self) {
        self.state().base_phase = Phase::Attesting;
    }

    pub fn set_leased(&self) {
        self.state().leased = true;
    }

    pub fn set_traffic_intensity(&self, intensity: f32) {
        self.state().explicit_intensity = unit(intensity);
    }

    pub fn set_phase_active(&self, active: bool) {
        self.state().explicit_active = active;
    }

    pub fn update_gpu_busy(&self, pct: Option<i64>) {
        self.state().gpu_busy_pct = pct.unwrap_or_default().clamp(0, 100) as u8;
    }

    pub fn trigger_burst(&self, kind: BurstKind) {
        self.state().trigger(kind, Instant::now());
    }

    pub fn job_queued(&self) -> JobLedGuard {
        let mut state = self.state();
        if state.queued_jobs == 0 && state.active_jobs == 0 {
            state.trigger(BurstKind::Arrival, Instant::now());
        }
        state.queued_jobs += 1;
        JobLedGuard { handle: self.clone(), stage: JobStage::Queued, outcome: None }
    }

    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let state = self.state();
        let phase = if state.active_jobs > 0 || state.queued_jobs > 0 || state.explicit_active {
            Phase::Active
        } else if state.leased {
            Phase::Idle
        } else {
            state.base_phase
        };
        // A watcher can supply the baseline directly; jobs and GPU load add to it.
        let traffic_intensity = unit(
            state.explicit_intensity
                + 0.25 * state.active_jobs as f32
                + 0.12 * state.queued_jobs as f32
                + 0.50 * f32::from(state.gpu_busy_pct) / 100.0,
        );
        Snapshot {
            phase,
            active_jobs: state.active_jobs,
            queued_jobs: state.queued_jobs,
            gpu_busy_pct: state.gpu_busy_pct,
            traffic_intensity,
            burst: state.burst_at(now),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum JobStage {
    Queued,
    Running,
    Finished,
}

#[derive(Debug)]
pub struct JobLedGuard {
    handle: LedHandle,
    stage: JobStage,
    outcome: Option<bool>,
}

impl JobLedGuard {
    pub fn mark_running(&mut self) {
        if self.stage == JobStage::Queued {
            let mut state = self.handle.state();
            state.queued_jobs -= 1;
            state.active_jobs += 1;
            state.trigger(BurstKind::Arrival, Instant::now());
            self.stage = JobStage::Running;
        }
    }

    pub fn progress(&self) {
        if self.stage != JobStage::Finished {
            self.handle.trigger_burst(BurstKind::TokenPulse);
        }
    }

    pub fn mark_done(&mut self) {
        self.outcome = Some(true);
        self.finish();
    }

    pub fn mark_failed(&mut self) {
        self.outcome = Some(false);
        self.finish();
    }

    fn finish(&mut self) {
        let mut state = self.handle.state();
        match self.stage {
            JobStage::Queued => state.queued_jobs -= 1,
            JobStage::Running => state.active_jobs -= 1,
            JobStage::Finished => return,
        }
        self.stage = JobStage::Finished;
        if let Some(success) = self.outcome {
            state.trigger(if success { BurstKind::Receipt } else { BurstKind::Error }, Instant::now());
        }
    }
}

impl Drop for JobLedGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

pub async fn run_animator(dir: PathBuf, theme: Theme, handle: LedHandle, restore_on_exit: bool, shutdown: CancellationToken, log: Logger) {
    let opened = (|| {
        let hw = LedHardware::open(&dir)?;
        for name in ["multi_intensity", "brightness"] {
            OpenOptions::new().write(true).open(dir.join(name))?;
        }
        Ok::<_, io::Error>(hw)
    })();
    let mut hw = match opened {
        Ok(hw) => hw,
        Err(e) => {
            logf!(log, "halo led: {} unavailable; continuing without light bar ({e})", dir.display());
            return;
        }
    };
    let mut choreographer = Choreographer::new(theme);
    let start = Instant::now();
    let mut previous = start;
    let mut tick = tokio::time::interval(FRAME_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut logged_error = false;
    let mut first_frame = true;
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = tick.tick() => {}
        }
        let now = Instant::now();
        let frame = choreographer.step(&handle.snapshot(now), (now - start).as_secs_f32(), (now - previous).as_secs_f32());
        previous = now;
        let result = hw.apply(frame);
        if let Err(e) = result {
            if first_frame
                && matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem | io::ErrorKind::NotFound)
            {
                logf!(log, "halo led: {} unavailable; continuing without light bar ({e})", dir.display());
                break;
            }
            if !logged_error {
                logf!(log, "halo led: write failed at {} ({e}); retrying", dir.display());
                logged_error = true;
            }
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
        first_frame = false;
    }
    if restore_on_exit {
        let _ = hw.restore();
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LlamaMetrics {
    pub requests_processing: f64,
    pub requests_deferred: f64,
    pub tokens_predicted_total: f64,
    pub prompt_tokens_total: f64,
}

pub fn parse_llama_metrics(body: &str) -> LlamaMetrics {
    let mut metrics = LlamaMetrics::default();
    for line in body.lines().map(str::trim_start).filter(|line| !line.starts_with('#')) {
        let Some((sample, rest)) = line.split_once(|c: char| c.is_whitespace() || c == '{') else { continue };
        let value_text = if line.get(sample.len()..).is_some_and(|tail| tail.starts_with('{')) {
            // Quoted label values may contain whitespace or closing braces.
            let (mut quoted, mut escaped) = (false, false);
            let end = rest.char_indices().find_map(|(i, c)| {
                if escaped {
                    escaped = false;
                } else if quoted && c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    quoted = !quoted;
                } else if c == '}' && !quoted {
                    return Some(i + 1);
                }
                None
            });
            let Some(values) = end.and_then(|i| rest.get(i..)) else { continue };
            values
        } else {
            rest
        };
        let Some(value) = value_text.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).filter(|n| n.is_finite()) else {
            continue;
        };
        match sample.strip_prefix("llamacpp:").unwrap_or(sample) {
            "requests_processing" => metrics.requests_processing += value,
            "requests_deferred" => metrics.requests_deferred += value,
            "tokens_predicted_total" => metrics.tokens_predicted_total += value,
            "prompt_tokens_total" => metrics.prompt_tokens_total += value,
            _ => {}
        }
    }
    metrics
}

const MAX_METRICS_RESPONSE: usize = 512 * 1024;

pub async fn fetch_llama_metrics(addr: &str) -> io::Result<LlamaMetrics> {
    let authority = addr.strip_prefix("http://").unwrap_or(addr);
    let invalid_addr = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
    let (host, port) = authority.rsplit_once(':').ok_or_else(|| invalid_addr("expected a loopback host and port"))?;
    let port: u16 = port.parse().map_err(|_| invalid_addr("invalid llama metrics port"))?;
    let loopback = match host {
        "127.0.0.1" | "localhost" => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        "[::1]" => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        _ => return Err(invalid_addr("llama metrics host must be 127.0.0.1, localhost or [::1]")),
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = if host == "localhost" {
            match TcpStream::connect((loopback, port)).await {
                Ok(stream) => stream,
                Err(_) => TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).await?,
            }
        } else {
            TcpStream::connect((loopback, port)).await?
        };
        stream.write_all(format!("GET /metrics HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        let reader = BufReader::new(stream.take(MAX_METRICS_RESPONSE as u64 + 1));
        read_http_metrics(reader).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "llama metrics timed out"))?
}

fn consume_budget(budget: &mut usize, size: usize) -> io::Result<()> {
    *budget = budget.checked_sub(size).ok_or_else(|| invalid("llama metrics response exceeds 512 KiB"))?;
    Ok(())
}

async fn read_http_line(reader: &mut (impl AsyncBufRead + Unpin), budget: &mut usize) -> io::Result<String> {
    let mut line = String::new();
    consume_budget(budget, reader.read_line(&mut line).await?)?;
    line.truncate(line.strip_suffix("\r\n").ok_or_else(|| invalid("incomplete llama metrics HTTP line"))?.len());
    Ok(line)
}

async fn read_http_metrics(mut reader: impl AsyncBufRead + Unpin) -> io::Result<LlamaMetrics> {
    let mut budget = MAX_METRICS_RESPONSE;
    let status = read_http_line(&mut reader, &mut budget).await?;
    let mut status = status.split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
        return Err(invalid("llama metrics did not return HTTP 200"));
    }
    let mut chunked = false;
    let mut length = None;
    loop {
        let line = read_http_line(&mut reader, &mut budget).await?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else { return Err(invalid("invalid llama metrics HTTP header")) };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(invalid("unsupported llama metrics transfer encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().map_err(|_| invalid("invalid llama metrics content length"))?);
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let line = read_http_line(&mut reader, &mut budget).await?;
            let size = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|_| invalid("invalid HTTP chunk size"))?;
            if size == 0 {
                while !read_http_line(&mut reader, &mut budget).await?.is_empty() {}
                break;
            }
            consume_budget(&mut budget, size)?;
            if (&mut reader).take(size as u64).read_to_end(&mut body).await? != size {
                return Err(invalid("truncated HTTP chunk"));
            }
            if !read_http_line(&mut reader, &mut budget).await?.is_empty() {
                return Err(invalid("missing HTTP chunk delimiter"));
            }
        }
    } else if let Some(length) = length {
        consume_budget(&mut budget, length)?;
        if reader.take(length as u64).read_to_end(&mut body).await? != length {
            return Err(invalid("truncated llama metrics body"));
        }
    } else {
        consume_budget(&mut budget, reader.read_to_end(&mut body).await?)?;
    }
    Ok(parse_llama_metrics(std::str::from_utf8(&body).map_err(|_| invalid("llama metrics body is not UTF-8"))?))
}

fn valid_iface(iface: &str) -> bool {
    !iface.is_empty()
        && !matches!(iface, "." | "..")
        && !iface.contains("..")
        && !iface.contains(['/', '\\', ':'])
        && !iface.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn read_net_bytes(net_class: &Path, iface: &str) -> io::Result<(u64, u64)> {
    if !valid_iface(iface) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a plain interface name"));
    }
    let stats = net_class.join(iface).join("statistics");
    Ok((read_number(&stats.join("rx_bytes"))?, read_number(&stats.join("tx_bytes"))?))
}

pub fn net_intensity(bytes_per_sec: f64, threshold_bps: f64, peak_bps: f64) -> f32 {
    if !bytes_per_sec.is_finite() || !threshold_bps.is_finite() || threshold_bps <= 0.0 || bytes_per_sec < threshold_bps {
        return 0.0;
    }
    if !peak_bps.is_finite() || peak_bps <= threshold_bps || bytes_per_sec >= peak_bps {
        return 1.0;
    }
    let scaled = (bytes_per_sec.ln() - threshold_bps.ln()) / (peak_bps.ln() - threshold_bps.ln());
    0.15 + 0.85 * unit(scaled as f32)
}

pub fn default_net_iface(net_class: &Path) -> Option<String> {
    fs::read_dir(net_class)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if name == "lo" || !valid_iface(&name) || fs::read_to_string(entry.path().join("operstate")).ok()?.trim() != "up" {
                return None;
            }
            let priority = if name.starts_with("wl") {
                0
            } else if name.starts_with("en") || name.starts_with("eth") {
                1
            } else {
                2
            };
            Some((priority, name))
        })
        .min()
        .map(|(_, name)| name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    // db-node has no tempfile dependency. Atomic directory creation protects
    // these fixtures from collisions with sibling tests and stale directories.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            loop {
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!("dbnode-led-{}-{id}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create LED fixture: {e}"),
                }
            }
        }

        fn led(index: &str, max: &str, maxima: Option<&str>) -> Self {
            let dir = Self::new();
            for (name, value) in [("multi_index", index), ("max_brightness", max), ("multi_intensity", "7 8 9\n"), ("brightness", "13\n")] {
                fs::write(dir.0.join(name), value).unwrap();
            }
            if let Some(maxima) = maxima {
                fs::write(dir.0.join("multi_max_intensity"), maxima).unwrap();
            }
            dir
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hardware_scales_and_deduplicates_quantized_frames() {
        let dir = TempDir::led("red green blue", "100", Some("100 100 100"));
        let mut hw = LedHardware::open(&dir.0).unwrap();
        let frame = Frame::new(Rgb::new(0.0, 0.48, 1.0), 0.95);
        assert!(hw.apply(frame).unwrap());
        assert_eq!(fs::read_to_string(dir.0.join("multi_intensity")).unwrap(), "0 46 95\n");
        assert_eq!(fs::read_to_string(dir.0.join("brightness")).unwrap(), "100\n");
        let same = Frame::new(Rgb::new(0.001, 0.481, 1.0), 0.949);
        assert!(!hw.apply(same).unwrap());

        // A different spelling of the same value makes an extra brightness write observable.
        let brightness = dir.0.join("brightness");
        fs::write(&brightness, "0100\n").unwrap();
        let off = Frame::new(Rgb::new(1.0, 0.0, 0.0), 0.0);
        assert!(hw.apply(off).unwrap());
        assert!(!hw.apply(off).unwrap());
        assert_eq!(fs::read_to_string(dir.0.join("multi_intensity")).unwrap(), "0 0 0\n");
        assert_eq!(fs::read_to_string(&brightness).unwrap(), "0100\n");

        hw.restore().unwrap();
        let info = hw.info().unwrap();
        assert_eq!(info.multi_intensity, [7, 8, 9]);
        assert_eq!(info.brightness, 13);
        assert_eq!(hw.applied.as_ref(), Some(&hw.saved));
        assert!(hw.apply(off).unwrap());
        assert_eq!(fs::read_to_string(brightness).unwrap(), "100\n");
    }

    #[test]
    fn hardware_maps_reordered_channels_with_distinct_maxima() {
        let dir = TempDir::led("blue red green", "255", Some("200 100 255"));
        let mut hw = LedHardware::open(&dir.0).unwrap();
        assert!(hw.apply(Frame::new(Rgb::new(0.5, 0.5, 1.0), 0.95)).unwrap());
        let info = hw.info().unwrap();
        assert_eq!(info.channels, ["blue", "red", "green"]);
        assert_eq!(info.channel_maxima, [200, 100, 255]);
        assert_eq!(info.multi_intensity, [190, 47, 121]);
        assert_eq!(info.brightness, 255);
        hw.apply_raw(400, 73, 999, 600).unwrap();
        let info = hw.info().unwrap();
        assert_eq!(info.multi_intensity, [200, 100, 73]);
        assert_eq!(info.brightness, 255);
        hw.apply_raw(20, 30, 40, 0).unwrap();
        assert_eq!(hw.info().unwrap().multi_intensity, [40, 20, 30]);
        hw.restore().unwrap();
        assert_eq!(hw.info().unwrap().multi_intensity, [7, 8, 9]);
    }

    #[test]
    fn hardware_falls_back_to_brightness_and_rejects_invalid_devices() {
        let dir = TempDir::led("red green blue", "255", None);
        let mut hw = LedHardware::open(&dir.0).unwrap();
        assert!(hw.apply(Frame::new(Rgb::new(0.5, 0.25, 1.0), 1.0)).unwrap());
        assert_eq!(hw.info().unwrap().multi_intensity, [128, 64, 255]);
        assert_eq!(LedHardware::open(&dir.0.join("missing")).unwrap_err().kind(), io::ErrorKind::NotFound);
        for (index, max) in [("red neon blue", "100"), ("red green blue", "0")] {
            let dir = TempDir::led(index, max, None);
            assert_eq!(LedHardware::open(&dir.0).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn hardware_retries_same_frame_after_partial_write() {
        let dir = TempDir::led("red green blue", "100", None);
        let mut hw = LedHardware::open(&dir.0).unwrap();
        let brightness = dir.0.join("brightness");
        fs::remove_file(&brightness).unwrap();
        let frame = Frame::new(Rgb::new(0.0, 0.48, 1.0), 0.95);
        assert_eq!(hw.apply(frame).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read_to_string(dir.0.join("multi_intensity")).unwrap(), "0 46 95\n");
        fs::write(brightness, "13\n").unwrap();
        assert!(hw.apply(frame).unwrap());
        assert_eq!(hw.info().unwrap().brightness, 100);
    }

    fn near(actual: f32, expected: f32) {
        assert!((actual - expected).abs() < 0.0001, "{actual} != {expected}");
    }

    fn assert_darkbloom_hue(frame: Frame) {
        let Rgb { r, g, b } = frame.rgb;
        assert_eq!(b, 1.0);
        assert!(r < b);
        near((g - r) / (b - r), (DARKBLOOM_BLUE.g - DARKBLOOM_BLUE.r) / (DARKBLOOM_BLUE.b - DARKBLOOM_BLUE.r));
    }

    #[test]
    fn darkbloom_keeps_brand_hue_through_every_cue() {
        let mut choreo = Choreographer::new(Theme::Darkbloom);
        for phase in [Phase::Connecting, Phase::Attesting, Phase::Idle, Phase::Active] {
            for intensity in [-1.0, 0.0, 0.25, 0.5, 0.75, 1.0, 2.0, f32::NAN] {
                for i in 0..250 {
                    let elapsed = i as f32 * 0.04;
                    let mut snap = Snapshot { phase, traffic_intensity: intensity, ..Snapshot::default() };
                    let base = choreo.target_frame(&snap, elapsed);
                    assert_darkbloom_hue(base);
                    assert_darkbloom_hue(choreo.step(&snap, elapsed, 0.04));
                    for kind in [BurstKind::Arrival, BurstKind::TokenPulse, BurstKind::Receipt, BurstKind::Error] {
                        snap.burst = Some((kind, kind.duration_secs() * i as f32 / 250.0));
                        let frame = choreo.target_frame(&snap, elapsed);
                        assert_darkbloom_hue(frame);
                        assert_darkbloom_hue(choreo.step(&snap, elapsed, 0.04));
                        if kind == BurstKind::TokenPulse {
                            assert_eq!(frame, base);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn darkbloom_idle_is_steady_for_ten_seconds() {
        let mut choreo = Choreographer::new(Theme::Darkbloom);
        let snap = Snapshot { phase: Phase::Idle, ..Snapshot::default() };
        for i in 0..=250 {
            assert_eq!(choreo.step(&snap, i as f32 * 0.04, 0.04), Frame::new(DARKBLOOM_BLUE, 0.52));
        }
    }

    #[test]
    fn darkbloom_processing_surges_from_a_rich_floor_to_a_luminous_crest() {
        for (intensity, frequency) in [(0.0, 0.83), (0.5, 1.005), (1.0, 1.18)] {
            let mut choreo = Choreographer::new(Theme::Darkbloom);
            let snap = Snapshot { phase: Phase::Active, traffic_intensity: intensity, ..Snapshot::default() };
            near(choreo.active_freq(intensity), frequency);
            assert_eq!(choreo.target_frame(&snap, 0.0), Frame::new(DARKBLOOM_BLUE, 0.16));
            let mut peak = (0.0, Frame::new(DARKBLOOM_BLUE, 0.0));
            for i in 0..100 {
                let time = i as f32 * 0.04;
                let frame = choreo.step(&snap, time, if i == 0 { 0.0 } else { 0.04 });
                assert!(frame.brightness >= 0.15, "frame at {time}s: {frame:?}");
                let phase = time * frequency - 1.0;
                if (0.0..1.0).contains(&phase) && frame.brightness > peak.1.brightness {
                    peak = (phase, frame);
                }
            }
            let (phase, crest) = peak;
            assert!((0.28..0.42).contains(&phase) && crest.brightness > 0.96, "peak at {phase}: {crest:?}");
            assert!(crest.rgb.r > DARKBLOOM_BLUE.r);
        }
    }

    #[test]
    fn darkbloom_boot_cues_reach_their_brightness_endpoints() {
        let choreo = Choreographer::new(Theme::Darkbloom);
        for (phase, time, level) in [
            (Phase::Connecting, 0.0, 0.15),
            (Phase::Connecting, 1.75, 0.55),
            (Phase::Connecting, 3.5, 0.15),
            (Phase::Attesting, 0.0, 0.22),
            (Phase::Attesting, 1.0, 0.70),
            (Phase::Attesting, 2.0, 0.22),
        ] {
            near(choreo.target_frame(&Snapshot { phase, ..Snapshot::default() }, time).brightness, level);
        }
    }

    #[test]
    fn darkbloom_bursts_bloom_and_errors_dip_twice() {
        let choreo = Choreographer::new(Theme::Darkbloom);
        let mut snap = Snapshot { phase: Phase::Idle, ..Snapshot::default() };
        for (kind, duration) in [(BurstKind::Arrival, 0.18), (BurstKind::Receipt, 0.80)] {
            near(kind.duration_secs(), duration);
            for (progress, level, red) in [(0.0, 0.52, 0.043), (0.2, 1.0, 0.25354), (0.6, 0.76, 0.14827), (1.0, 0.52, 0.043)] {
                snap.burst = Some((kind, duration * progress));
                let frame = choreo.target_frame(&snap, 0.0);
                near(frame.brightness, level);
                near(frame.rgb.r, red);
            }
        }
        near(BurstKind::TokenPulse.duration_secs(), 0.20);
        near(BurstKind::Error.duration_secs(), 0.70);
        for (progress, level) in [(0.0, 0.52), (0.25, 0.05), (0.5, 0.52), (0.75, 0.05), (1.0, 0.52)] {
            snap.burst = Some((BurstKind::Error, 0.70 * progress));
            near(choreo.target_frame(&snap, 0.0).brightness, level);
        }
    }

    #[test]
    fn themes_are_distinct_and_frames_stay_normalized() {
        assert_eq!(Theme::parse(" DARKBLOOM "), Some(Theme::default()));
        assert_eq!(Theme::parse("unknown"), None);
        let mut idle_colors = Vec::new();
        for (theme, freq, crest) in
            [(Theme::Darkbloom, 0.83, 0.35), (Theme::Aurora, 0.55, 0.22), (Theme::Ocean, 0.60, 0.22), (Theme::Ember, 0.80, 0.22)]
        {
            assert_eq!(Theme::parse(theme.as_str()), Some(theme));
            let choreo = Choreographer::new(theme);
            let idle = choreo.target_frame(&Snapshot { phase: Phase::Idle, ..Snapshot::default() }, 0.0);
            assert!(!idle_colors.contains(&idle.rgb));
            assert!(idle.brightness > 0.0 && idle.rgb.b > idle.rgb.r && idle.rgb.b > idle.rgb.g);
            idle_colors.push(idle.rgb);
            let active = Snapshot { phase: Phase::Active, ..Snapshot::default() };
            assert!(choreo.target_frame(&active, 0.0).brightness < 0.35);
            assert!(choreo.target_frame(&active, crest / freq).brightness > 0.90);
            for phase in [Phase::Connecting, Phase::Attesting, Phase::Idle, Phase::Active] {
                for intensity in [-1.0, 0.0, 0.42, 1.0, 2.0, f32::NAN] {
                    for i in 0..150 {
                        let t = i as f32 * 0.04;
                        let snap =
                            Snapshot { phase, traffic_intensity: intensity, burst: Some((BurstKind::Receipt, t)), ..Snapshot::default() };
                        let frame = choreo.target_frame(&snap, t);
                        for value in [frame.rgb.r, frame.rgb.g, frame.rgb.b, frame.brightness] {
                            assert!((0.0..=1.0).contains(&value));
                        }
                    }
                }
            }
        }
        assert_eq!(Rgb::new(f32::NAN, -3.0, 2.0), Rgb { r: 0.0, g: 0.0, b: 1.0 });
        assert_eq!(Frame::new(Rgb::new(0.0, 0.0, 0.0), f32::NAN).brightness, 0.0);
    }

    #[test]
    fn changing_load_preserves_forward_ring_motion() {
        let mut choreo = Choreographer::new(Theme::Darkbloom);
        let mut snap = Snapshot { phase: Phase::Active, ..Snapshot::default() };
        let reference = Choreographer::new(Theme::Darkbloom);
        let alpha = 1.0 - (-0.04_f32 / 0.035).exp();
        let first_phase = 0.12 * 0.83;
        let heavy_phase = first_phase + 0.04 * 1.18;
        let light_phase = heavy_phase + 0.04 * 0.83;
        let first = choreo.step(&snap, 20.0, 0.12);
        near(first.brightness, reference.target_frame(&snap, first_phase / 0.83).brightness);
        snap.traffic_intensity = 1.0;
        let brighter = choreo.step(&snap, 20.04, 0.04);
        let heavy = reference.target_frame(&snap, heavy_phase / 1.18);
        near(brighter.brightness, mix(first.brightness, heavy.brightness, alpha));
        assert_eq!(choreo.step(&snap, 20.04, -1.0), brighter);
        snap.traffic_intensity = 0.0;
        let next = choreo.step(&snap, 20.08, 0.04);
        let light = reference.target_frame(&snap, light_phase / 0.83);
        near(next.brightness, mix(brighter.brightness, light.brightness, alpha));
    }

    #[test]
    fn step_attacks_quickly_and_glides_to_idle_even_during_token_pulses() {
        let mut choreo = Choreographer::new(Theme::Darkbloom);
        let mut with_token = Choreographer::new(Theme::Darkbloom);
        let mut snap = Snapshot { phase: Phase::Idle, ..Snapshot::default() };
        let idle = choreo.step(&snap, 0.0, 0.0);
        assert_eq!(with_token.step(&snap, 0.0, 0.0), idle);
        snap.burst = Some((BurstKind::Receipt, 0.16));
        let bright = choreo.step(&snap, 0.0, 0.04);
        near(bright.brightness, mix(idle.brightness, 1.0, 1.0 - (-0.04_f32 / 0.025).exp()));
        assert_eq!(with_token.step(&snap, 0.0, 0.04), bright);
        snap.burst = None;
        let settling = choreo.step(&snap, 0.0, 0.04);
        near(settling.brightness, mix(bright.brightness, idle.brightness, 1.0 - (-0.04_f32 / 0.28).exp()));
        snap.burst = Some((BurstKind::TokenPulse, 0.1));
        assert_eq!(with_token.step(&snap, 0.0, 0.04), settling);
        near(choreo.step(&snap, 0.0, 2.5).brightness, idle.brightness);
    }

    #[test]
    fn job_lifecycle_and_drop_keep_counts_balanced() {
        let led = LedHandle::new();
        let snapshot = || led.snapshot(Instant::now());
        assert_eq!(snapshot().phase, Phase::Connecting);
        led.set_attesting();
        assert_eq!(snapshot().phase, Phase::Attesting);
        led.set_leased();
        assert_eq!(snapshot().phase, Phase::Idle);

        let mut first = led.job_queued();
        let second = led.job_queued();
        assert_eq!(snapshot().queued_jobs, 2);
        assert_eq!(snapshot().phase, Phase::Active);
        assert_eq!(snapshot().burst.map(|(kind, _)| kind), Some(BurstKind::Arrival));
        first.mark_running();
        first.mark_running();
        assert_eq!((snapshot().active_jobs, snapshot().queued_jobs), (1, 1));
        let light = snapshot().traffic_intensity;
        led.update_gpu_busy(Some(120));
        assert_eq!(snapshot().gpu_busy_pct, 100);
        assert!(snapshot().traffic_intensity > light);
        first.mark_done();
        first.mark_failed();
        assert_eq!(snapshot().burst.map(|(kind, _)| kind), Some(BurstKind::Receipt));
        drop(first);
        drop(second);
        assert_eq!((snapshot().active_jobs, snapshot().queued_jobs), (0, 0));
        assert_eq!(snapshot().phase, Phase::Idle);

        let mut job = led.job_queued();
        job.mark_failed();
        assert_eq!(snapshot().queued_jobs, 0);
        assert_eq!(snapshot().burst.map(|(kind, _)| kind), Some(BurstKind::Error));
        let mut cancelled = led.job_queued();
        cancelled.mark_running();
        drop(cancelled);
        assert_eq!(snapshot().active_jobs, 0);
        assert_eq!(snapshot().phase, Phase::Idle);
        assert!(led.snapshot(Instant::now() + Duration::from_secs(1)).burst.is_none());
    }

    #[test]
    fn token_pulses_are_throttled_and_yield_to_other_bursts() {
        let mut state = InnerState::default();
        let start = Instant::now();
        state.trigger(BurstKind::TokenPulse, start);
        state.trigger(BurstKind::TokenPulse, start + Duration::from_millis(179));
        assert_eq!(state.burst, Some((BurstKind::TokenPulse, start)));
        let next = start + Duration::from_millis(180);
        state.trigger(BurstKind::TokenPulse, next);
        assert_eq!(state.burst, Some((BurstKind::TokenPulse, next)));
        state.trigger(BurstKind::Receipt, next);
        state.trigger(BurstKind::TokenPulse, next + Duration::from_millis(200));
        assert_eq!(state.burst, Some((BurstKind::Receipt, next)));
    }

    #[test]
    fn metrics_read_numeric_samples_and_ignore_unrelated_lines() {
        let metrics = parse_llama_metrics(
            "# HELP llamacpp:requests_processing Requests\n\
             llamacpp:requests_processing{slot=\"worker } 1\"} 2e0\n\
             llamacpp:requests_processing{slot=\"worker 2\"} 1 1700000000\n\
             requests_deferred 0.5\n\
             llamacpp:tokens_predicted_total 1.25e3\n\
             prompt_tokens_total 8.7E+2\n\
             prompt_tokens_total malformed\n\
             prompt_tokens_total +Inf\n\
             other 1234\n",
        );
        assert_eq!(
            metrics,
            LlamaMetrics { requests_processing: 3.0, requests_deferred: 0.5, tokens_predicted_total: 1250.0, prompt_tokens_total: 870.0 }
        );
    }

    #[tokio::test]
    async fn fetch_metrics_accepts_framed_loopback_responses() {
        let body = "llamacpp:requests_processing 2\n";
        let length = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
        let oversized = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_METRICS_RESPONSE + 1);
        for (response, expected) in [(length, Some(2.0)), (chunked, Some(2.0)), (oversized, None)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = String::new();
                let mut reader = BufReader::new(&mut stream);
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).await.unwrap() > 0);
                    request.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                assert!(request.starts_with("GET /metrics HTTP/1.1\r\n"));
                stream.write_all(response.as_bytes()).await.unwrap();
                // Framed responses work even while the server keeps the TCP connection open.
                std::future::pending::<()>().await;
            });
            let metrics = fetch_llama_metrics(&format!("http://{addr}")).await;
            if let Some(expected) = expected {
                assert_eq!(metrics.unwrap().requests_processing, expected);
            } else {
                assert_eq!(metrics.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
        }
        for addr in ["http://example.com:80", "https://127.0.0.1:80", "127.0.0.1:80/metrics", "127.0.0.1:80\r\n"] {
            assert_eq!(fetch_llama_metrics(addr).await.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn counters_and_interface_selection_use_only_the_expected_sysfs_entries() {
        let dir = TempDir::new();
        for (iface, state) in [("lo", "up"), ("eth0", "up"), ("wlan1", "down"), ("wlp0s0", "up"), ("br0", "up")] {
            let path = dir.0.join(iface);
            fs::create_dir_all(path.join("statistics")).unwrap();
            fs::write(path.join("operstate"), state).unwrap();
            fs::write(path.join("statistics/rx_bytes"), "12\n").unwrap();
            fs::write(path.join("statistics/tx_bytes"), "34\n").unwrap();
        }
        assert_eq!(default_net_iface(&dir.0).as_deref(), Some("wlp0s0"));
        assert_eq!(read_net_bytes(&dir.0, "wlp0s0").unwrap(), (12, 34));
        fs::remove_dir_all(dir.0.join("wlp0s0")).unwrap();
        assert_eq!(default_net_iface(&dir.0).as_deref(), Some("eth0"));
        for iface in ["", ".", "..", "eth/0", "../eth0", "en..0"] {
            assert_eq!(read_net_bytes(&dir.0, iface).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        near(net_intensity(99.0, 100.0, 10_000.0), 0.0);
        near(net_intensity(100.0, 100.0, 10_000.0), 0.15);
        near(net_intensity(1000.0, 100.0, 10_000.0), 0.575);
        near(net_intensity(10_000.0, 100.0, 10_000.0), 1.0);
    }

    #[tokio::test]
    async fn animator_drives_active_blue_and_restores_on_shutdown() {
        let dir = TempDir::led("red green blue", "100", None);
        let stop = CancellationToken::new();
        let led = LedHandle::new();
        let animator = tokio::spawn(run_animator(dir.0.clone(), Theme::Darkbloom, led.clone(), true, stop.clone(), Logger::discard()));
        let hw = LedHardware::open(&dir.0).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !hw.info().is_ok_and(|info| {
                info.brightness == 100
                    && matches!(info.multi_intensity.as_slice(), [r, g, b] if *r <= 2 && *g <= 15 && (15..=55).contains(b))
            }) {
                tokio::time::sleep(FRAME_INTERVAL).await;
            }
            led.set_leased();
            let mut job = led.job_queued();
            job.mark_running();
            led.set_traffic_intensity(0.20);
            loop {
                if hw.info().is_ok_and(|info| {
                    info.brightness == 100 && matches!(info.multi_intensity.as_slice(), [r, g, b] if *r >= 18 && *g >= 37 && *b > 90)
                }) {
                    break;
                }
                tokio::time::sleep(FRAME_INTERVAL).await;
            }
        })
        .await
        .unwrap();
        stop.cancel();
        animator.await.unwrap();
        let info = hw.info().unwrap();
        assert_eq!(info.multi_intensity, [7, 8, 9]);
        assert_eq!(info.brightness, 13);
    }

    #[tokio::test]
    async fn animator_logs_once_and_returns_if_device_is_missing() {
        let dir = TempDir::new();
        let (log, lines) = Logger::memory("");
        run_animator(dir.0.join("missing"), Theme::Darkbloom, LedHandle::new(), true, CancellationToken::new(), log).await;
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines.first().unwrap().contains("unavailable; continuing without light bar"));
    }
}
