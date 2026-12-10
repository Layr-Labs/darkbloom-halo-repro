//! dbnode is the Darkbloom provider agent for AMD machines.
//!
//! ```text
//! dbnode run       -tpm /dev/tpmrm0 -coordinator wss://… [-ca-cert ca.pem] -token T -engine comfy \
//!                  [-engine-recycle /run/dbnode-engine/control [-engine-warmup=false]] …
//! dbnode identity  -tpm /dev/tpmrm0          (needs root or the tss group on a real TPM)
//! ```
//!
//! Development-only (swtpm; refuses a hardware TPM):
//!
//! ```text
//! dbnode devca     -out devca/
//! dbnode provision -tpm swtpm:unix:/run/…/swtpm.sock -ca devca/
//! dbnode simboot   -tpm swtpm:unix:… -out eventlog.bin -kernel … -initrd … -cmdline-from-proc
//! ```

#![forbid(unsafe_code)]

use db_cli::goflag::FlagSet;
use db_cli::{cli_args, die, proc_cmdline};
use db_engine::Engine;
use db_log::{Logger, logf};
use db_node::led::{self, BurstKind, LedHandle, LedHardware, Theme};
use db_tpmdev::Device;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const TOOL: &str = "dbnode";

fn fail(msg: impl std::fmt::Display) -> ! {
    die(TOOL, msg)
}

fn main() {
    db_tls::install_default_provider();
    let args = cli_args();
    let Some((cmd, rest)) = args.split_first() else {
        fail("usage: dbnode run|identity|led|devca|provision|simboot [flags]");
    };
    match cmd.as_str() {
        "run" => run(rest),
        "identity" => identity(rest),
        "led" => led(rest),
        "devca" => {
            let mut fs = FlagSet::new("devca");
            fs.string("out", "devca", "directory");
            fs.parse_or_exit(rest);
            let out = fs.str("out");
            db_devca::create_dev_ca(Path::new(&out)).unwrap_or_else(|e| fail(e));
            println!("dev CA written to {out} (NOT AMD; verifiers accept it only with an explicit dev root)");
        }
        "provision" => {
            let mut fs = FlagSet::new("provision");
            fs.string("tpm", "", "swtpm spec").string("ca", "devca", "dev CA directory");
            fs.parse_or_exit(rest);
            let dev = open(&fs.str("tpm"));
            let ca = db_devca::load_dev_ca(Path::new(&fs.str("ca"))).unwrap_or_else(|e| fail(e));
            dev.provision_ek(&ca).unwrap_or_else(|e| fail(e));
            println!("dev EK certificate and ICA written to NV 0x01C0000A / 0x01C00100");
        }
        "simboot" => simulate(rest),
        other => fail(format!("unknown command {other:?}")),
    }
}

fn open(spec: &str) -> Arc<Device> {
    if spec.is_empty() {
        fail("-tpm is required (/dev/tpmrm0 or swtpm:unix:PATH)");
    }
    Device::open(spec).unwrap_or_else(|e| fail(e))
}

fn simulate(args: &[String]) {
    let mut fs = FlagSet::new("simboot");
    fs.string("tpm", "", "swtpm spec")
        .string("out", "eventlog.bin", "event log output")
        .string("bios", "LFGB0.03.03", "S-CRTM (BIOS) version to log")
        .string("shim", "/usr/lib/shim/shimx64.efi.signed", "shim")
        .string("sdboot", "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed", "systemd-boot")
        .string("kernel", "", "kernel")
        .string("initrd", "", "initrd")
        .string("cmdline", "", "kernel command line")
        .boolean("cmdline-from-proc", false, "use /proc/cmdline");
    fs.parse_or_exit(args);
    let mut cmdline = fs.str("cmdline");
    if fs.bool("cmdline-from-proc") {
        cmdline = proc_cmdline().unwrap_or_else(|e| fail(e));
    }
    let (kernel, initrd) = (fs.str("kernel"), fs.str("initrd"));
    if kernel.is_empty() || initrd.is_empty() || cmdline.is_empty() {
        fail("-kernel, -initrd and -cmdline are required");
    }
    let dev = open(&fs.str("tpm"));
    let (bios, shim, sdboot) = (fs.str("bios"), fs.str("shim"), fs.str("sdboot"));
    let log = dev
        .simulate_boot(|banks: &[u16]| {
            let mut a =
                db_simboot::Artifacts { bios_version: bios.clone(), secure_boot: true, cmdline: cmdline.clone(), ..Default::default() };
            for (name, path) in [("shimx64.efi", &shim), ("systemd-bootx64.efi", &sdboot), ("linux", &kernel)] {
                a.boot_apps.push(db_simboot::load_pe(name, Path::new(path), banks).map_err(|e| e.to_string())?);
            }
            a.initrd = db_simboot::hash_file(Path::new(&initrd), banks).map_err(|e| e.to_string())?;
            Ok(db_simboot::halo_plan(banks, &a))
        })
        .unwrap_or_else(|e| fail(e));
    let out = fs.str("out");
    std::fs::write(&out, &log).unwrap_or_else(|e| fail(format!("{out}: {e}")));
    println!("simulated Halo boot into swtpm; event log {out} ({} bytes)", log.len());
}

fn identity(args: &[String]) {
    let mut fs = FlagSet::new("identity");
    fs.string("tpm", "/dev/tpmrm0", "TPM");
    fs.parse_or_exit(args);
    let dev = open(&fs.str("tpm"));
    let end = dev.load_endorsement().unwrap_or_else(|e| fail(e));
    let cert = db_tpmattest::Certificate::parse(&end.cert_der).unwrap_or_else(|e| fail(format!("EK certificate: {e}")));
    println!("TPM mode:      {}", dev.mode().as_str());
    let kind = if end.ecc { "ECC P-256" } else { "RSA-2048" };
    let ou = cert.subject_ou.join(",");
    println!("EK ({kind}):  subject CN={:?} OU={ou:?} issuer {:?}", cert.subject_cn, cert.issuer_cn);
    for (i, der) in end.icas.iter().enumerate() {
        if let Ok(c) = db_tpmattest::Certificate::parse(der) {
            println!("on-chip ICA {i}: {:?} (issuer {:?})", c.subject_cn, c.issuer_cn);
        }
    }
    println!("provider ID:   {}", db_tpmattest::provider_id_from_ek(&end.ek.public_raw));
    let certifies = db_tpmattest::parse_ek_public(&end.ek.public_raw).ok().is_some_and(|k| cert.public_key.as_ref() == Some(&k.key));
    println!("EK certificate certifies the TPM's EK: {}", if certifies { "yes" } else { "NO" });
    dev.flush(&end.ek);
}

fn run(args: &[String]) {
    let mut fs = FlagSet::new("run");
    fs.string("tpm", "/dev/tpmrm0", "TPM")
        .string("event-log", "", "event log file (default: firmware log in securityfs; swtpm needs the simboot log)")
        .string("coordinator", "", "coordinator WebSocket URL, e.g. wss://coordinator.example/v1/provider/ws")
        .string("ca-cert", "", "PEM bundle: the only trust anchors for a wss:// coordinator (default: Mozilla's roots)")
        .string("token", "", "account pairing token")
        .string("token-file", "", "file holding the pairing token (Node OS: written once at pairing)")
        .string("engine", "comfy", "comfy, llama or fake")
        .string("boot-profile", "type1", "type1 or uki (must match coordinator PCR policy)")
        .string("llama-url", "http://127.0.0.1:8080", "llama-server loopback URL")
        .string("text-model-id", "qwen3-coder-30b-a3b-instruct-q4-k-m", "approved text model ID")
        .string("text-model", "", "approved GGUF file")
        .string("text-model-sha256", "", "expected GGUF SHA-256")
        .string("text-workflow", "", "approved fixed text workflow JSON")
        .int("text-max-tokens", 1024, "maximum generated text tokens")
        .string("comfy-url", "http://127.0.0.1:8190", "ComfyUI (loopback)")
        .string("comfy-out", "/dev/shm/dbpoc-engine/out", "ComfyUI output directory (tmpfs)")
        .string("models-dir", "/var/cache/models/comfyui", "model roots, comma separated (searched in order)")
        .string("comfy-commit", "unknown", "ComfyUI build identity")
        .string("hash-cache", "", "model hash cache (dev OS convenience)")
        .string(
            "engine-recycle",
            "",
            "engine control directory (run-engine.sh ENGINE_CONTROL_DIR): restart ComfyUI after every job, so each job runs in a fresh process",
        )
        .boolean("engine-warmup", true, "with -engine-recycle: one fixed warm-up generation after each restart (no consumer data)")
        .string(
            "display-dir",
            "",
            "booth display directory (kiosk images set /run/darkbloom/display): live snapshots are written to live.json there while it exists; empty disables",
        )
        .string(
            "display-manifest",
            db_node::live::DISPLAY_MANIFEST,
            "display asset manifest; when it exists its SHA-256 is attested so the release must approve the kiosk",
        )
        .string(
            "display-unit",
            "",
            "kiosk images: the kiosk's systemd unit, whose state (active, restarts) is sent as display telemetry; empty disables",
        )
        .string(
            "display-proof",
            "",
            "display proof images only: the kiosk's screen capture file, sent to the coordinator as each new capture appears; empty disables",
        )
        .string(
            "display-stderr",
            "",
            "kiosk images: the kiosk unit's stderr file, whose last 1024 printable bytes are sent with the kiosk state; empty disables",
        )
        .string("led-dir", led::DEFAULT_LED_DIR, "AMD Halo multicolor LED sysfs directory (empty disables; absent dir is ignored)")
        .string("led-theme", "darkbloom", "Halo LED color theme: darkbloom, aurora, ocean or ember")
        .string("kem", "", "job KEM (default X-Wing)");
    fs.parse_or_exit(args);
    let led_theme = parse_led_theme("-led-theme", &fs.str("led-theme"));
    let led_dir = Some(PathBuf::from(fs.str("led-dir"))).filter(|dir| !dir.as_os_str().is_empty());
    let mut token = zeroize::Zeroizing::new(fs.str("token"));
    let token_file = fs.str("token-file");
    if !token_file.is_empty() {
        let t = std::fs::read_to_string(&token_file).unwrap_or_else(|e| fail(format!("{token_file}: {e}")));
        token = zeroize::Zeroizing::new(t.trim().to_owned());
    }
    let coordinator = fs.str("coordinator");
    if coordinator.is_empty() || token.is_empty() {
        fail("-coordinator and -token (or -token-file) are required");
    }
    let ca = fs.str("ca-cert");
    let tls = if ca.is_empty() {
        None
    } else {
        if !coordinator.starts_with("wss://") {
            fail("-ca-cert needs a wss:// coordinator URL");
        }
        Some(Arc::new(db_tls::client_config_for(Some(Path::new(&ca))).unwrap_or_else(|e| fail(e))))
    };
    let recycle = fs.str("engine-recycle");
    if !recycle.is_empty() && !matches!(fs.str("engine").as_str(), "comfy" | "llama") {
        fail("-engine-recycle needs -engine comfy or llama");
    }
    let logger = Logger::stderr("dbnode ");
    let dev = open(&fs.str("tpm"));
    let event_log = fs.str("event-log");
    let elog = (!event_log.is_empty()).then(|| std::fs::read(&event_log).unwrap_or_else(|e| fail(format!("{event_log}: {e}"))));
    let att = Arc::new(
        match fs.str("boot-profile").as_str() {
            "type1" => db_node::Attester::new(dev, elog),
            "uki" => db_node::Attester::new_with_pcrs(dev, elog, &db_tpmattest::UKI_PCRS),
            other => fail(format!("unknown boot profile {other:?}")),
        }
        .unwrap_or_else(|e| fail(e)),
    );
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| fail(e));
    let res = rt.block_on(async {
        let shutdown = CancellationToken::new();
        let engine: Arc<dyn Engine> = match fs.str("engine").as_str() {
            "fake" => Arc::new(db_engine::Fake { delay: std::time::Duration::ZERO }),
            "llama" => Arc::new(
                db_engine::Llama::connect(db_engine::LlamaConfig {
                    url: fs.str("llama-url"),
                    model_id: fs.str("text-model-id"),
                    model_path: PathBuf::from(fs.str("text-model")),
                    model_sha256: fs.str("text-model-sha256"),
                    workflow_path: PathBuf::from(fs.str("text-workflow")),
                    max_tokens: fs.int_value("text-max-tokens"),
                    recycle: (!recycle.is_empty()).then(|| PathBuf::from(&recycle)),
                    warmup: fs.bool("engine-warmup"),
                })
                .await
                .unwrap_or_else(|e| fail(e)),
            ),
            "comfy" => {
                let models_dir = fs.str("models-dir");
                logf!(logger, "checking engine at {} and hashing approved models in {models_dir} ...", fs.str("comfy-url"));
                let cache = fs.str("hash-cache");
                let cfg = db_engine::ComfyConfig {
                    url: fs.str("comfy-url"),
                    output_dir: Some(PathBuf::from(fs.str("comfy-out"))).filter(|p| !p.as_os_str().is_empty()),
                    models_dirs: models_dir.split(',').map(PathBuf::from).collect(),
                    commit: fs.str("comfy-commit"),
                    hash_cache: (!cache.is_empty()).then(|| PathBuf::from(cache)),
                    recycle_dir: (!recycle.is_empty()).then(|| PathBuf::from(&recycle)),
                    warmup: fs.bool("engine-warmup"),
                    restart_timeout: std::time::Duration::ZERO,
                    logger: Some(logger.clone()),
                };
                Arc::new(db_engine::Comfy::new(cfg).await.unwrap_or_else(|e| fail(e)))
            }
            other => fail(format!("unknown engine {other:?}")),
        };
        let agent = db_node::Agent::new(
            db_node::Config {
                coordinator_url: coordinator.clone(),
                tls,
                account_token: token.to_string(),
                job_kem: fs.str("kem"),
                status: None,
                display_dir: Some(fs.str("display-dir")).filter(|d| !d.is_empty()).map(PathBuf::from),
                display_manifest: Some(fs.str("display-manifest")).filter(|d| !d.is_empty()).map(PathBuf::from),
                display_unit: Some(fs.str("display-unit")).filter(|u| !u.is_empty()),
                display_stderr: Some(fs.str("display-stderr")).filter(|p| !p.is_empty()).map(PathBuf::from),
                display_proof: Some(fs.str("display-proof")).filter(|p| !p.is_empty()).map(PathBuf::from),
                led_dir,
                led_theme,
                logger: logger.clone(),
            },
            att.clone(),
            engine.clone(),
        );
        let hash = agent.agent_sha256();
        let short = if hash.len() > 12 { format!("{}…", hash.get(..12).unwrap_or_default()) } else { hash.to_owned() };
        logf!(logger, "provider {} (TPM {}, engine {}, agent sha256 {short})", att.provider_id(), att.mode(), engine.name());
        let stop = shutdown.clone();
        tokio::spawn(async move {
            db_cli::shutdown_signal().await;
            stop.cancel();
        });
        agent.run(shutdown).await
    });
    att.close();
    if let Err(e) = res {
        fail(e);
    }
}

fn parse_led_theme(flag: &str, value: &str) -> Theme {
    Theme::parse(value).unwrap_or_else(|| fail(format!("unknown {flag} {value:?}; choose darkbloom, aurora, ocean or ember")))
}

fn led(args: &[String]) {
    let Some((command, args)) = args.split_first() else {
        fail("usage: dbnode led status|set|demo|watch-llama|watch-net [flags]");
    };
    let mut fs = FlagSet::new("led");
    fs.string("led-dir", led::DEFAULT_LED_DIR, "Halo multicolor LED sysfs directory");
    match command.as_str() {
        "status" => {}
        "set" => {
            fs.string("rgb", "", "raw channel intensities in R,G,B order").string(
                "brightness",
                "",
                "raw brightness (defaults to max_brightness)",
            );
        }
        "demo" => {
            fs.string("theme", "darkbloom", "Halo LED color theme").boolean("loop", false, "repeat the showcase until interrupted");
        }
        "watch-llama" => {
            fs.string("theme", "darkbloom", "Halo LED color theme").string(
                "llama-url",
                "http://127.0.0.1:18562",
                "loopback llama-server URL",
            );
        }
        "watch-net" => {
            fs.string("theme", "darkbloom", "Halo LED color theme")
                .string("iface", "AUTO", "network interface (AUTO picks an up interface)")
                .string("threshold-kbps", "16", "minimum activity in kilobits per second")
                .string("peak-kbps", "4096", "peak activity in kilobits per second");
        }
        _ => fail(format!("unknown LED command {command:?}")),
    }
    fs.parse_or_exit(args);
    if !fs.args().is_empty() {
        fail("unexpected positional argument to dbnode led");
    }
    let dir = PathBuf::from(fs.str("led-dir"));
    match command.as_str() {
        "status" => {
            let info = open_led(&dir).info().unwrap_or_else(|e| fail(format!("{}: {e}", dir.display())));
            println!("dir: {}", info.dir.display());
            println!("channels: {}", info.channels.join(" "));
            println!("channel_maxima: {:?}", info.channel_maxima);
            println!("max_brightness: {}", info.max_brightness);
            println!("multi_intensity: {:?}", info.multi_intensity);
            println!("brightness: {}", info.brightness);
        }
        "set" => {
            let rgb = fs.str("rgb");
            let values: Vec<_> = rgb.split(',').map(|s| s.trim().parse::<u32>()).collect();
            let [Ok(r), Ok(g), Ok(b)] = values.as_slice() else {
                fail("-rgb requires three nonnegative integers in R,G,B order");
            };
            let mut hw = open_led(&dir);
            let brightness = match fs.str("brightness").as_str() {
                "" => hw.info().unwrap_or_else(|e| fail(format!("{}: {e}", dir.display()))).max_brightness,
                n => n.parse::<u32>().unwrap_or_else(|_| fail("-brightness requires a nonnegative integer")),
            };
            hw.apply_raw(*r, *g, *b, brightness).unwrap_or_else(|e| fail(format!("{}: {e}", dir.display())));
        }
        _ => {
            let theme = parse_led_theme("-theme", &fs.str("theme"));
            run_led_animation(dir, theme, |handle| async move {
                match command.as_str() {
                    "demo" => demo_led(handle, fs.bool("loop")).await,
                    "watch-llama" => watch_llama(handle, &fs.str("llama-url")).await?,
                    "watch-net" => {
                        let threshold = net_rate(&fs, "threshold-kbps")?;
                        let peak = net_rate(&fs, "peak-kbps")?;
                        if peak <= threshold {
                            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "-peak-kbps must exceed -threshold-kbps"));
                        }
                        watch_net(handle, fs.str("iface"), threshold, peak).await?;
                    }
                    _ => {}
                }
                Ok(())
            });
        }
    }
}

fn open_led(dir: &Path) -> LedHardware {
    LedHardware::open(dir).unwrap_or_else(|e| fail(format!("{}: {e}", dir.display())))
}

fn net_rate(fs: &FlagSet, flag: &str) -> std::io::Result<f64> {
    fs.str(flag)
        .parse::<f64>()
        .ok()
        .map(|kbps| kbps * 125.0)
        .filter(|bps| bps.is_finite() && *bps > 0.0)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("-{flag} requires a positive rate")))
}

fn run_led_animation<F>(dir: PathBuf, theme: Theme, workload: impl FnOnce(LedHandle) -> F)
where
    F: Future<Output = std::io::Result<()>>,
{
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| fail(e));
    let result = rt.block_on(async {
        let handle = LedHandle::new();
        let shutdown = CancellationToken::new();
        let mut animator = tokio::spawn(led::run_animator(dir, theme, handle.clone(), true, shutdown.clone(), Logger::stderr("dbnode ")));
        let result = tokio::select! {
            _ = &mut animator => return Ok(()),
            () = db_cli::shutdown_signal() => Ok(()),
            result = workload(handle) => result,
        };
        shutdown.cancel();
        let _ = animator.await;
        result
    });
    if let Err(e) = result {
        fail(e);
    }
}

async fn demo_phase(label: &str, millis: u64) {
    println!("{label}");
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

async fn demo_led(handle: LedHandle, repeat: bool) {
    loop {
        handle.set_leased();
        demo_phase("Darkbloom Core — Idle / Ready", 3500).await;

        println!("Darkbloom Core — Request Arrival + Active Surge");
        let mut job = handle.job_queued();
        job.mark_running();
        for _ in 0..16 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            job.progress();
        }

        println!("Darkbloom Core — Heavy Load Surge (queued + 90% GPU)");
        let queued = [handle.job_queued(), handle.job_queued(), handle.job_queued()];
        handle.update_gpu_busy(Some(90));
        for _ in 0..15 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            job.progress();
        }

        drop(queued);
        handle.update_gpu_busy(None);
        job.mark_done();
        demo_phase("Darkbloom Core — Receipt Verified -> Smooth Exhale -> Ready", 3500).await;

        handle.set_connecting();
        demo_phase("Darkbloom Core — Connecting -> TPM Attesting -> Ready", 2200).await;
        handle.set_attesting();
        tokio::time::sleep(Duration::from_millis(2200)).await;
        handle.set_leased();
        tokio::time::sleep(Duration::from_millis(1800)).await;
        if !repeat {
            break;
        }
    }
}

async fn watch_llama(handle: LedHandle, addr: &str) -> std::io::Result<()> {
    handle.set_leased();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous: Option<led::LlamaMetrics> = None;
    loop {
        tick.tick().await;
        let gpu = db_node::live::read_telemetry(Path::new(db_node::live::DRM_CLASS)).and_then(|report| report.gpu_busy_pct);
        handle.update_gpu_busy(gpu);
        let metrics = match led::fetch_llama_metrics(addr).await {
            Ok(metrics) => metrics,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return Err(e),
            Err(_) => {
                previous = None;
                handle.set_phase_active(false);
                handle.set_traffic_intensity(0.0);
                continue;
            }
        };
        let is_processing = |sample: led::LlamaMetrics| sample.requests_processing > 0.0 || sample.requests_deferred > 0.0;
        let active = is_processing(metrics);
        handle.set_phase_active(active);
        let load = 0.25 * metrics.requests_processing.max(0.0) + 0.12 * metrics.requests_deferred.max(0.0);
        handle.set_traffic_intensity(load.min(1.0) as f32);
        let was_active = previous.is_some_and(is_processing);
        if !was_active && active {
            handle.trigger_burst(BurstKind::Arrival);
        } else if was_active && !active {
            handle.trigger_burst(BurstKind::Receipt);
        } else if previous.is_some_and(|last| {
            metrics.tokens_predicted_total > last.tokens_predicted_total || metrics.prompt_tokens_total > last.prompt_tokens_total
        }) {
            handle.trigger_burst(BurstKind::TokenPulse);
        }
        previous = Some(metrics);
    }
}

async fn watch_net(handle: LedHandle, iface: String, threshold: f64, peak: f64) -> std::io::Result<()> {
    const HOLD_SECS: f32 = 1.5;
    let net_class = Path::new(led::DEFAULT_NET_CLASS);
    let iface = if iface.eq_ignore_ascii_case("auto") {
        led::default_net_iface(net_class)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no active network interface found; pass -iface"))?
    } else {
        iface
    };
    let counters = led::read_net_bytes(net_class, &iface)?;
    println!("Watching traffic on {iface}");
    handle.set_leased();
    let mut previous = Some((Instant::now(), counters));
    let mut last_activity: Option<(Instant, f32)> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        tick.tick().await;
        let now = Instant::now();
        let current = led::read_net_bytes(net_class, &iface).ok().map(|counters| (now, counters));
        let intensity = previous.zip(current).map_or(0.0, |((then, (old_rx, old_tx)), (_, (rx, tx)))| {
            let bytes = rx.saturating_sub(old_rx).saturating_add(tx.saturating_sub(old_tx));
            led::net_intensity(bytes as f64 / (now - then).as_secs_f64(), threshold, peak)
        });
        previous = current;
        let tail = last_activity.map_or(0.0, |(last, intensity)| {
            let progress = ((now - last).as_secs_f32() / HOLD_SECS).min(1.0);
            intensity * (0.5 + 0.5 * (std::f32::consts::PI * progress).cos())
        });
        if intensity > 0.0 {
            if tail == 0.0 {
                handle.trigger_burst(BurstKind::Arrival);
            }
            last_activity = Some((now, intensity.max(tail)));
        }
        let displayed = intensity.max(tail);
        handle.set_traffic_intensity(displayed);
        handle.set_phase_active(displayed > 0.0);
    }
}
