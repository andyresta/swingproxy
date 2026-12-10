use anyhow::{Context, Result, bail};
use std::ffi::{OsStr, OsString};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_core::Engine;
use swingproxy_core::service::{self, LogRing, SERVICE_NAME};
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const DISPLAY_NAME: &str = "SwingPRO VPN";
const DESCRIPTION: &str = "Menjalankan mode VPN penuh SwingPRO, supaya aplikasinya tidak perlu dibuka sebagai Administrator.";
/// Time for disconnecting and restoring routes/DNS when the service stops.
const STOP_TIME: Duration = Duration::from_secs(10);

pub fn main() -> Result<()> {
    let arg = std::env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "run" => {
            service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("bukan dijalankan oleh Service Manager")?;
            Ok(())
        }
        "install" => install(),
        "uninstall" => uninstall(),
        "stop" => stop(),
        "console" => {
            let logs = init_logging(true);
            run(logs, |_| {}, true)
        }
        _ => {
            eprintln!("pemakaian: swingpro-svc install | uninstall | stop | console");
            std::process::exit(2);
        }
    }
}

// ------------------------------------------------------------ the service

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let logs = init_logging(false);
    if let Err(e) = run_service(logs) {
        tracing::error!("{e:#}");
    }
}

fn run_service(logs: Arc<LogRing>) -> Result<()> {
    let stop = CancellationToken::new();
    let s2 = stop.clone();
    let handle = service_control_handler::register(SERVICE_NAME, move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            s2.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, accept, wait_hint| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint,
        process_id: None,
    };
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        Duration::ZERO,
    ))?;
    let result = run_until(logs, stop, |_| {
        let _ = handle.set_service_status(status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            STOP_TIME + Duration::from_secs(5),
        ));
    });
    handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), Duration::ZERO))?;
    result
}

/// Console mode: like the service, stopped with Ctrl+C.
fn run(logs: Arc<LogRing>, on_stopping: impl FnOnce(()), console: bool) -> Result<()> {
    let stop = CancellationToken::new();
    if console {
        let s2 = stop.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let _ = rt.block_on(tokio::signal::ctrl_c());
            s2.cancel();
        });
    }
    run_until(logs, stop, on_stopping)
}

fn run_until(logs: Arc<LogRing>, stop: CancellationToken, on_stopping: impl FnOnce(())) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().context("tokio runtime")?;
    let engine = Arc::new(Mutex::new(Engine::new(rt.handle().clone())));
    // Routes/DNS left behind if the service crashed or the PC lost power.
    swingproxy_core::tun_mode::cleanup_stale();
    tracing::info!("layanan SwingPRO {} berjalan", env!("CARGO_PKG_VERSION"));
    let served = rt.block_on(service::serve(engine.clone(), logs, stop.clone()));
    on_stopping(());
    // Disconnect and restore the network before the process ends.
    engine.lock().unwrap().shutdown(STOP_TIME);
    tracing::info!("layanan SwingPRO berhenti");
    served.context("pipe layanan SwingPRO tidak bisa dibuka (dipakai proses lain?)")
}

// ------------------------------------------------------------ logging

/// Log lines go to a ring the app reads (and to the console in console mode).
fn init_logging(echo: bool) -> Arc<LogRing> {
    let ring = Arc::new(LogRing::new(500));
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tun2proxy=warn,ipstack=warn,tun=warn")),
        )
        .with_ansi(false)
        .with_target(false)
        .with_writer(RingWriter { ring: ring.clone(), echo })
        .init();
    ring
}

#[derive(Clone)]
struct RingWriter {
    ring: Arc<LogRing>,
    echo: bool,
}

struct Line {
    buf: Vec<u8>,
    w: RingWriter,
}

impl io::Write for Line {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.buf);
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            self.w.ring.push(l);
        }
        if self.w.echo {
            eprint!("{text}");
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RingWriter {
    type Writer = Line;
    fn make_writer(&'a self) -> Line {
        Line { buf: Vec::with_capacity(256), w: self.clone() }
    }
}

// ------------------------------------------------------------ install

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).context("Service Manager tidak bisa dibuka (perlu Administrator)")
}

fn install() -> Result<()> {
    let exe = std::env::current_exe()?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["run".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let svc = match m.open_service(SERVICE_NAME, access) {
        Ok(s) => {
            // Update: the old one disconnects and lets go of the files first.
            stop_and_wait(&s)?;
            s.change_config(&info).context("layanan tidak bisa diperbarui")?;
            s
        }
        Err(_) => m.create_service(&info, access).context("layanan tidak bisa dipasang")?,
    };
    svc.set_description(DESCRIPTION)?;
    // Crashed: start again (it cleans up what the crash left behind).
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })?;
    svc.start::<&OsStr>(&[]).context("layanan tidak bisa dijalankan")?;
    println!("layanan {SERVICE_NAME} terpasang dan berjalan");
    Ok(())
}

fn uninstall() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) else {
        println!("layanan {SERVICE_NAME} tidak terpasang");
        return Ok(());
    };
    stop_and_wait(&svc)?;
    svc.delete().context("layanan tidak bisa dihapus")?;
    println!("layanan {SERVICE_NAME} dihapus");
    Ok(())
}

fn stop() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) else {
        return Ok(()); // not installed
    };
    stop_and_wait(&svc)
}

fn stop_and_wait(svc: &Service) -> Result<()> {
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
    }
    let until = Instant::now() + STOP_TIME + Duration::from_secs(20);
    while svc.query_status()?.current_state != ServiceState::Stopped {
        if Instant::now() > until {
            bail!("layanan {SERVICE_NAME} tidak mau berhenti");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}
