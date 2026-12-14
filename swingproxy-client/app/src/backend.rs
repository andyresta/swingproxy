//! Where a session runs: in the app itself, or (full VPN mode) in the
//! SwingPRO service (Windows) / root helper (macOS), so the app window keeps
//! running as the normal user.

use std::sync::Arc;
use std::time::Duration;
use swingproxy_core::monitor::{MonitorQuery, MonitorView};
use swingproxy_core::{ClientConfig, Engine, Status};

#[cfg(any(windows, target_os = "macos"))]
use swingproxy_core::{Mode, service::ServiceClient};

pub struct Backend {
    local: Engine,
    #[cfg(any(windows, target_os = "macos"))]
    svc: Option<ServiceClient>,
    /// The last session was started in the service.
    remote: bool,
}

impl Backend {
    pub fn new(local: Engine) -> Backend {
        Backend {
            local,
            #[cfg(any(windows, target_os = "macos"))]
            svc: None,
            remote: false,
        }
    }

    /// Use the SwingPRO service (Windows) or helper (macOS) for full VPN mode when it runs.
    #[cfg(any(windows, target_os = "macos"))]
    pub fn attach(&mut self, svc: ServiceClient) {
        // Already connected through the service (the app was restarted): show that.
        self.remote = svc.is_busy();
        self.svc = Some(svc);
    }

    /// The service can run full VPN mode for us.
    pub fn service_ready(&self) -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        return self.svc.as_ref().is_some_and(|s| s.available());
        #[cfg(not(any(windows, target_os = "macos")))]
        false
    }

    fn svc_busy(&self) -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        return self.svc.as_ref().is_some_and(|s| s.is_busy());
        #[cfg(not(any(windows, target_os = "macos")))]
        false
    }

    pub fn start(&mut self, cfg: ClientConfig) {
        if self.is_busy() {
            return;
        }
        #[cfg(any(windows, target_os = "macos"))]
        if cfg.mode == Mode::Tun
            && let Some(svc) = self.svc.as_ref().filter(|s| s.available())
        {
            self.remote = true;
            svc.start(cfg);
            return;
        }
        self.remote = false;
        self.local.start(cfg);
    }

    pub fn stop(&mut self) {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(svc) = &self.svc
            && svc.is_busy()
        {
            svc.stop();
        }
        self.local.stop();
    }

    pub fn is_busy(&self) -> bool {
        self.local.is_busy() || self.svc_busy()
    }

    pub fn status(&self) -> Arc<Status> {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(svc) = &self.svc
            && (self.remote || svc.is_busy())
            && !self.local.is_busy()
        {
            return svc.status();
        }
        self.local.status()
    }

    /// The connection monitor of the session shown (local or in the service).
    pub fn monitor_view(&self, query: MonitorQuery) -> Option<MonitorView> {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(svc) = &self.svc
            && (self.remote || svc.is_busy())
            && !self.local.is_busy()
        {
            return svc.monitor_view(query);
        }
        Some(self.local.monitor().view(&query))
    }

    /// Disconnects (wherever it runs) and waits for the network to be restored.
    pub fn shutdown(&mut self, timeout: Duration) {
        self.local.shutdown(timeout);
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(svc) = &self.svc {
            svc.shutdown(timeout);
        }
    }
}
