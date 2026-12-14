//! Where a session runs: in the app itself, or (Windows, full VPN mode) in
//! the SwingPRO service, so the app needs no Administrator rights.

use std::sync::Arc;
use std::time::Duration;
use swingproxy_core::monitor::{MonitorQuery, MonitorView};
use swingproxy_core::{ClientConfig, Engine, Status};

#[cfg(windows)]
use swingproxy_core::{Mode, service::ServiceClient};

pub struct Backend {
    local: Engine,
    #[cfg(windows)]
    svc: Option<ServiceClient>,
    /// The last session was started in the service.
    remote: bool,
}

impl Backend {
    pub fn new(local: Engine) -> Backend {
        Backend {
            local,
            #[cfg(windows)]
            svc: None,
            remote: false,
        }
    }

    /// Windows: use the SwingPRO service for full VPN mode when it runs.
    #[cfg(windows)]
    pub fn attach(&mut self, svc: ServiceClient) {
        // Already connected through the service (the app was restarted): show that.
        self.remote = svc.is_busy();
        self.svc = Some(svc);
    }

    /// The service can run full VPN mode for us.
    pub fn service_ready(&self) -> bool {
        #[cfg(windows)]
        return self.svc.as_ref().is_some_and(|s| s.available());
        #[cfg(not(windows))]
        false
    }

    fn svc_busy(&self) -> bool {
        #[cfg(windows)]
        return self.svc.as_ref().is_some_and(|s| s.is_busy());
        #[cfg(not(windows))]
        false
    }

    pub fn start(&mut self, cfg: ClientConfig) {
        if self.is_busy() {
            return;
        }
        #[cfg(windows)]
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
        #[cfg(windows)]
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
        #[cfg(windows)]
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
        #[cfg(windows)]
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
        #[cfg(windows)]
        if let Some(svc) = &self.svc {
            svc.shutdown(timeout);
        }
    }
}
