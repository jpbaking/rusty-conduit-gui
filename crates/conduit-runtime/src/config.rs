//! [`ManagerConfig`]: settings shared by the Tunnel and Proxy managers.

use std::time::Duration;

use crate::events::DEFAULT_EVENT_CAPACITY;
use crate::logs::DEFAULT_LOG_CAPACITY;

/// Tunable manager settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerConfig {
    /// Quiet period after the last wake notification before sessions are recycled.
    pub wake_debounce: Duration,
    /// Delay between sessions during autostart.
    pub autostart_stagger: Duration,
    pub log_capacity: usize,
    pub event_capacity: usize,
}

impl Default for ManagerConfig {
    fn default() -> Self {
        Self {
            wake_debounce: Duration::from_secs(3),
            autostart_stagger: Duration::from_millis(500),
            log_capacity: DEFAULT_LOG_CAPACITY,
            event_capacity: DEFAULT_EVENT_CAPACITY,
        }
    }
}
