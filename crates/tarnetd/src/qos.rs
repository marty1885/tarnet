//! Scheduling class for the daemon's threads.
//!
//! On a Mac whose cores are all busy (a simulation, a build), macOS runs
//! threads by QoS class. tarnetd mostly sleeps until a packet arrives, but
//! each keystroke of an SSH session crosses several of its threads on each
//! end. At the default class every one of those wake-ups waits behind the
//! busy work, and the OS lets their timers fire late, so a session that is
//! instant on an idle machine takes seconds per round trip. Direct sshd
//! needs about one wake-up per keystroke and barely notices.
//!
//! User-initiated is the class macOS gives work someone is actively waiting
//! on, above the default a terminal-launched job gets. A daemon that is idle
//! between packets costs the busy work almost nothing at it.

/// Raise the calling thread to the user-initiated QoS class on macOS; a
/// no-op elsewhere. Failure (which macOS doesn't report for this class)
/// leaves the thread at its inherited class.
pub fn prefer_responsiveness() {
    #[cfg(target_os = "macos")]
    {
        // <pthread/qos.h>: qos_class_t QOS_CLASS_USER_INITIATED = 0x19.
        const QOS_CLASS_USER_INITIATED: u32 = 0x19;
        extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        // Affects only the calling thread's own scheduling attributes.
        let rc = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0) };
        if rc != 0 {
            log::debug!("could not raise thread QoS class: error {rc}");
        }
    }
}
