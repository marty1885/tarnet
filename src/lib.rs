pub mod bandwidth;
pub mod bootstrap;
pub mod bounded;
pub mod channel;
pub mod circuit;
pub(crate) mod codec;
pub mod crypto;
pub(crate) mod cpu;
pub mod directory;
pub mod dht;
pub mod firewall;
pub mod governor;
pub mod identity;
pub mod identity_store;
pub mod key_exchange;
pub mod link;
pub(crate) mod link_frame;
pub(crate) mod link_sched;
pub mod node;
pub mod onion;
pub mod peer_transport;
pub mod pool;
pub mod routing;
pub mod state;
pub mod stats;
pub mod suite;
pub mod tns;
pub mod transport;
pub mod tunnel;
pub mod types;
pub mod wire;

// Re-export the service API so consumers can use it from here.
/// This release of the node.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use tarnet_api as api;
pub use tarnet_api::service::ServiceApi;
