//! LocalServiceApi: implements ServiceApi by wrapping Node directly.
//! Used by the daemon's IPC server and by in-process services.
//! Zero-copy, no serialization — just method calls.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;

use tarnet::node::Node;
use tarnet::state::StateDb;
use tarnet::tns;
use tarnet_api::error::{ApiError, ApiResult};
use tarnet_api::service::{
    Connection, DhtEntry, HelloInfo, Listener, ListenerOptions, NodeEvent, PoolClaim, PoolEndpoint,
    PoolKind, PoolRegisterOptions, PortMode, ServiceApi, TnsRecord, TnsResolution, WatchEvent,
};
use tarnet_api::types::{ContentHandle, DhtId, PeerId, ServiceId};


pub struct LocalServiceApi {
    node: Arc<Node>,
    /// Unified broadcast channel for all node events.
    event_tx: tokio::sync::broadcast::Sender<NodeEvent>,
    /// Shared persistent database for petnames (and all other state).
    db: Arc<StateDb>,
    /// SOCKS proxy bind addresses (empty if disabled).
    socks_addrs: Vec<std::net::SocketAddr>,
}

impl LocalServiceApi {
    /// Create a new LocalServiceApi wrapping the given Node.
    /// Must be called before `Node::run()` so we can take the receivers.
    pub async fn with_db(
        node: Arc<Node>,
        db: Arc<StateDb>,
        socks_addrs: Vec<std::net::SocketAddr>,
    ) -> Self {
        let (event_tx, _) = tokio::sync::broadcast::channel(512);

        // Take the node's receivers and merge into unified event broadcast.
        let tx = event_tx.clone();
        if let Some(mut app_rx) = node.take_app_receiver().await {
            tokio::spawn(async move {
                while let Some((peer, data)) = app_rx.recv().await {
                    let _ = tx.send(NodeEvent::Data {
                        peer,
                        payload: data,
                    });
                }
            });
        }

        let tx = event_tx.clone();
        if let Some(mut tun_rx) = node.take_tunnel_receiver().await {
            tokio::spawn(async move {
                while let Some(peer) = tun_rx.recv().await {
                    let _ = tx.send(NodeEvent::Tunnel { peer });
                }
            });
        }

        let tx = event_tx.clone();
        if let Some(mut watch_rx) = node.take_dht_watch_receiver().await {
            tokio::spawn(async move {
                while let Some((key, record)) = watch_rx.recv().await {
                    let _ = tx.send(NodeEvent::Watch(WatchEvent {
                        key,
                        signer: record.signer,
                        value: record.value,
                    }));
                }
            });
        }

        let tx = event_tx.clone();
        if let Some(mut event_rx) = node.take_channel_event_receiver().await {
            tokio::spawn(async move {
                while let Some(event) = event_rx.recv().await {
                    match event {
                        tarnet::node::ChannelEvent::PeerDisconnected { peer_id } => {
                            let _ = tx.send(NodeEvent::PeerDisconnected(peer_id));
                        }
                        tarnet::node::ChannelEvent::CircuitSuspended { circuit_id } => {
                            let _ = tx.send(NodeEvent::ConnectionSuspended(circuit_id));
                        }
                        tarnet::node::ChannelEvent::CircuitResumed { circuit_id } => {
                            let _ = tx.send(NodeEvent::ConnectionResumed(circuit_id));
                        }
                        _ => {}
                    }
                }
            });
        }

        Self {
            node,
            event_tx,
            db,
            socks_addrs,
        }
    }
}

impl LocalServiceApi {
    /// The key an identity's labels are filed under: its base32 ServiceId,
    /// never its name, so a new identity reusing a deleted one's name can't
    /// inherit its labels. Throwaway identities have no labels.
    async fn identity_db_key(&self, identity: Option<&str>) -> ApiResult<String> {
        let sid = self.resolve_identity(identity.unwrap_or("")).await?;
        if self.node.is_ephemeral_identity(&sid).await {
            return Err(ApiError::Service(
                "throwaway identities have no TNS labels; use a pseudonym".into(),
            ));
        }
        Ok(tarnet_api::types::encode_base32(sid.as_bytes()))
    }

    /// Get the keypair for the given identity (or the default).
    async fn keypair_for_identity(
        &self,
        identity: Option<&str>,
    ) -> ApiResult<tarnet::identity::Keypair> {
        let sid = self.resolve_identity(identity.unwrap_or("")).await?;
        self.node.keypair_for_service(&sid).await.ok_or_else(|| {
            ApiError::Service(format!(
                "no keypair found for identity '{}'",
                identity.unwrap_or("default")
            ))
        })
    }
}

fn map_err(e: tarnet::types::Error) -> ApiError {
    match e {
        tarnet::types::Error::Io(e) => ApiError::Io(e),
        tarnet::types::Error::NotFound => ApiError::NotFound,
        other => ApiError::Service(other.to_string()),
    }
}

#[async_trait]
impl ServiceApi for LocalServiceApi {
    fn peer_id(&self) -> PeerId {
        self.node.peer_id()
    }

    async fn default_service_id(&self) -> ServiceId {
        self.node.default_service_id().await
    }

    async fn resolve_identity(&self, label_or_sid: &str) -> ApiResult<ServiceId> {
        if label_or_sid.is_empty() || label_or_sid == "default" {
            return Ok(self.node.default_service_id().await);
        }

        // Try matching by identity label.
        let identities = self.node.list_identities().await;
        for (label, sid, _, _, _, _, _) in &identities {
            if label == label_or_sid {
                return Ok(*sid);
            }
        }

        // Try parsing as ServiceId (base32, hex, pubkey hex).
        match ServiceId::parse(label_or_sid) {
            Ok(sid) => Ok(sid),
            Err(_) => Err(ApiError::NotFound),
        }
    }

    async fn resolve_named_identity(&self, label_or_sid: &str) -> ApiResult<ServiceId> {
        if label_or_sid.is_empty() || label_or_sid == "default" {
            return Ok(self.node.default_service_id().await);
        }

        let identities = self.node.list_identities().await;
        let requested_sid = ServiceId::parse(label_or_sid).ok();
        let sid = identities
            .iter()
            .find(|(label, ..)| label == label_or_sid)
            .or_else(|| {
                identities
                    .iter()
                    .find(|(_, sid, ..)| Some(*sid) == requested_sid)
            })
            .map(|(_, sid, ..)| *sid)
            .ok_or(ApiError::NotFound)?;
        if self.node.is_ephemeral_identity(&sid).await {
            return Err(ApiError::NotFound);
        }
        Ok(sid)
    }

    async fn connect(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
    ) -> ApiResult<Connection> {
        self.node
            .circuit_connect(service_id, mode, port, None, None)
            .await
            .map_err(map_err)
    }

    async fn connect_as(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        source_identity: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        self.node
            .circuit_connect(service_id, mode, port, None, source_identity)
            .await
            .map_err(map_err)
    }

    async fn connect_via(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        peer_hint: Option<PeerId>,
    ) -> ApiResult<Connection> {
        self.connect_via_as(service_id, mode, port, peer_hint, None)
            .await
    }

    async fn connect_via_as(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        peer_hint: Option<PeerId>,
        source: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        self.node
            .circuit_connect(service_id, mode, port, peer_hint, source)
            .await
            .map_err(map_err)
    }

    async fn listen(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        options: ListenerOptions,
    ) -> ApiResult<Listener> {
        self.node
            .circuit_listen(service_id, mode, port, options)
            .await
            .map_err(map_err)
    }

    async fn accept(&self, listener: &Listener) -> ApiResult<Connection> {
        self.node.circuit_accept(listener.id).await.map_err(map_err)
    }

    async fn close_listener(&self, listener: &Listener) -> ApiResult<()> {
        self.node
            .circuit_close_listener(listener.id)
            .await
            .map_err(map_err)
    }

    async fn listen_hidden(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        num_intro_points: usize,
        options: ListenerOptions,
    ) -> ApiResult<Listener> {
        let listener = self
            .node
            .circuit_listen(service_id, mode, port, options)
            .await
            .map_err(map_err)?;
        if let Err(e) = self
            .node
            .publish_hidden_service(service_id, num_intro_points)
            .await
        {
            let _ = self.node.circuit_close_listener(listener.id).await;
            return Err(map_err(e));
        }
        Ok(listener)
    }

    async fn send_data(&self, dest: &PeerId, payload: &[u8]) -> ApiResult<()> {
        self.node.send_data(dest, payload).await.map_err(map_err)
    }

    async fn create_tunnel(&self, dest: PeerId) -> ApiResult<PeerId> {
        let rx = self.node.create_tunnel(dest).await.map_err(map_err)?;
        match tokio::time::timeout(std::time::Duration::from_secs(30), rx).await {
            Ok(Ok(peer)) => Ok(peer),
            Ok(Err(_)) => Err(ApiError::Service("tunnel creation cancelled".into())),
            Err(_) => Err(ApiError::Timeout),
        }
    }

    async fn send_tunnel_data(&self, dest: &PeerId, data: &[u8]) -> ApiResult<()> {
        self.node
            .send_tunnel_data(dest, data)
            .await
            .map_err(map_err)
    }

    async fn dht_put(&self, value: &[u8]) -> ApiResult<ContentHandle> {
        self.node
            .dht_put_content(value)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn dht_get(&self, inner_hash: &ContentHandle, timeout_secs: u32) -> Option<Vec<u8>> {
        self.node.dht_get_content(inner_hash, secs(timeout_secs)).await
    }

    async fn dht_put_signed(&self, value: &[u8], ttl_secs: u32) -> ApiResult<ContentHandle> {
        self.node
            .dht_put_signed_content(value, ttl_secs)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn dht_put_signed_as(&self, identity: ServiceId, value: &[u8], ttl_secs: u32) -> ApiResult<ContentHandle> {
        let signer = self
            .node
            .keypair_for_service(&identity)
            .await
            .ok_or_else(|| ApiError::Service("unknown identity".into()))?;
        self.node
            .dht_put_signed_content_as(&signer, value, ttl_secs)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn identity_sign(
        &self,
        identity: ServiceId,
        context: &[u8],
        msg: &[u8],
    ) -> ApiResult<tarnet_api::service::AppSignature> {
        let (bundle, signature) = self
            .node
            .identity_sign(&identity, context, msg)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))?;
        Ok(tarnet_api::service::AppSignature { bundle, signature })
    }

    async fn identity_verify(
        &self,
        identity: ServiceId,
        context: &[u8],
        msg: &[u8],
        signature: &tarnet_api::service::AppSignature,
    ) -> ApiResult<bool> {
        let check = |certs: &tarnet::identity::CertStore| {
            tarnet::node::verify_app_signature(certs, &identity, context, msg, &signature.bundle, &signature.signature)
        };
        if !check(self.node.certs()) {
            // A rooted signer whose certificate we haven't seen: fetch it.
            // Only for the identity asked about: a signature naming another
            // identity can't verify, so fetching for it is wasted work an
            // attacker could ask for.
            if let Some(tarnet_api::bundle::Signer::Rooted(r)) = tarnet_api::bundle::Signer::parse(&signature.bundle) {
                if r.sid == identity && self.node.fetch_replaced_cert(r).await {
                    return Ok(check(self.node.certs()));
                }
            }
            return Ok(false);
        }
        Ok(tarnet::node::verify_app_signature(
            self.node.certs(),
            &identity,
            context,
            msg,
            &signature.bundle,
            &signature.signature,
        ))
    }

    async fn identity_certificate(&self, identity: ServiceId, cert_id: [u8; 32]) -> ApiResult<Option<Vec<u8>>> {
        let r = tarnet_api::bundle::RootedRef { sid: identity, cert_id };
        let found = |certs: &tarnet::identity::CertStore| match certs.lookup_historic(&r) {
            tarnet::identity::Lookup::Found(c) => Some(c.bytes.clone()),
            tarnet::identity::Lookup::Missing => None,
        };
        if let Some(bytes) = found(self.node.certs()) {
            return Ok(Some(bytes));
        }
        self.node.fetch_replaced_cert(r).await;
        Ok(found(self.node.certs()))
    }

    async fn import_certificate(&self, certificate: &[u8]) -> ApiResult<ServiceId> {
        let certs = self.node.certs().clone();
        let bytes = certificate.to_vec();
        let cert = tokio::task::spawn_blocking(move || certs.insert_historic(&bytes))
            .await
            .map_err(|e| ApiError::Service(e.to_string()))?
            .map_err(|e| ApiError::Service(e.to_string()))?;
        Ok(cert.sid)
    }

    async fn identity_kem_decap(
        &self,
        identity: ServiceId,
        kem: tarnet_api::types::KemAlgo,
        hash: tarnet_api::suite::HashId,
        context: &[u8],
        ciphertext: &[u8],
    ) -> ApiResult<[u8; 32]> {
        self.node
            .identity_kem_decap(&identity, kem, hash, context, ciphertext)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn create_ephemeral_identity(&self, options: tarnet_api::service::EphemeralOptions) -> ApiResult<ServiceId> {
        self.node
            .create_ephemeral_identity(options)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn drop_ephemeral_identity(&self, identity: ServiceId) -> ApiResult<()> {
        self.node
            .drop_ephemeral_identity(&identity)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn daemon_info(&self) -> ApiResult<tarnet_api::ipc::DaemonInfo> {
        Ok(tarnet_api::ipc::DaemonInfo {
            version: tarnet::VERSION.to_string(),
            wire_min: tarnet::wire::WIRE_VERSION_MIN,
            wire_max: tarnet::wire::WIRE_VERSION_MAX,
            ipc_min: tarnet_api::ipc::IPC_MIN_VERSION,
            ipc_max: tarnet_api::ipc::IPC_VERSION,
        })
    }

    async fn crypto_policy(&self) -> ApiResult<tarnet_api::suite::Offer> {
        Ok(tarnet::suite::policy().offer())
    }

    async fn identity_kem_pubkey(&self, identity: ServiceId, kem: tarnet_api::types::KemAlgo) -> ApiResult<Vec<u8>> {
        self.node
            .identity_kem_pubkey(&identity, kem)
            .await
            .map_err(|e| ApiError::Service(e.to_string()))
    }

    async fn dht_get_signed(&self, inner_hash: &ContentHandle, timeout_secs: u32) -> Vec<DhtEntry> {
        self.node
            .dht_get_signed_content(inner_hash, secs(timeout_secs))
            .await
            .into_iter()
            .map(|(signer, data)| DhtEntry { signer, data })
            .collect()
    }

    async fn lookup_hello(&self, peer_id: &PeerId, timeout_secs: u32) -> Option<HelloInfo> {
        let to_hello_info = |hello: tarnet::wire::HelloRecord| HelloInfo {
            peer_id: hello.peer_id,
            capabilities: tarnet::wire::capabilities::format(hello.capabilities),
            transports: hello.transports.iter().map(|t| t.to_string()).collect(),
            introducers: hello.introducers,
            global_addresses: hello
                .global_addresses
                .iter()
                .filter_map(|a| a.to_connect_string())
                .collect(),
        };

        self.node.find_hello(peer_id, secs(timeout_secs)).await.map(to_hello_info)
    }

    async fn dht_watch(&self, key: &DhtId, expiration_secs: u32) {
        self.node.dht_watch(key, expiration_secs).await
    }

    async fn dht_unwatch(&self, key: &DhtId) {
        self.node.dht_unwatch(key).await
    }

    async fn connected_peers(&self) -> Vec<PeerId> {
        self.node.connected_peers().await
    }

    async fn routing_entries(&self) -> Vec<(PeerId, PeerId, u32)> {
        self.node.routing_entries().await
    }

    async fn node_status(&self) -> tarnet_api::types::NodeStatus {
        self.node.node_status().await
    }

    async fn subscribe_events(&self) -> ApiResult<mpsc::Receiver<NodeEvent>> {
        let mut rx = self.event_tx.subscribe();
        let (tx, out_rx) = mpsc::channel(256);
        tokio::spawn(async move {
            while let Ok(event) = rx.recv().await {
                if tx.send(event).await.is_err() {
                    break;
                }
            }
        });
        Ok(out_rx)
    }

    // ── TNS ──

    async fn tns_publish(
        &self,
        identity: Option<&str>,
        label: &str,
        records: Vec<TnsRecord>,
    ) -> ApiResult<()> {
        let id_key = self.identity_db_key(identity).await?;
        tns::validate_label(label).map_err(map_err)?;
        tns::validate_records(&records).map_err(map_err)?;
        tns::validate_published_aliases(&records, &self.db, &id_key).map_err(map_err)?;

        let zone_keypair = self.keypair_for_identity(identity).await?;
        tns::publish(&self.node, &zone_keypair, label, &records)
            .await
            .map_err(map_err)?;
        Ok(())
    }

    async fn tns_resolve(&self, zone: ServiceId, name: &str) -> ApiResult<TnsResolution> {
        // Each step is cached by the node's TNS cache, with its record's TTL.
        Ok(tns::resolve(&self.node, zone, name).await)
    }

    async fn tns_lookup_label(&self, zone: ServiceId, name: &str) -> ApiResult<Vec<TnsRecord>> {
        Ok(tns::lookup_label(&self.node, &zone, name).await)
    }

    async fn tns_resolve_name(&self, name: &str) -> ApiResult<TnsResolution> {
        // Local labels (published or not) are resolved by the node itself,
        // with the same alias / delegation / apex rules as any zone.
        Ok(tns::resolve_name(&self.node, name).await)
    }

    async fn tns_set_label(
        &self,
        identity: Option<&str>,
        label: &str,
        records: Vec<TnsRecord>,
        publish: bool,
    ) -> ApiResult<()> {
        let id_key = self.identity_db_key(identity).await?;
        tns::validate_label(label).map_err(map_err)?;
        tns::validate_records(&records).map_err(map_err)?;
        if publish {
            tns::validate_published_aliases(&records, &self.db, &id_key).map_err(map_err)?;
        }
        // Publish or withdraw before changing configuration. A capacity or
        // size rejection must not persist a label the publisher cannot serve.
        let zone_keypair = self.keypair_for_identity(identity).await?;
        if publish {
            tns::publish(&self.node, &zone_keypair, label, &records)
                .await
                .map_err(map_err)?;
        } else {
            tns::unpublish(&self.node, &zone_keypair, label)
                .await
                .map_err(map_err)?;
        }

        let record_blobs: Vec<Vec<u8>> = records
            .iter()
            .map(|r| tns::tns_record_to_bytes(r))
            .collect();
        self.db
            .label_set(&id_key, label, &record_blobs, publish)
            .map_err(map_err)?;

        Ok(())
    }

    async fn tns_withdraw(&self, identity: Option<&str>, label: &str) -> ApiResult<()> {
        // A local label marked published stays: it is published in its own right.
        let id_key = self.identity_db_key(identity).await?;
        if let Ok(Some((_, true))) = self.db.label_get(&id_key, label) {
            return Ok(());
        }
        let zone_keypair = self.keypair_for_identity(identity).await?;
        tns::unpublish(&self.node, &zone_keypair, label)
            .await
            .map_err(map_err)?;
        Ok(())
    }

    async fn tns_get_label(
        &self,
        identity: Option<&str>,
        label: &str,
    ) -> ApiResult<Option<(Vec<TnsRecord>, bool)>> {
        let id_key = self.identity_db_key(identity).await?;
        match self.db.label_get(&id_key, label).map_err(map_err)? {
            Some((blobs, publish)) => {
                let records = blobs
                    .iter()
                    .filter_map(|b| tns::tns_record_from_bytes(b).ok().map(|(r, _)| r))
                    .collect();
                Ok(Some((records, publish)))
            }
            None => Ok(None),
        }
    }

    async fn tns_remove_label(&self, identity: Option<&str>, label: &str) -> ApiResult<()> {
        let id_key = self.identity_db_key(identity).await?;
        // Withdraw while the configured label is still available to a cold
        // working-set load. Deleting it first could turn withdrawal into a
        // no-op and leave no persistent tombstone after restart.
        let zone_keypair = self.keypair_for_identity(identity).await?;
        tns::unpublish(&self.node, &zone_keypair, label)
            .await
            .map_err(map_err)?;
        self.db.label_remove(&id_key, label).map_err(map_err)?;
        Ok(())
    }

    async fn tns_list_labels(
        &self,
        identity: Option<&str>,
    ) -> ApiResult<Vec<(String, Vec<TnsRecord>, bool)>> {
        let id_key = self.identity_db_key(identity).await?;
        let raw = self.db.label_list(&id_key).map_err(map_err)?;
        Ok(raw
            .into_iter()
            .map(|(label, blobs, publish)| {
                let records = blobs
                    .iter()
                    .filter_map(|b| tns::tns_record_from_bytes(b).ok().map(|(r, _)| r))
                    .collect();
                (label, records, publish)
            })
            .collect())
    }

    async fn create_identity(
        &self,
        label: &str,
        privacy: tarnet_api::types::PrivacyLevel,
        outbound_hops: u8,
        scheme: tarnet_api::types::IdentityScheme,
    ) -> ApiResult<ServiceId> {
        self.node
            .create_identity(label, privacy, outbound_hops, scheme)
            .await
            .map_err(map_err)
    }

    async fn create_identity_with_keys(
        &self,
        label: &str,
        privacy: tarnet_api::types::PrivacyLevel,
        outbound_hops: u8,
        roots: &[u32],
        signing: &[u32],
    ) -> ApiResult<ServiceId> {
        self.node
            .create_identity_with_keys(label, privacy, outbound_hops, roots, signing)
            .await
            .map_err(map_err)
    }

    async fn list_identities(
        &self,
    ) -> ApiResult<
        Vec<(
            String,
            ServiceId,
            tarnet_api::types::PrivacyLevel,
            u8,
            tarnet_api::types::IdentityScheme,
            tarnet_api::types::SigningAlgo,
            Vec<tarnet_api::types::KemAlgo>,
        )>,
    > {
        Ok(self.node.list_identities().await)
    }

    async fn delete_identity(&self, label: &str) -> ApiResult<()> {
        self.node.delete_identity(label).await.map_err(map_err)
    }

    async fn update_identity(
        &self,
        label: &str,
        privacy: tarnet_api::types::PrivacyLevel,
        outbound_hops: u8,
    ) -> ApiResult<(tarnet_api::types::PrivacyLevel, u8)> {
        self.node
            .update_identity(label, privacy, outbound_hops)
            .await
            .map_err(map_err)
    }

    async fn set_identity_hold(&self, label: &str, secs: Option<u32>) -> ApiResult<u32> {
        self.node
            .set_identity_hold(label, secs)
            .await
            .map(|d| d.as_secs() as u32)
            .map_err(map_err)
    }

    async fn socks_addr(&self) -> ApiResult<Vec<std::net::SocketAddr>> {
        Ok(self.socks_addrs.clone())
    }

    async fn connect_to(&self, target: &str, mode: PortMode, port: &str) -> ApiResult<Connection> {
        self.connect_to_as(target, mode, port, None).await
    }

    async fn connect_to_as(
        &self,
        target: &str,
        mode: PortMode,
        port: &str,
        source: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        // The single connect chokepoint. The wire port is always *derived* from a
        // canonical label + the supplied port — there is no verbatim-port path.
        // `port` is the connector's supplied port (a URL u16 stringified, or a
        // native string); it is never fed to the circuit layer directly.

        // 1. Bare ServiceId: the un-petnamed apex form. Canonical label is "@".
        if let Ok(sid) = ServiceId::parse(target) {
            let wire = tns::vhost_wire_port("@", port);
            return self.connect_as(sid, mode, &wire, source).await;
        }

        // 2. Resolve via TNS (local labels, dotted names, raw-SID suffixes).
        let zone = match source {
            Some(sid) if !self.node.is_ephemeral_identity(&sid).await => sid,
            _ => self.node.default_service_id().await,
        };
        match tns::resolve(&self.node, zone, target).await {
            // 2a. VHost endpoint: derive from the canonical label surfaced by the
            //     resolver, connect to the serving identity.
            TnsResolution::VHost {
                serving,
                canonical_label,
            } => {
                let wire = tns::vhost_wire_port(&canonical_label, port);
                self.connect_as(serving, mode, &wire, source).await
            }
            // 2b. Plain Identity (apex / petname → @): canonical label is "@".
            TnsResolution::Records(records) => {
                for rec in &records {
                    if let TnsRecord::Identity(sid) = rec {
                        let wire = tns::vhost_wire_port("@", port);
                        return self.connect_as(*sid, mode, &wire, source).await;
                    }
                }
                Err(ApiError::Service(format!(
                    "no connectable record found for '{}'",
                    target
                )))
            }
            TnsResolution::NotFound => Err(ApiError::NotFound),
            TnsResolution::Error(e) => Err(ApiError::Service(e)),
        }
    }

    // ── Resource pools ──

    async fn pool_join(&self, name: &str, kind: PoolKind) -> ApiResult<ServiceId> {
        Ok(self.node.pool_join(name, kind).await)
    }

    async fn pool_leave(&self, name: &str) -> ApiResult<()> {
        if self.node.pool_leave(name).await {
            Ok(())
        } else {
            Err(ApiError::NotFound)
        }
    }

    async fn pool_list(&self) -> ApiResult<Vec<(String, ServiceId)>> {
        Ok(self.node.pool_list().await)
    }

    async fn pool_register(
        &self,
        pool: &str,
        service: &str,
        identity: Option<&str>,
        port: &str,
        opts: PoolRegisterOptions,
    ) -> ApiResult<PoolClaim> {
        self.node
            .pool_register(pool, service, identity, port, opts)
            .await
            .map_err(map_err)
    }

    async fn pool_withdraw(&self, claim: PoolClaim) -> ApiResult<()> {
        self.node.pool_withdraw(&claim).await.map_err(map_err)
    }

    async fn pool_resolve(
        &self,
        pool: &str,
        service: &str,
        timeout_secs: u32,
    ) -> ApiResult<Vec<PoolEndpoint>> {
        self.node
            .pool_resolve(pool, service, timeout_secs)
            .await
            .map_err(map_err)
    }

    async fn pool_catalog(&self, pool: &str, timeout_secs: u32) -> ApiResult<Vec<String>> {
        self.node
            .pool_catalog(pool, timeout_secs)
            .await
            .map_err(map_err)
    }
}

/// An API timeout in seconds (0: only what this node holds).
fn secs(timeout_secs: u32) -> std::time::Duration {
    std::time::Duration::from_secs(timeout_secs as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;
    use tarnet::identity::Keypair;
    use tarnet::state::StorageLimits;
    use tarnet_api::types::{IdentityScheme, PrivacyLevel};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn crypto_policy_reports_the_node_policy_best_first() {
        let db = Arc::new(StateDb::open(Path::new(":memory:")).unwrap());
        let node = Arc::new(Node::with_db(Keypair::generate(), db.clone(), StorageLimits::default()));
        let api = LocalServiceApi::with_db(node, db, vec![]).await;
        let offer = api.crypto_policy().await.unwrap();
        assert_eq!(offer, tarnet::suite::policy().offer());
        assert!(!offer.hashes.is_empty() && !offer.ciphers.is_empty() && !offer.kems.is_empty());
    }

    #[tokio::test]
    async fn socks_connect_uses_selected_identity_and_zone() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let db = Arc::new(StateDb::open(Path::new(":memory:")).unwrap());
            let node = Arc::new(Node::with_db(
                Keypair::generate(),
                db.clone(),
                StorageLimits::default(),
            ));
            let api = Arc::new(LocalServiceApi::with_db(node, db, vec![]).await);
            let source = api
                .create_identity(
                    "private",
                    PrivacyLevel::Hidden { intro_points: 3 },
                    3,
                    IdentityScheme::DEFAULT,
                )
                .await
                .unwrap();
            let target = api.default_service_id().await;
            let listener = api
                .listen(
                    target,
                    PortMode::ReliableOrdered,
                    &tns::vhost_wire_port("service", "80"),
                    ListenerOptions::default(),
                )
                .await
                .unwrap();
            api.tns_set_label(
                Some("private"),
                "service",
                vec![TnsRecord::VHost(target)],
                false,
            )
            .await
            .unwrap();

            let (_shutdown, shutdown_rx) = mpsc::channel(1);
            let bind = "127.0.0.1:0".parse().unwrap();
            let addrs = tarnet_socks::proxy::run_proxy(api.clone(), &[bind], true, shutdown_rx)
                .await
                .unwrap();
            let mut socket = TcpStream::connect(addrs[0]).await.unwrap();
            let mut auth_reply = [0; 2];
            socket.write_all(&[5, 1, 2]).await.unwrap();
            socket.read_exact(&mut auth_reply).await.unwrap();
            assert_eq!(auth_reply, [5, 2]);
            socket.write_all(b"\x01\x07private\x01-").await.unwrap();
            socket.read_exact(&mut auth_reply).await.unwrap();
            assert_eq!(auth_reply, [1, 0]);

            socket
                .write_all(b"\x05\x01\x00\x03\x07service\x00\x50")
                .await
                .unwrap();
            let mut reply = [0; 10];
            socket.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..2], &[5, 0]);
            let conn = api.accept(&listener).await.unwrap();
            assert_eq!(conn.remote_service_id, source);

            socket.write_all(b"request").await.unwrap();
            assert_eq!(conn.recv().await.unwrap(), b"request");
            conn.send(b"response").await.unwrap();
            let mut response = [0; 8];
            socket.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
        })
        .await
        .expect("SOCKS5 connection timed out");
    }
}
