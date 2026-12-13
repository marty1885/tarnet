use super::*;
use crate::dht::VerifiedRecord;
use crate::types::ContentHandle;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct PublishedZone {
    labels: BTreeMap<String, Vec<u8>>,
    withdrawal_deadlines: BTreeMap<String, u64>,
}

fn withdrawal_deadline() -> u64 {
    crate::dht::unix_secs() + u64::from(crate::tns::publication::MAX_TTL)
        + crate::tns::publication::CLOCK_SKEW
}

/// What launching DHT walks needs.
#[derive(Clone)]
pub(crate) struct DhtWalker {
    pub(super) local: PeerId,
    pub(super) links: Arc<Mutex<LinkTable>>,
    pub(super) routing_table: Arc<Mutex<RoutingTable>>,
    /// What neighbours said in their `DhtNeighbor` message; missing means
    /// "assume it stores and carries walks".
    pub(super) neighbor_info: Arc<Mutex<HashMap<PeerId, crate::wire::DhtNeighborMsg>>>,
    pub(super) query_tokens: Arc<std::sync::Mutex<QueryTokens>>,
    pub(super) sender: super::sender::Sender,
}

/// A GET walk we issued or relayed: where its responses go back to, and the
/// key it asked for. A response for any other key under the token is
/// dropped, so whoever saw a token can't use it to write other keys into the
/// originator's store.
pub(crate) struct QueryToken {
    pub(super) prev: PeerId,
    pub(super) key: [u8; 64],
    /// The neighbours we passed the walk to (once per visit): responses come
    /// back only from them. Empty if the walk ended here.
    pub(super) next: Vec<PeerId>,
    /// The originator has its answer (`DhtGetCancel`): the walk is not
    /// forwarded again and its responses are dropped. Kept rather than
    /// removed so a revisit can't start the walk afresh.
    pub(super) cancelled: bool,
}

/// Hard ceiling on reverse-path state, for GETs we relay and GETs we launch
/// alike. Per-peer admission in the governor is the first control; this cap
/// is the final global invariant, enforced by the table itself.
pub(super) const MAX_QUERY_TOKENS: usize = 65_536;
/// A message counts as a slow reply still arriving once it has been
/// arriving this long, while a new fragment came within
/// [`SLOW_REPLY_WINDOW`]. Searches wait for such replies past their
/// deadline, up to [`QUERY_TOKEN_TTL`] after they began: by then the reverse
/// path is gone anyway.
pub(super) const SLOW_REPLY_MIN_AGE: Duration = Duration::from_secs(1);
pub(super) const SLOW_REPLY_WINDOW: Duration = Duration::from_secs(2);
/// How long a query token lives.
pub(super) const QUERY_TOKEN_TTL: Duration = Duration::from_secs(120);
const FAST_QUERY_EXTENSION: Duration = Duration::from_secs(30);
/// Visits of one GET walk a node forwards. Walks revisit a node only in
/// their random phase or right after it, so a few is plenty.
const MAX_GET_VISITS: usize = 4;

/// The reverse-path table: query token → where responses go and the key
/// asked for.
pub(crate) type QueryTokens = crate::bounded::BoundedMap<[u8; 32], QueryToken>;

/// Watch walks are relaunched this often by the watcher.
pub(super) const WATCH_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Registrations along a watch walk last two relaunch periods: one lost
/// relaunch doesn't drop the watch, and old walks expire instead of piling up.
const WATCH_REGISTRATION: Duration = Duration::from_secs(2 * 60);

impl DhtWalker {
    pub(super) async fn neighbors(&self) -> Vec<DhtNeighbor> {
        let peers: Vec<PeerId> = self.links.lock().await.iter().map(|(p, _)| *p).collect();
        let info = self.neighbor_info.lock().await;
        peers
            .into_iter()
            .map(|p| match info.get(&p) {
                Some(said) if !said.transit() => DhtNeighbor::no_transit(p),
                Some(said) => DhtNeighbor::new(p, said.stores()),
                None => DhtNeighbor::new(p, true),
            })
            .collect()
    }

    /// First hops for one round of walks (ρ of them, for the estimated
    /// network size and our degree): distinct random neighbours, cycling once
    /// every neighbour has one. Neighbours that asked to be left out of walks
    /// are not counted or used. Empty without a neighbour to walk through.
    pub(super) async fn first_hops(&self) -> Vec<PeerId> {
        use rand::seq::SliceRandom;
        let mut peers: Vec<PeerId> = self
            .neighbors()
            .await
            .into_iter()
            .filter(|n| n.transit)
            .map(|n| n.peer)
            .collect();
        if peers.is_empty() {
            return Vec::new();
        }
        let n = self.routing_table.lock().await.network_size_estimate();
        let count = crate::dht::walk_count(n, peers.len());
        peers.shuffle(&mut rand::thread_rng());
        (0..count).map(|i| peers[i % peers.len()]).collect()
    }

    async fn has_only_slow_links(&self) -> bool {
        let links = self.links.lock().await;
        !links.is_empty() && links.iter().all(|(_, link)| link.is_slow())
    }

    /// Whether a large message is still arriving slowly from any of `hops`.
    pub(super) async fn receiving_slowly<'a>(&self, hops: impl IntoIterator<Item = &'a PeerId>) -> bool {
        let links = self.links.lock().await;
        hops.into_iter()
            .any(|hop| links.receiving_slowly(hop, SLOW_REPLY_MIN_AGE, SLOW_REPLY_WINDOW))
    }

    /// Send one round of PUT walks for `put`.
    pub(super) async fn launch_put(&self, put: &DhtPutMsg) {
        let deadline = Instant::now() + Duration::from_secs(put.ttl as u64);
        let encoded = put.to_wire().encode();
        let mut hops = self.first_hops().await;
        if put.record_type == RecordType::TnsLabel {
            // Four independent lanes each use half rho for PUT and GET:
            // sum_i(rho/2 * rho/2) = rho^2, with twice the total traffic.
            hops.truncate(hops.len().div_ceil(2));
        }
        let walks = hops.into_iter().map(|p| (p, encoded.clone())).collect();
        self.sender.batch_until(walks, deadline).await;
    }

    /// Launch one round of GET walks for `key`, each under a fresh query token
    /// registered with us as originator and with `search` before any walk
    /// leaves, so no fast reply is missed. Only as many walks leave as there
    /// are tokens the table admits: with the reverse-path table full, fewer
    /// (or none) are launched.
    pub(super) async fn launch_get(
        &self,
        key: &[u8; 64],
        search: (&Arc<SearchRegistry>, &mpsc::Sender<VerifiedRecord>),
        deadline: Instant,
        walk_divisor: usize,
    ) -> SearchRound {
        // Outbound work may not outlive either the search or the reverse path
        // authorizing its responses.
        let send_deadline = deadline.min(Instant::now() + QUERY_TOKEN_TTL);
        let mut hops = self.first_hops().await;
        hops.truncate(hops.len().div_ceil(walk_divisor));
        // Multiple walks via the same slow neighbour can queue several copies
        // of a large answer. A later round can retry that neighbour if needed.
        {
            let links = self.links.lock().await;
            let mut slow_hops = HashSet::new();
            hops.retain(|peer| {
                !links.get(peer).is_some_and(|link| link.is_slow()) || slow_hops.insert(*peer)
            });
        }
        let count = hops.len();
        log::trace!("DHT GET {:?}: launching on {} hop(s)", DhtId(*key), count);
        // Each token remembers the first hop it leaves through: responses
        // under it are taken only from there.
        let walks: Vec<([u8; 32], PeerId)> = {
            let mut qt = self.query_tokens.lock().unwrap();
            hops.into_iter()
                .map(|hop| (random_token(), hop))
                .filter(|(t, hop)| {
                    qt.try_insert(
                        *t,
                        QueryToken {
                            prev: self.local,
                            key: *key,
                            next: vec![*hop],
                            cancelled: false,
                        },
                    )
                    .is_ok()
                })
                .collect()
        };
        if walks.len() < count {
            log::debug!(
                "DHT GET state full: launching {} of {} walks",
                walks.len(),
                count
            );
        }
        let tokens: Vec<[u8; 32]> = walks.iter().map(|(t, _)| *t).collect();
        {
            let (registry, tx) = search;
            let mut reg = registry.lock().unwrap();
            for t in &tokens {
                reg.insert(*t, tx.clone());
            }
        }
        let mut registration = SearchRound {
            registry: search.0.clone(),
            query_tokens: self.query_tokens.clone(),
            tokens,
            task: None,
            cancel: Some(RoundCancel {
                sender: self.sender.clone(),
                key: *key,
                walks: walks.clone(),
            }),
        };
        let msgs = walks
            .into_iter()
            .map(|(token, hop)| {
                let get = DhtGetMsg {
                    walk: WalkHeader::origin(),
                    key: *key,
                    query_token: token,
                };
                (hop, get.to_wire().encode())
            })
            .collect();
        let sender = self.sender.clone();
        registration.task = Some(tokio::spawn(async move {
            sender.batch_until(msgs, send_deadline).await;
        }));
        registration
    }
}

pub(super) type SearchRegistry = std::sync::Mutex<HashMap<[u8; 32], mpsc::Sender<VerifiedRecord>>>;

/// Own all resources of one locally launched round. Cancellation has one
/// synchronous boundary, including when the enclosing launch is cancelled.
#[must_use = "dropping the round cancels its walks and releases its registrations"]
pub(super) struct SearchRound {
    registry: Arc<SearchRegistry>,
    query_tokens: Arc<std::sync::Mutex<QueryTokens>>,
    tokens: Vec<[u8; 32]>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// Where the round's walks went, to cancel them when it ends.
    cancel: Option<RoundCancel>,
}

struct RoundCancel {
    sender: super::sender::Sender,
    key: [u8; 64],
    walks: Vec<([u8; 32], PeerId)>,
}

/// How long a round's cancels may wait to go out.
const CANCEL_SEND_WINDOW: Duration = Duration::from_secs(5);

impl SearchRound {
    pub(super) fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// The neighbours this round's walks left through.
    fn hops(&self) -> impl Iterator<Item = &PeerId> {
        self.cancel.iter().flat_map(|c| c.walks.iter().map(|(_, hop)| hop))
    }
}

impl Drop for SearchRound {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        // Ended, answered or not: whatever is still travelling back would
        // be dropped here, so ask the relays to drop it before it crosses
        // links. Best effort; a lost cancel costs only the late replies.
        if let (Some(c), Ok(rt)) = (self.cancel.take(), tokio::runtime::Handle::try_current()) {
            if !c.walks.is_empty() {
                let msgs = c
                    .walks
                    .into_iter()
                    .map(|(query_token, hop)| {
                        (hop, DhtGetCancelMsg { key: c.key, query_token, ext: Default::default() }.to_wire().encode())
                    })
                    .collect();
                let sender = c.sender;
                rt.spawn(async move {
                    sender.batch_until(msgs, Instant::now() + CANCEL_SEND_WINDOW).await;
                });
            }
        }
        let mut registry = self.registry.lock().unwrap();
        let mut queries = self.query_tokens.lock().unwrap();
        for token in &self.tokens {
            registry.remove(token);
            queries.remove(token);
        }
    }
}

fn random_token() -> [u8; 32] {
    let mut t = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut t);
    t
}

/// Signers whose newest version a local watch remembers handing the app.
/// Past this, a new signer's records are still delivered, just not tracked.
const MAX_TOLD_SIGNERS: usize = 256;

/// A key this node watches.
pub(super) struct LocalWatch {
    task: Option<tokio::task::JoinHandle<()>>,
    pub(super) expires_at: Instant,
    /// Every live walk's token, its first hop, and registration deadline.
    /// Notifications come only from that hop until that deadline.
    tokens: Vec<([u8; 32], PeerId, Instant)>,
    last_round: Option<Instant>,
    /// Newest sequence handed to the app, per signer: the app hears of each
    /// version once, however many walks report it, and never of an older one.
    told: HashMap<PeerId, u64>,
}

impl LocalWatch {
    fn new(expires_at: Instant) -> Self {
        Self {
            task: None,
            expires_at,
            tokens: Vec::new(),
            last_round: None,
            told: HashMap::new(),
        }
    }

    fn live(&self) -> bool {
        self.expires_at > Instant::now()
    }

    fn owns(&self, token: &[u8; 32], from: &PeerId) -> bool {
        self.tokens
            .iter()
            .any(|(t, peer, expires)| t == token && peer == from && *expires > Instant::now())
    }

    fn new_round(&mut self, tokens: Vec<([u8; 32], PeerId)>, lifetime: Duration) -> bool {
        let now = Instant::now();
        self.tokens.retain(|(_, _, expires)| *expires > now);
        // Limit overlap, but allow a short subscription to be extended
        // before its old registrations expire. Never discard a live path.
        let covered = self
            .tokens
            .iter()
            .any(|(_, _, expires)| *expires >= now + WATCH_REFRESH_INTERVAL);
        if tokens.is_empty()
            || self.tokens.len() + tokens.len() > 4 * crate::dht::MAX_WALKS
            || (covered
                && self
                    .last_round
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(30)))
        {
            return false;
        }
        self.tokens.extend(
            tokens
                .into_iter()
                .map(|(t, peer)| (t, peer, now + lifetime)),
        );
        self.last_round = Some(now);
        true
    }

    /// Whether `signer`'s `sequence` is news to the app (and now told).
    fn news(&mut self, signer: &PeerId, sequence: u64) -> bool {
        match self.told.get_mut(signer) {
            Some(told) if *told >= sequence => false,
            Some(told) => {
                *told = sequence;
                true
            }
            None => {
                if self.told.len() < MAX_TOLD_SIGNERS {
                    self.told.insert(*signer, sequence);
                }
                true
            }
        }
    }
}

impl Drop for LocalWatch {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Node {
    /// Next routing step for a walk this node received from `from`.
    async fn dht_walk_step(&self, key: &DhtId, header: &WalkHeader, from: &PeerId) -> WalkStep {
        let neighbors = self.dht_walker.neighbors().await;
        crate::dht::walk_step(
            &self.peer_id(),
            self.dht_stores,
            key,
            header,
            from,
            &neighbors,
            &mut rand::thread_rng(),
        )
    }

    /// Run `check` (a record verification) off the async workers (see
    /// [`crate::cpu`]), charging the time it took to `charge`'s CPU budget.
    async fn verify_charged(
        &self,
        charge: Option<PeerId>,
        check: impl FnOnce(&crate::identity::CertStore) -> std::result::Result<VerifiedRecord, crate::dht::Rejected>
            + Send
            + 'static,
    ) -> std::result::Result<VerifiedRecord, crate::dht::Rejected> {
        let certs = self.certs.clone();
        let (verdict, spent) = crate::cpu::offload(move || {
            let started = Instant::now();
            (check(&certs), started.elapsed())
        })
        .await;
        if let Some(peer) = charge {
            self.dht_verify.charge(peer, spent);
        }
        verdict
    }

    /// Verify a PUT's record, charging `charge`.
    async fn verify_put(
        &self,
        put: &DhtPutMsg,
        charge: Option<PeerId>,
    ) -> std::result::Result<VerifiedRecord, crate::dht::Rejected> {
        let put = put.clone();
        self.verify_charged(charge, move |certs| VerifiedRecord::from_put_msg(&put, certs)).await
    }

    /// Verify a GET response record, charging `charge`.
    async fn verify_response(
        &self,
        key: DhtId,
        rec: &DhtResponseRecord,
        charge: PeerId,
    ) -> std::result::Result<VerifiedRecord, crate::dht::Rejected> {
        let rec = rec.clone();
        self.verify_charged(Some(charge), move |certs| VerifiedRecord::from_response_record(key, &rec, certs))
            .await
    }

    /// Verify through `verify` and hand the record to `consume`. A record
    /// whose signer's certificate we lack (`Rejected::NeedCert`) is retried
    /// after fetching the certificate from `from`, off this task and holding
    /// a certificate slot rather than a check slot meanwhile; the same
    /// `verify` runs again. Any other rejection goes to `on_reject`.
    async fn verify_fetching_cert<V, VFut, C, CFut>(
        self: &Arc<Self>,
        from: PeerId,
        verify: V,
        consume: C,
        on_reject: impl FnOnce(crate::dht::Rejected),
    ) where
        V: Fn(Arc<Node>) -> VFut + Send + 'static,
        VFut: std::future::Future<Output = std::result::Result<VerifiedRecord, crate::dht::Rejected>> + Send + 'static,
        C: FnOnce(Arc<Node>, VerifiedRecord) -> CFut + Send + 'static,
        CFut: std::future::Future<Output = ()> + Send + 'static,
    {
        match verify(self.clone()).await {
            Ok(record) => consume(self.clone(), record).await,
            Err(crate::dht::Rejected::NeedCert(r)) => {
                if let Some(permit) = self.reserve_cert_verification(from) {
                    let node = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if !node.fetch_cert(r, Some(from)).await {
                            log::debug!("DHT record from {:?}: signer's certificate not found, dropping", from);
                            return;
                        }
                        if let Ok(record) = verify(node.clone()).await {
                            consume(node, record).await;
                        }
                    });
                }
            }
            Err(reason) => on_reject(reason),
        }
    }

    /// Run `job`, which checks records `from` sent, off `from`'s control
    /// lane, if `from` has CPU budget left and the check queues have room
    /// (see [`super::dht_verify`]). Otherwise the records are dropped.
    fn spawn_dht_verification<F, Fut>(&self, from: PeerId, job: F)
    where
        F: FnOnce(Arc<Node>) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let Some(node) = self.upgrade_self() else {
            log::debug!("DHT records from {:?} not checked: node not running", from);
            return;
        };
        let Some(ticket) = self.dht_verify.reserve(from) else {
            log::debug!("DHT records from {:?} over its verification share, dropping", from);
            return;
        };
        let work = job(node);
        tokio::spawn(async move {
            let _ticket = ticket;
            work.await;
        });
    }

    /// The end of a PUT walk: verify the record (fetching its signer's
    /// certificate from `from` if needed), store it, and tell watchers.
    async fn ingest_put(self: Arc<Self>, put: DhtPutMsg, from: PeerId) {
        let put = Arc::new(put);
        let (verify_put, consume_put) = (put.clone(), put);
        self.verify_fetching_cert(
            from,
            move |node| {
                let put = verify_put.clone();
                async move { node.verify_put(&put, Some(from)).await }
            },
            move |node, record| async move {
                node.dht_store.lock().await.put_record(record.clone(), RecordSource::Peer(from));
                node.dht_put_seen(&consume_put, Some(record), Some(&from)).await;
            },
            |reason| log::debug!("DHT PUT from {:?}: {}, dropping", from, reason),
        )
        .await;
    }

    // ── Walk handlers ──

    pub(super) async fn handle_dht_put(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut put = DhtPutMsg::from_bytes(payload)?;
        let key = DhtId(put.key);
        // `ttl` is unsigned: never store or forward more than the per-type
        // ceiling, whatever the sender claimed.
        put.ttl = crate::dht::clamp_ttl_secs(put.record_type, put.ttl);

        match self.dht_walk_step(&key, &put.walk, &from).await {
            WalkStep::Forward(next, walk) => {
                // Nodes on the way neither verify nor store: only the end of
                // the walk does. Watchers here still hear of it, which
                // takes a check: a relay-only node makes it only for its
                // own watches, never for others'.
                put.walk = walk;
                if let Err(e) = self.send_to_peer_deferred(&next, &put.to_wire().encode()).await {
                    log::debug!("DHT PUT forward to {:?} failed: {}", next, e);
                }
                if self.dht_put_watched(&put.key, self.dht_stores).await {
                    self.spawn_dht_verification(from, move |node| async move {
                        node.dht_put_seen(&put, None, Some(&from)).await;
                    });
                }
            }
            WalkStep::End => {
                self.spawn_dht_verification(from, move |node| node.ingest_put(put, from));
            }
            WalkStep::Drop => {
                log::debug!("DHT PUT walk from {:?} has nowhere to go", from);
            }
        }
        Ok(())
    }

    pub(super) async fn handle_dht_get(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut get = DhtGetMsg::from_bytes(payload)?;
        let key = DhtId(get.key);

        // The first visit of a walk records where its responses go back
        // (`prev`) and is answered. A walk may pass here again and travels on
        // from here each time, but its responses always follow the first
        // visit's `prev`: a node can't be its own predecessor's predecessor,
        // so replies walk a tree rooted at the originator and can't loop.
        // Checked and added in one step, so the cap holds however dispatch
        // is scheduled.
        let first_visit = {
            let mut qt = self.query_tokens.lock().unwrap();
            let fresh = QueryToken {
                prev: from,
                key: get.key,
                next: Vec::new(),
                cancelled: false,
            };
            match qt.try_insert(get.query_token, fresh) {
                Ok(()) => true,
                // The same walk again, unless someone reuses its token for
                // another key.
                Err(crate::bounded::Refused::Duplicate) => {
                    if qt.get(&get.query_token).map_or(true, |t| t.key != get.key || t.cancelled) {
                        return Ok(());
                    }
                    false
                }
                Err(crate::bounded::Refused::Full) => {
                    log::debug!("Global DHT GET state limit reached");
                    return Ok(());
                }
            }
        };

        if first_visit {
            self.answer_dht_get(&from, &get).await;
        }

        if let WalkStep::Forward(next, walk) = self.dht_walk_step(&key, &get.walk, &from).await {
            // Responses relayed back come only from where it went.
            {
                let mut qt = self.query_tokens.lock().unwrap();
                let Some(t) = qt.get_mut(&get.query_token) else {
                    return Ok(());
                };
                if t.cancelled || t.next.len() >= MAX_GET_VISITS {
                    return Ok(());
                }
                t.next.push(next);
            }
            get.walk = walk;
            if let Err(e) = self.send_to_peer_deferred(&next, &get.to_wire().encode()).await {
                log::debug!("DHT GET forward to {:?} failed: {}", next, e);
            }
        }
        Ok(())
    }

    /// Answer a GET with the records held here, along the reverse path. The
    /// response must fit one message. Owner-bound descriptors and hellos go
    /// first, then a label bucket's expiring incumbent and other candidates,
    /// then generic data. Skip entries that overflow the frame; a retained
    /// label incumbent must not disappear from replies behind generic junk.
    async fn answer_dht_get(&self, to: &PeerId, get: &DhtGetMsg) {
        let records: Vec<DhtResponseRecord> = {
            use rand::seq::SliceRandom;
            let store = self.dht_store.lock().await;
            let mut records = store.get(&DhtId(get.key));
            records.shuffle(&mut rand::thread_rng());
            let incumbent = records
                .iter()
                .filter(|r| r.record_type == RecordType::TnsLabel)
                .min_by_key(|r| r.stored_at)
                .map(|r| r.signer);
            records.sort_by_key(|r| match r.record_type {
                RecordType::Hello | RecordType::ZoneKey => (0, false),
                RecordType::TnsLabel => (1, incumbent != Some(r.signer)),
                _ => (2, false),
            });
            let mut size = 32 + 64 + 2 + 1; // token + key + count + empty ext
            let mut out = Vec::new();
            for r in records {
                // Every signed field (incl. the signer pubkey the requester
                // must verify against) and the remaining TTL.
                let rec = r.to_response_record();
                let rec_len = rec.to_bytes().len();
                if size + rec_len > MAX_PAYLOAD {
                    continue;
                }
                size += rec_len;
                out.push(rec);
            }
            out
        };
        log::trace!("DHT GET {:?} from {:?}: {} local record(s)",
            DhtId(get.key), to, records.len());
        if records.is_empty() {
            return;
        }
        let response = DhtGetResponseMsg {
            ext: Default::default(),
            query_token: get.query_token,
            key: get.key,
            records,
        };
        // A failed reply must not stop the query from travelling on.
        if let Err(e) = self
            .send_to_peer_deferred(to, &response.to_wire().encode())
            .await
        {
            log::debug!("DHT GET reply to {:?} failed: {}", to, e);
        }
    }

    pub(super) async fn handle_dht_get_response(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut resp = DhtGetResponseMsg::from_bytes(payload)?;
        log::trace!("DHT GET reply {:?} from {:?}: {} bytes, {} record(s)",
            DhtId(resp.key), from, payload.len(), resp.records.len());
        for rec in &mut resp.records {
            rec.ttl = crate::dht::clamp_ttl_secs(rec.record_type, rec.ttl);
        }

        // Only responses to a query we issued or relayed, for the key it
        // asked, from where the walk went, are accepted.
        let prev_hop = self
            .query_tokens
            .lock().unwrap()
            .get(&resp.query_token)
            .filter(|t| !t.cancelled && t.key == resp.key && t.next.contains(&from))
            .map(|t| t.prev);
        let Some(prev) = prev_hop else {
            log::debug!("DhtGetResponse with unknown query_token, another key, or not from where the walk went, from {:?}, dropping", from);
            return Ok(());
        };

        if prev != self.peer_id() {
            // Relay toward the originator, who verifies. Relays don't keep
            // anything: holding results for someone else's lookup only
            // records what passed through.
            return self.send_to_peer_deferred(&prev, &resp.to_wire().encode()).await;
        }
        // We asked: the reply is ours to consume.
        if resp.ext.unknown_critical(&[]).is_some() {
            log::debug!("DhtGetResponse from {:?} carries a critical extension we don't know, dropping", from);
            return Ok(());
        }

        // Ours: verified records go to the search that asked. Nothing is
        // stored: the store holds what walks placed here, and our own.
        let tx = self.dht_searches.lock().unwrap().get(&resp.query_token).cloned();
        let Some(tx) = tx else {
            return Ok(());
        };
        let resp_key = DhtId(resp.key);
        self.spawn_dht_verification(from, move |node| async move {
            for rec in resp.records {
                let rec = Arc::new(rec);
                let tx = tx.clone();
                node.verify_fetching_cert(
                    from,
                    move |node| {
                        let rec = rec.clone();
                        async move { node.verify_response(resp_key, &rec, from).await }
                    },
                    move |_, verified| async move {
                        let _ = tx.try_send(verified);
                    },
                    |reason| log::debug!("DhtGetResponse from {:?}: {}, dropping record", from, reason),
                )
                .await;
            }
        });
        Ok(())
    }

    /// The hop that issued a GET through us has its answer: stop relaying
    /// the walk and its responses, and tell the hops we passed it to.
    pub(super) async fn handle_dht_get_cancel(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let cancel = DhtGetCancelMsg::from_bytes(payload)?;
        // Every hop acts on a cancel, so each refuses what it can't honour.
        if cancel.ext.unknown_critical(&[]).is_some() {
            return Ok(());
        }
        let next = {
            let mut qt = self.query_tokens.lock().unwrap();
            match qt.get_mut(&cancel.query_token) {
                // Only where the walk came from may cancel it.
                Some(t) if t.prev == from && t.key == cancel.key && !t.cancelled => {
                    t.cancelled = true;
                    std::mem::take(&mut t.next)
                }
                _ => return Ok(()),
            }
        };
        let encoded = cancel.to_wire().encode();
        for hop in next {
            let _ = self.send_to_peer_deferred(&hop, &encoded).await;
        }
        Ok(())
    }

    pub(super) async fn handle_dht_watch(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut watch = DhtWatchMsg::from_bytes(payload)?;
        let key = DhtId(watch.key);
        {
            let mut watches = self.dht_watches.lock().await;
            if watch.expiration_secs == 0 {
                watches.set_watch(watch.key, watch.query_token, from, 0);
                return Ok(());
            }
            // A walk revisiting us must not re-point the return path (it
            // would loop back through the later hops).
            if watches.has_token(&watch.key, &watch.query_token) {
                return Ok(());
            }
            if !watches.set_watch(watch.key, watch.query_token, from, watch.expiration_secs) {
                log::debug!("DHT watch from {:?} refused (cap)", from);
                return Ok(());
            }
        }
        if let WalkStep::Forward(next, walk) = self.dht_walk_step(&key, &watch.walk, &from).await {
            // Notifications relayed back come only from where it went.
            self.dht_watches
                .lock()
                .await
                .set_next(&watch.key, &watch.query_token, next);
            watch.walk = walk;
            let _ = self.send_to_peer_deferred(&next, &watch.to_wire().encode()).await;
        }
        Ok(())
    }

    pub(super) async fn handle_dht_watch_notify(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut notify = DhtWatchNotifyMsg::from_bytes(payload)?;
        notify.put.ttl = crate::dht::clamp_ttl_secs(notify.put.record_type, notify.put.ttl);

        let ours = self
            .local_watches
            .lock()
            .await
            .get(&notify.put.key)
            .is_some_and(|w| w.live() && w.owns(&notify.query_token, &from));
        if ours {
            let put = Arc::new(notify.put);
            self.spawn_dht_verification(from, move |node| async move {
                node.verify_fetching_cert(
                    from,
                    move |node| {
                        let put = put.clone();
                        async move { node.verify_put(&put, Some(from)).await }
                    },
                    |node, record| async move { node.tell_app(record).await },
                    |reason| log::debug!("DhtWatchNotify from {:?}: {}, dropping", from, reason),
                )
                .await;
            });
            return Ok(());
        }
        // Relay back along the watch walk without verifying; the watcher
        // verifies.
        let prev_hop = self
            .dht_watches
            .lock()
            .await
            .relay_for(&notify.put.key, &notify.query_token, &from);
        match prev_hop {
            Some(prev) => self.send_to_peer_deferred(&prev, &notify.to_wire().encode()).await,
            None => {
                log::debug!("DhtWatchNotify with unknown query_token, or not from where the watch went, dropping");
                Ok(())
            }
        }
    }

    /// A PUT for `put.key` passed through or ended here, or we published it:
    /// tell the watchers registered here (other than via `from`) and, if we
    /// watch the key ourselves, the app. Each hears only of versions it
    /// hasn't been told, so the ρ walks of one PUT and an owner's republishes
    /// tell nobody twice.
    pub(super) async fn dht_put_seen(&self, put: &DhtPutMsg, verified: Option<VerifiedRecord>, from: Option<&PeerId>) {
        // A relay-only node never checks records for others: it doesn't
        // originate notifications for PUTs passing through (the storing
        // end of the walk does), only for what it publishes itself.
        let remote = (self.dht_stores || from.is_none()) && self.dht_watches.lock().await.is_watched(&put.key);
        let local = self
            .local_watches
            .lock()
            .await
            .get(&put.key)
            .is_some_and(|w| w.live());
        if !remote && !local {
            return;
        }
        // Verify first, even as a relay: what we notify is remembered as
        // told, so a forged record claiming a victim's signer and a huge
        // sequence would otherwise suppress the victim's real news.
        let record = match verified {
            Some(r) => r,
            None => match self.verify_put(put, from.copied()).await {
                Ok(r) => r,
                Err(_) => return,
            },
        };
        if record.record().is_expired() {
            return;
        }
        if remote {
            let watchers = self
                .dht_watches
                .lock()
                .await
                .watchers_needing_news(&put.key, put.signer.as_bytes(), put.sequence);
            for (token, via_peer) in watchers {
                if Some(&via_peer) == from {
                    continue;
                }
                let notify = DhtWatchNotifyMsg {
                    query_token: token,
                    put: put.clone(),
                };
                if self
                    .send_to_peer_deferred(&via_peer, &notify.to_wire().encode())
                    .await
                    .is_ok()
                {
                    self.dht_watches.lock().await.mark_notified(
                        &put.key,
                        &token,
                        &via_peer,
                        put.signer.as_bytes(),
                        put.sequence,
                    );
                }
            }
        }
        if local {
            self.tell_app(record).await;
        }
    }

    /// Whether a PUT for `key` would notify anyone here: our own live
    /// watch, or (with `remote`) a watcher registered here.
    async fn dht_put_watched(&self, key: &[u8; 64], remote: bool) -> bool {
        (remote && self.dht_watches.lock().await.is_watched(key))
            || self.local_watches.lock().await.get(key).is_some_and(|w| w.live())
    }

    /// Hand a record for a key we watch to the app, if it is news to it.
    async fn tell_app(&self, record: VerifiedRecord) {
        let r = record.into_inner();
        if r.is_expired() {
            return;
        }
        let mut watches = self.local_watches.lock().await;
        let Some(w) = watches.get_mut(r.key.as_bytes()).filter(|w| w.live()) else {
            return;
        };
        if w.told.get(&r.signer).is_some_and(|seq| *seq >= r.sequence) {
            return;
        }
        let signer = r.signer;
        let sequence = r.sequence;
        if self.dht_watch_tx.try_send((r.key, r)).is_ok() {
            w.news(&signer, sequence);
        } else {
            log::debug!("DHT watch application queue full or closed; notification dropped");
        }
    }

    // ── Publishing ──

    /// Republish the records this node signed itself, the signed content
    /// its persistent Public identities published, and unsigned content it
    /// published. Owners republishing is what keeps records alive; there is
    /// no replication sweep. Hellos have their own timer, and zones and
    /// disposable label keys are republished by their owners' own timers.
    /// Hidden and throwaway identities' records stay out of this republish,
    /// which runs on link-up and alongside the node's own records: a watcher
    /// could otherwise open a link to a suspected host and see the hidden
    /// service's re-PUT follow. Their owners republish them.
    pub(crate) async fn dht_republish_own(&self) {
        let records = self.own_records_to_republish().await;
        for record in &records {
            self.dht_walker.launch_put(&record.to_put_msg()).await;
        }
        if !records.is_empty() {
            log::debug!("Republished {} own DHT records", records.len());
        }
    }

    /// The records [`dht_republish_own`](Self::dht_republish_own) sends.
    pub(super) async fn own_records_to_republish(&self) -> Vec<DhtRecord> {
        let mut signers = vec![self.peer_id()];
        signers.extend(
            self.identity_store
                .lock()
                .await
                .republishing_signers(),
        );
        self.dht_store
            .lock()
            .await
            .own_records()
            .into_iter()
            .filter(|r| match r.record_type {
                RecordType::Hello
                | RecordType::ZoneRoot
                | RecordType::ZoneKey
                | RecordType::TnsLabel
                | RecordType::CertArchive => false,
                RecordType::Content => true,
                _ => signers.contains(&r.signer),
            })
            .cloned()
            .collect()
    }

    /// Next publication sequence for records owned by identity `owner`,
    /// above `floor`: the persisted node-wide counter, except for a
    /// throwaway identity, whose counter lives in memory.
    pub(crate) async fn sequence_for(&self, owner: &tarnet_api::types::ServiceId, floor: u64) -> u64 {
        if self.identity_store.lock().await.is_ephemeral(owner) {
            let mut seqs = self.ephemeral_sequences.lock().unwrap();
            let seq = seqs.entry(*owner).or_insert(0);
            *seq = (*seq).max(floor) + 1;
            return *seq;
        }
        self.next_signed_content_sequence_above(floor).await
    }

    /// Next signed-content / signed-at-key sequence above `floor`, persisted
    /// so it survives restart.
    async fn next_signed_content_sequence_above(&self, floor: u64) -> u64 {
        let mut seq = self.signed_content_sequence.lock().await;
        // Never below wall-clock seconds (see `next_hello_sequence`).
        *seq = (*seq).max(floor).max(crate::dht::unix_secs()) + 1;
        let sequence = *seq;
        self.db_set_metadata("signed_content_sequence", sequence);
        sequence
    }

    /// The single publish path: store a freshly-minted record locally (and
    /// so in the database), tell watchers, and send ρ PUT walks. The
    /// `DhtPutMsg` is *derived* from the record, never built in parallel, so
    /// the wire copy and the stored copy can't drift.
    pub(crate) async fn dht_publish(&self, record: VerifiedRecord) -> Result<()> {
        // A record too large to store is too large to send: say so rather
        // than send a PUT nobody keeps.
        let max = self
            .dht_store
            .lock()
            .await
            .limits()
            .max_value_bytes
            .min(crate::tns::publication::MAX_VALUE_BYTES);
        if record.record().value.len() > max {
            return Err(Error::Protocol(format!(
                "DHT record value of {} bytes exceeds {}",
                record.record().value.len(),
                max
            )));
        }
        let put = record.record().to_put_msg();
        // The whole message must fit one link message, with room for the
        // walk path to grow: a large value plus a large signature (SLH-DSA
        // is 17–30 KB) can pass the value cap and still not fit.
        let walk_room = 32 * 32 + 64;
        if put.to_bytes().len() + walk_room > crate::wire::MAX_PAYLOAD {
            return Err(Error::Protocol(format!(
                "DHT record of {} bytes with its signature doesn't fit one message",
                put.to_bytes().len()
            )));
        }
        let outcome = self
            .dht_store
            .lock()
            .await
            .put_record(record.clone(), RecordSource::Local);
        if !outcome.stored {
            return Err(Error::Protocol(
                "DHT publication refused by storage admission".into(),
            ));
        }
        self.dht_put_seen(&put, Some(record), None).await;
        self.dht_walker.launch_put(&put).await;
        Ok(())
    }

    /// Content-addressed DHT put: stores locally and sends PUT walks.
    /// Returns the content handle (64 bytes) needed for retrieval.
    pub async fn dht_put_content(&self, value: &[u8]) -> Result<ContentHandle> {
        let (record, handle) = VerifiedRecord::new_content(value, Duration::from_secs(3600));
        self.dht_publish(record).await?;
        // Not the handle itself: its first half decrypts the content.
        log::info!("DHT content put at {:?}", crate::dht::content_key(&handle));
        Ok(handle)
    }

    /// Signed content-addressed DHT put: the value is encrypted under its own
    /// hash (storage nodes see an opaque blob), signed, and published. Each
    /// signer's record at a content key is kept independently. Returns the
    /// content handle needed for retrieval.
    ///
    /// Signed by the default identity, never the node key: a signed put must
    /// not tie published content to the host.
    pub async fn dht_put_signed_content(&self, value: &[u8], ttl_secs: u32) -> Result<ContentHandle> {
        let signer = self.identity_store.lock().await.default_identity().keypair.clone();
        self.dht_put_signed_content_as(&signer, value, ttl_secs).await
    }

    /// [`dht_put_signed_content`](Self::dht_put_signed_content) signed by `signer`.
    pub async fn dht_put_signed_content_as(
        &self,
        signer: &crate::identity::Keypair,
        value: &[u8],
        ttl_secs: u32,
    ) -> Result<ContentHandle> {
        // Whoever stores or fetches the record needs the signer's
        // certificate: put it in the DHT first.
        self.ensure_cert_published(signer).await;
        let sequence = self.sequence_for(&signer.identity.service_id(), 0).await;
        let (record, inner_hash) = VerifiedRecord::new_signed_content(
            signer,
            value,
            sequence,
            Duration::from_secs(ttl_secs as u64),
        );
        self.note_owned_records(&signer.identity.service_id(), &[record.record()])
            .await;
        self.dht_publish(record).await?;
        log::info!("DHT signed content put");
        Ok(inner_hash)
    }

    /// Next monotonic, restart-persisted sequence for signed-at-key records.
    /// Callers that must embed the sequence in a value *before* publishing (the
    /// TNS/pool self-authenticating bundle signs over it) take it here and pass
    /// it back into [`dht_put_signed_at_key`], so both layers agree on it.
    pub async fn next_dht_sequence(&self) -> u64 {
        self.next_signed_content_sequence_above(0).await
    }

    /// Store signed content at an arbitrary DHT key (not content-addressed).
    /// `signer_keypair` is the *disposable* per-label key (not the zone master);
    /// `value` is stored verbatim (the caller seals it); `sequence` must be the
    /// same value the caller bound into `value`.
    pub async fn dht_put_signed_at_key(
        &self,
        signer_keypair: &crate::identity::Keypair,
        key: DhtId,
        value: &[u8],
        sequence: u64,
        ttl_secs: u32,
    ) -> Result<()> {
        let record = VerifiedRecord::new_signed_at_key(
            signer_keypair,
            key,
            value,
            sequence,
            Duration::from_secs(ttl_secs as u64),
        );
        self.dht_publish(record).await?;
        log::info!("TNS signed put at key {:?}", key);
        Ok(())
    }

    /// Publish an atomically preflighted local batch before launching walks.
    pub(crate) async fn dht_publish_tns_batch(
        &self,
        owner: &tarnet_api::types::ServiceId,
        records: Vec<VerifiedRecord>,
    ) -> Result<()> {
        let held: Vec<&DhtRecord> = records.iter().map(|r| r.record()).collect();
        self.note_owned_records(owner, &held).await;
        {
            let mut store = self.dht_store.lock().await;
            if !store.put_tns_local_batch(&records) {
                return Err(Error::Protocol(
                    "TNS publication exceeds storage capacity or value limits".into(),
                ));
            }
        }
        for record in records {
            let put = record.record().to_put_msg();
            self.dht_put_seen(&put, Some(record), None).await;
            self.dht_walker.launch_put(&put).await;
        }
        Ok(())
    }

    pub(crate) async fn persist_zone_tombstone(
        &self,
        sid: &tarnet_api::types::ServiceId,
        label: &str,
        retired: bool,
    ) -> Result<bool> {
        let mut zones = self.zone_published.lock().await;
        let zone = self.zone_working_set(&mut zones, sid).await;
        let deadline = if retired {
            Some(*zone.withdrawal_deadlines.entry(label.to_owned()).or_insert_with(withdrawal_deadline))
        } else {
            zone.withdrawal_deadlines.remove(label);
            None
        };
        if let Some(db) = self.db_for(sid).await {
            db.set_tns_tombstone(sid, label, deadline)?;
        }
        Ok(deadline.is_some_and(|end| end >= crate::dht::unix_secs()))
    }

    /// The database for state bound to identity `sid`: none for a throwaway
    /// identity, whose state lives in memory only. Every identity-bound
    /// write goes through here.
    pub(crate) async fn db_for(
        &self,
        sid: &tarnet_api::types::ServiceId,
    ) -> Option<&Arc<crate::state::StateDb>> {
        if self.identity_store.lock().await.is_ephemeral(sid) {
            return None;
        }
        self.db.as_ref()
    }

    /// Before publishing records owned by identity `owner`: a throwaway's
    /// are kept in memory only and remembered, so dropping it forgets them.
    pub(crate) async fn note_owned_records(&self, owner: &tarnet_api::types::ServiceId, records: &[&DhtRecord]) {
        if !self.identity_store.lock().await.is_ephemeral(owner) {
            return;
        }
        let ids: Vec<([u8; 64], [u8; 32])> =
            records.iter().map(|r| (*r.key.as_bytes(), *r.signer.as_bytes())).collect();
        {
            let mut store = self.dht_store.lock().await;
            for (key, signer) in &ids {
                store.mark_memory_only(key, signer);
            }
        }
        self.ephemeral_records.lock().await.entry(*owner).or_default().extend(ids);
    }

    /// Update one label in an owned zone's published working set
    /// (`label → serialized TnsRecord set`). Returns `Some(previous)` if it
    /// changed, `None` if it already held `records`.
    ///
    /// The working set lives in memory. It starts as the zone's local labels
    /// marked published (the label table is where persistent names live);
    /// everything else in it belongs to a live publisher — the identity's
    /// own `peer` or `intro` label, or a label a client published for as long
    /// as it stays connected — and is put back by that publisher after a
    /// restart, or not at all.
    ///
    /// Publishers go through [`crate::tns::set_zone_label`], which reverts
    /// the change if the re-signed root can't be published.
    pub(crate) async fn zone_published_update(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
        label: &str,
        records: Option<Vec<u8>>,
    ) -> Option<Option<Vec<u8>>> {
        let mut map = self.zone_published.lock().await;
        let entry = &mut self.zone_working_set(&mut map, zone_sid).await.labels;
        let previous = match records {
            Some(blob) => entry.insert(label.to_string(), blob),
            None => {
                if !entry.contains_key(label) {
                    return None;
                }
                entry.insert(label.to_string(), crate::tns::serialize_record_set(&[]))
            }
        };
        (previous != entry.get(label).cloned()).then_some(previous)
    }

    /// Undo a [`zone_published_update`] that set `label` to `applied`: put
    /// `previous` back, unless another publisher has changed it since.
    pub(crate) async fn zone_published_revert(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
        label: &str,
        applied: Option<&[u8]>,
        previous: Option<Vec<u8>>,
    ) {
        let mut map = self.zone_published.lock().await;
        let Some(entry) = map.get_mut(zone_sid) else {
            return;
        };
        let tombstone = crate::tns::serialize_record_set(&[]);
        if entry.labels.get(label).map(Vec::as_slice) != Some(applied.unwrap_or(&tombstone)) {
            return;
        }
        match previous {
            Some(blob) => entry.labels.insert(label.to_string(), blob),
            None => entry.labels.remove(label),
        };
    }

    /// What an owned zone holds at `label`, for resolving it here: the local
    /// label (published or not — a private petname resolves for its owner),
    /// else what a live publisher put in the working set. `None` if neither.
    pub(crate) async fn local_zone_label(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
        label: &str,
    ) -> Option<Vec<crate::tns::TnsRecord>> {
        if let Some(db) = &self.db {
            for key in self.zone_label_keys(zone_sid).await {
                if let Ok(Some((blobs, _publish))) = db.label_get(&key, label) {
                    return Some(
                        blobs
                            .iter()
                            .filter_map(|b| crate::tns::tns_record_from_bytes(b).ok().map(|(r, _)| r))
                            .collect(),
                    );
                }
            }
        }
        let map = self.zone_published.lock().await;
        let set = map.get(zone_sid)?.labels.get(label)?;
        crate::tns::deserialize_record_set(set).ok()
    }

    /// The zone's working set to sign, with a fresh sequence. Both are taken
    /// under one lock, so a higher sequence always carries a same-or-newer
    /// set: concurrent publishers (a hidden service's "intro" and a user
    /// label) can't invert.
    ///
    /// The sequence also beats any key descriptor held here. The counter
    /// is per node, so a zone key moved to another node (or a lost db)
    /// signs with a lower one, and stores refuse a lower sequence until the
    /// old descriptor expires. Copies held only elsewhere may still win.
    pub(crate) async fn zone_signing_snapshot(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
    ) -> (BTreeMap<String, Vec<u8>>, u64) {
        let mut map = self.zone_published.lock().await;
        let zone = self.zone_working_set(&mut map, zone_sid).await;
        let now = crate::dht::unix_secs();
        let snapshot = zone.labels.iter()
            .filter(|(label, _)| zone.withdrawal_deadlines.get(*label).is_none_or(|end| *end >= now))
            .map(|(label, set)| (label.clone(), set.clone()))
            .collect();
        let sequence = self.sequence_for(zone_sid, self.held_zone_sequence(zone_sid).await).await;
        (snapshot, sequence)
    }

    /// What a zone of ours currently publishes under `label`, if anything.
    pub(crate) async fn zone_label_current(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
        label: &str,
    ) -> Option<Vec<u8>> {
        let mut map = self.zone_published.lock().await;
        self.zone_working_set(&mut map, zone_sid).await.labels.get(label).cloned()
    }

    /// Snapshot one label and allocate its publication sequence under the same lock.
    pub(crate) async fn zone_label_signing_snapshot(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
        label: &str,
    ) -> (Option<Vec<u8>>, u64) {
        let mut map = self.zone_published.lock().await;
        let snapshot = self.zone_working_set(&mut map, zone_sid).await.labels.get(label).cloned();
        let sequence = self.sequence_for(zone_sid, self.held_zone_sequence(zone_sid).await).await;
        (snapshot, sequence)
    }

    /// `zone_sid`'s working set in `map` (the locked `zone_published`),
    /// loaded from the published local labels if not yet held.
    async fn zone_working_set<'a>(
        &self,
        map: &'a mut HashMap<tarnet_api::types::ServiceId, PublishedZone>,
        zone_sid: &tarnet_api::types::ServiceId,
    ) -> &'a mut PublishedZone {
        if !map.contains_key(zone_sid) {
            let loaded = self.published_labels(zone_sid).await;
            map.insert(*zone_sid, loaded);
        }
        map.get_mut(zone_sid).expect("loaded above")
    }

    /// The highest sequence of the zone's key descriptor held here, 0 if none.
    async fn held_zone_sequence(&self, zone_sid: &tarnet_api::types::ServiceId) -> u64 {
        self.dht_held(&crate::dht::zone_key(zone_sid))
            .await
            .iter()
            .filter(|r| {
                r.record_type == RecordType::ZoneKey
                    && tarnet_api::types::ServiceId::from_signing_pubkey(&r.signer_pubkey) == *zone_sid
            })
            .map(|r| r.sequence)
            .max()
            .unwrap_or(0)
    }

    /// The zone's local labels marked published, as a working set.
    async fn published_labels(
        &self,
        zone_sid: &tarnet_api::types::ServiceId,
    ) -> PublishedZone {
        let mut out = PublishedZone::default();
        let Some(db) = &self.db else {
            return out;
        };
        for key in self.zone_label_keys(zone_sid).await {
            for (label, blobs, publish) in db.label_list(&key).unwrap_or_default() {
                if !publish {
                    continue;
                }
                let records: Vec<crate::tns::TnsRecord> = blobs
                    .iter()
                    .filter_map(|b| crate::tns::tns_record_from_bytes(b).ok().map(|(r, _)| r))
                    .collect();
                out.labels.insert(label, crate::tns::serialize_record_set(&records));
            }
        }
        for (label, deadline) in db.tns_tombstones(zone_sid).unwrap_or_default() {
            let deadline = deadline.unwrap_or_else(|| {
                let end = withdrawal_deadline();
                if let Err(error) = db.set_tns_tombstone(zone_sid, &label, Some(end)) {
                    log::warn!("Could not save TNS withdrawal deadline: {error}");
                }
                end
            });
            out.labels.insert(label.clone(), crate::tns::serialize_record_set(&[]));
            out.withdrawal_deadlines.insert(label, deadline);
        }
        out
    }

    /// The label-table keys an owned zone's labels are filed under: the
    /// identity's name, or the ServiceId it was named by; the default
    /// identity's also under "".
    pub(super) async fn zone_label_keys(&self, zone_sid: &tarnet_api::types::ServiceId) -> Vec<String> {
        // Never the identity's name: a new identity reusing a deleted one's
        // name must not inherit its labels.
        let mut keys = vec![tarnet_api::types::encode_base32(zone_sid.as_bytes())];
        if *zone_sid == self.default_service_id().await {
            keys.push(String::new());
        }
        keys
    }

    /// Insert a record directly into the local DHT store, bypassing
    /// propagation. Test-only seam: the only way to place a record on a node
    /// such that a *peer* can obtain it solely via a DhtGet pull.
    #[doc(hidden)]
    pub async fn dht_store_insert_local_for_test(&self, record: crate::dht::DhtRecord) {
        self.dht_store
            .lock()
            .await
            .put(VerifiedRecord::verify_incoming(record, &self.certs).expect("test record must verify"));
    }

    // ── Watching ──

    /// Watch a DHT key for changes until `expiration_secs` passes: watch walks
    /// are relaunched every [`WATCH_REFRESH_INTERVAL`] meanwhile.
    pub async fn dht_watch(&self, key: &DhtId, expiration_secs: u32) {
        let secs = expiration_secs.min(crate::dht::MAX_WATCH_EXPIRATION_SECS);
        if secs == 0 {
            self.dht_unwatch(key).await;
            return;
        }
        let expires_at = Instant::now() + Duration::from_secs(secs as u64);
        {
            let mut watches = self.local_watches.lock().await;
            let watch = watches.entry(*key.as_bytes()).or_insert_with(|| LocalWatch::new(expires_at));
            if expires_at < watch.expires_at {
                if let Some(task) = watch.task.take() {
                    task.abort();
                }
            }
            watch.expires_at = expires_at;
        }
        self.launch_watch_round(key.as_bytes()).await;
        log::debug!("Watching DHT key {:?}", key);
    }

    /// Stop watching a DHT key. Registrations along the walks expire on their
    /// own; notifications that still arrive are dropped here.
    pub async fn dht_unwatch(&self, key: &DhtId) {
        self.local_watches.lock().await.remove(key.as_bytes());
    }

    /// Relaunch watch walks for every live local watch, and drop expired
    /// ones. Paths change with the topology, so watches are kept alive by the
    /// watcher rather than by the nodes on the old path.
    pub(crate) async fn dht_refresh_watches(&self) {
        let keys: Vec<[u8; 64]> = {
            let mut watches = self.local_watches.lock().await;
            watches.retain(|_, w| w.live());
            watches.keys().copied().collect()
        };
        for key in keys {
            self.launch_watch_round(&key).await;
        }
    }

    /// One round of watch walks for `key`, registered as the watch's current
    /// round before any leaves, so no fast notification is missed.
    async fn launch_watch_round(&self, key: &[u8; 64]) {
        let walks: Vec<([u8; 32], PeerId)> = self
            .dht_walker
            .first_hops()
            .await
            .into_iter()
            .map(|hop| (random_token(), hop))
            .collect();
        let mut watches = self.local_watches.lock().await;
        let (secs, deadline) = {
            let Some(w) = watches.get_mut(key).filter(|w| w.live()) else {
                return;
            };
            let secs = w
                .expires_at
                .saturating_duration_since(Instant::now())
                .min(WATCH_REGISTRATION)
                .as_secs()
                .max(1) as u32;
            if !w.new_round(walks.clone(), Duration::from_secs(secs as u64)) {
                return;
            }
            (secs, (Instant::now() + Duration::from_secs(secs as u64)).min(w.expires_at))
        };
        let msgs = walks
            .into_iter()
            .map(|(token, hop)| {
                let watch = DhtWatchMsg {
                    walk: WalkHeader::origin(),
                    key: *key,
                    query_token: token,
                    expiration_secs: secs,
                };
                (hop, watch.to_wire().encode())
            })
            .collect();
        let sender = self.sender.clone();
        let w = watches.get_mut(key).expect("watch held across registration");
        if let Some(task) = w.task.take() {
            task.abort();
        }
        w.task = Some(tokio::spawn(async move {
            sender.batch_until(msgs, deadline).await;
        }));
    }

    /// Take the DHT watch notification receiver.
    pub async fn take_dht_watch_receiver(&self) -> Option<mpsc::Receiver<(DhtId, DhtRecord)>> {
        self.dht_watch_rx.lock().await.take()
    }

    // ── Reading ──

    /// Search the DHT for `key` until `deadline`: a stream of distinct,
    /// verified records, those held here first, then what the walks bring
    /// back. The one way to read the DHT. Dropping the search cancels it.
    ///
    /// Walks find a record only probabilistically, so the search relaunches a
    /// fresh round of walks every [`SEARCH_RELAUNCH_INTERVAL`], up to
    /// [`SEARCH_ROUNDS`] rounds (keys can hold several records, so finding one
    /// does not stop the rounds; dropping the search does).
    pub async fn dht_search(&self, key: DhtId, deadline: Instant) -> DhtSearch {
        self.dht_search_with_divisor(key, deadline, 1).await
    }

    /// A signed descriptor can take most of the reverse path's lifetime to
    /// arrive when every available first hop is slow.
    pub(crate) async fn tns_lookup_budget(&self, fast_budget: Duration) -> Duration {
        if self.dht_walker.has_only_slow_links().await {
            fast_budget.max(QUERY_TOKEN_TTL)
        } else {
            fast_budget
        }
    }

    pub(crate) async fn dht_search_tns(&self, key: DhtId, deadline: Instant) -> DhtSearch {
        self.dht_search_with_divisor(key, deadline, 2).await
    }

    async fn dht_search_with_divisor(
        &self,
        key: DhtId,
        deadline: Instant,
        walk_divisor: usize,
    ) -> DhtSearch {
        let held: VecDeque<VerifiedRecord> = self
            .dht_store
            .lock()
            .await
            .verified_at(&key)
            .into_iter()
            .collect();
        // Bounded: past this many records waiting, responses are dropped.
        let (tx, rx) = mpsc::channel(SEARCH_BUFFER);
        // No time to wait: only what is held here.
        let tokens = if deadline > Instant::now() {
            Some(
                self.dht_walker
                    .launch_get(
                        key.as_bytes(),
                        (&self.dht_searches, &tx),
                        deadline,
                        walk_divisor,
                    )
                    .await,
            )
        } else {
            None
        };
        let rounds_left = if tokens.as_ref().map_or(true, SearchRound::is_empty) {
            SEARCH_ROUNDS
        } else {
            SEARCH_ROUNDS - 1
        };
        let slow_only = self.dht_walker.has_only_slow_links().await;
        let (relaunch_interval, extension) = if slow_only {
            (SLOW_SEARCH_RELAUNCH_INTERVAL, QUERY_TOKEN_TTL)
        } else {
            (SEARCH_RELAUNCH_INTERVAL, FAST_QUERY_EXTENSION)
        };
        DhtSearch {
            held,
            rx,
            tx,
            key,
            rounds: tokens
                .into_iter()
                .filter(|round| !round.is_empty())
                .collect(),
            deadline,
            latest: if deadline > Instant::now() {
                deadline.max(Instant::now() + extension)
            } else {
                deadline
            },
            rounds_left,
            next_round: Instant::now() + relaunch_interval,
            relaunch_interval,
            walk_divisor,
            seen: HashSet::new(),
            walker: self.dht_walker.clone(),
            registry: self.dht_searches.clone(),
        }
    }

    /// Whether the link to any of `hops` is slowly receiving a large
    /// message.
    pub(crate) async fn dht_receiving_slowly(&self, hops: &[PeerId]) -> bool {
        self.dht_walker.receiving_slowly(hops).await
    }

    /// The records held here at `key` (placed here by walks, or our own),
    /// without searching.
    pub async fn dht_held(&self, key: &DhtId) -> Vec<DhtRecord> {
        self.dht_store.lock().await.get(key).into_iter().cloned().collect()
    }

    /// The plaintext of the content behind `handle`, searched for until
    /// `timeout`.
    pub async fn dht_get_content(&self, handle: &ContentHandle, timeout: Duration) -> Option<Vec<u8>> {
        let key = crate::dht::content_key(handle);
        let mut search = self.dht_search(key, Instant::now() + timeout).await;
        while let Some(rec) = search.next().await {
            if let Ok(plain) = crate::dht::content_address_get(handle, &rec.record().value) {
                return Some(plain);
            }
        }
        None
    }

    /// The signed copies of the content behind `handle`: (signer, plaintext),
    /// everything that has arrived once the first has, searched for until
    /// `timeout`. Records that don't decrypt to it are skipped.
    pub async fn dht_get_signed_content(&self, handle: &ContentHandle, timeout: Duration) -> Vec<(PeerId, Vec<u8>)> {
        let key = crate::dht::content_key(handle);
        let mut search = self.dht_search(key, Instant::now() + timeout).await;
        let mut results: Vec<(PeerId, Vec<u8>)> = Vec::new();
        while let Some(rec) = search.next().await {
            let r = rec.record();
            if r.record_type != RecordType::SignedContent || results.iter().any(|(s, _)| *s == r.signer) {
                continue;
            }
            if let Ok(plain) = crate::dht::content_address_get(handle, &r.value) {
                results.push((r.signer, plain));
            }
            if !results.is_empty() && search.is_idle() {
                break;
            }
        }
        results
    }
}

/// Search rounds (initial + relaunches) before a search just waits out its
/// deadline.
const SEARCH_ROUNDS: u32 = 3;
/// Time between search rounds.
const SEARCH_RELAUNCH_INTERVAL: Duration = Duration::from_millis(1500);
const SLOW_SEARCH_RELAUNCH_INTERVAL: Duration = Duration::from_secs(30);
/// Records a search buffers before its reader takes them.
const SEARCH_BUFFER: usize = 256;

/// A live DHT search: a stream of distinct verified records for one key (see
/// [`Node::dht_search`]). [`Drop`] deregisters the query tokens, cancelling
/// the search.
pub struct DhtSearch {
    /// Records held here when the search began, yielded first.
    held: VecDeque<VerifiedRecord>,
    rx: mpsc::Receiver<VerifiedRecord>,
    tx: mpsc::Sender<VerifiedRecord>,
    key: DhtId,
    /// Owned rounds keep registrations and outbound tasks alive together.
    rounds: Vec<SearchRound>,
    deadline: Instant,
    rounds_left: u32,
    next_round: Instant,
    relaunch_interval: Duration,
    /// How far the deadline may move while replies are still arriving.
    latest: Instant,
    walk_divisor: usize,
    /// Records already yielded, so one delivered over several walks is
    /// surfaced once.
    seen: HashSet<(PeerId, u64, RecordType, [u8; 32])>,
    walker: DhtWalker,
    registry: Arc<SearchRegistry>,
}

impl DhtSearch {
    /// The neighbours this search's walks went out through.
    pub fn hops(&self) -> Vec<PeerId> {
        let mut hops: Vec<PeerId> = self.rounds.iter().flat_map(|r| r.hops()).copied().collect();
        hops.sort_unstable_by_key(|p| p.0);
        hops.dedup();
        hops
    }

    /// Nothing is waiting to be yielded right now.
    pub fn is_idle(&self) -> bool {
        self.held.is_empty() && self.rx.is_empty()
    }

    /// Past the deadline: move it on if a reply is still arriving slowly
    /// from where our walks went.
    async fn extend(&mut self) -> bool {
        let now = Instant::now();
        if now >= self.latest
            || self.rounds.is_empty()
            || !self.walker.receiving_slowly(self.rounds.iter().flat_map(|r| r.hops())).await
        {
            return false;
        }
        self.deadline = (now + SLOW_REPLY_WINDOW).min(self.latest);
        // Waiting for what is on its way, not asking again.
        self.rounds_left = 0;
        true
    }

    /// Await the next distinct verified record, or `None` once the deadline
    /// passes. A reply still arriving slowly moves the deadline on, up to
    /// [`QUERY_TOKEN_TTL`] after the search began.
    pub async fn next(&mut self) -> Option<VerifiedRecord> {
        loop {
            let rec = match self.held.pop_front() {
                Some(rec) => rec,
                None => {
                    let now = Instant::now();
                    if now >= self.deadline {
                        if self.extend().await {
                            continue;
                        }
                        self.rounds.clear();
                        return None;
                    }
                    let relaunch = self.rounds_left > 0;
                    let wake = if relaunch {
                        self.next_round.min(self.deadline)
                    } else {
                        self.deadline
                    };
                    tokio::select! {
                        r = self.rx.recv() => r?,
                        _ = tokio::time::sleep(wake.saturating_duration_since(now)) => {
                            if Instant::now() >= self.deadline {
                                // Extended or ended at the top of the loop.
                                continue;
                            }
                            if relaunch && Instant::now() >= self.next_round {
                                self.next_round = Instant::now() + self.relaunch_interval;
                                if self.walker.receiving_slowly(self.rounds.iter().flat_map(|round| round.hops())).await {
                                    continue;
                                }
                                let tokens = self
                                    .walker
                                    .launch_get(self.key.as_bytes(), (&self.registry, &self.tx), self.deadline, self.walk_divisor)
                                    .await;
                                if !tokens.is_empty() {
                                    self.rounds_left -= 1;
                                    self.rounds.push(tokens);
                                }
                            }
                            continue;
                        }
                    }
                }
            };
            let r = rec.record();
            if r.is_expired() {
                continue;
            }
            let id = (
                r.signer,
                r.sequence,
                r.record_type,
                tarnet_api::bundle::h("tarnet local record seen", &[&r.value]),
            );
            if self.seen.insert(id) {
                return Some(rec);
            }
        }
    }
}

#[cfg(test)]
mod lifetime_regressions {
    use super::*;

    #[tokio::test]
    async fn dropping_a_watch_cancels_its_pending_batch() {
        let mut watch = LocalWatch::new(Instant::now() + WATCH_REGISTRATION);
        let task = tokio::spawn(std::future::pending::<()>());
        let cancelled = task.abort_handle();
        watch.task = Some(task);
        drop(watch);
        tokio::task::yield_now().await;
        assert!(cancelled.is_finished());
    }

    #[test]
    fn refresh_keeps_all_unexpired_watch_paths() {
        let peer = PeerId([1; 32]);
        let mut watch = LocalWatch::new(Instant::now() + WATCH_REGISTRATION);
        for token in 0..3 {
            watch.last_round = Instant::now().checked_sub(Duration::from_secs(31));
            assert!(watch.new_round(vec![([token; 32], peer)], WATCH_REGISTRATION));
        }
        assert!(!watch.new_round(vec![([4; 32], peer)], WATCH_REGISTRATION));
        for token in 0..3 {
            assert!(watch.owns(&[token; 32], &peer));
        }
        watch.tokens[0].2 = Instant::now();
        assert!(!watch.owns(&[0; 32], &peer));
    }

    #[test]
    fn cancelling_a_round_releases_both_registrations() {
        let registry = Arc::new(SearchRegistry::new(HashMap::new()));
        let queries = Arc::new(std::sync::Mutex::new(QueryTokens::new(1, QUERY_TOKEN_TTL)));
        let (tx, _rx) = mpsc::channel(1);
        registry.lock().unwrap().insert([1; 32], tx);
        queries.lock().unwrap().try_insert([1; 32], QueryToken {
            prev: PeerId([0; 32]), key: [0; 64], next: vec![], cancelled: false,
        }).unwrap();
        let round = SearchRound { registry: registry.clone(), query_tokens: queries.clone(), tokens: vec![[1; 32]], task: None, cancel: None };
        drop(round);
        assert!(registry.lock().unwrap().is_empty());
        assert!(queries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn search_deadline_and_cancellation_own_all_resources() {
        use crate::transport::tcp::TcpTransport;
        use tokio::net::{TcpListener, TcpStream};
        let local = Keypair::generate();
        let remote = Keypair::generate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            PeerLink::responder(Box::new(TcpTransport::new(stream)), &remote).await.unwrap()
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let link = PeerLink::initiator(Box::new(TcpTransport::new(stream)), &local, None).await.unwrap();
        let _remote_link = server.await.unwrap();
        let node = Node::new(local);
        node.links.lock().await.insert(link.remote_peer(), Arc::new(link));
        let key = DhtId([7; 64]);
        let (held, _) = VerifiedRecord::new_content(b"held", WATCH_REGISTRATION);
        let held_key = held.record().key;
        node.dht_store.lock().await.put(held);
        let mut held_search = tokio::time::timeout(Duration::from_millis(100),
            node.dht_search(held_key, Instant::now() + Duration::from_secs(10)))
            .await.expect("walk launch blocked a held result");
        assert!(held_search.next().await.is_some());
        drop(held_search);
        assert!(node.query_tokens.lock().unwrap().is_empty());
        assert!(node.dht_searches.lock().unwrap().is_empty());
        let mut search = node.dht_search(key, Instant::now() + Duration::from_millis(20)).await;
        let task = search.rounds[0].task.as_ref().unwrap().abort_handle();
        assert!(!node.query_tokens.lock().unwrap().is_empty());
        tokio::task::yield_now().await;
        assert!(tokio::time::timeout(Duration::from_millis(100), search.next()).await.unwrap().is_none());
        assert!(node.query_tokens.lock().unwrap().is_empty(), "deadline retained reverse-path capacity");
        assert!(node.dht_searches.lock().unwrap().is_empty());
        drop(search);
        tokio::task::yield_now().await;
        assert!(task.is_finished(), "cancelled search left its send task alive");
        assert!(node.query_tokens.lock().unwrap().is_empty());
        assert!(node.dht_searches.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_application_queue_does_not_block_watch_protocols() {
        let node = Node::new(Keypair::generate());
        let kp = Keypair::generate_throwaway();
        let key = DhtId([42; 64]);
        node.local_watches.lock().await.insert(
            *key.as_bytes(),
            LocalWatch::new(Instant::now() + WATCH_REGISTRATION),
        );
        for sequence in 0..257 {
            let record =
                VerifiedRecord::new_signed_at_key(&kp, key, b"news", sequence, WATCH_REGISTRATION);
            tokio::time::timeout(Duration::from_secs(1), node.tell_app(record))
                .await
                .unwrap();
        }
        assert_eq!(
            node.local_watches.lock().await[key.as_bytes()].told[&kp.peer_id()],
            255
        );
        let mut receiver = node.take_dht_watch_receiver().await.unwrap();
        receiver.recv().await.unwrap();
        node.tell_app(VerifiedRecord::new_signed_at_key(
            &kp,
            key,
            b"news",
            256,
            WATCH_REGISTRATION,
        ))
        .await;
        assert_eq!(
            node.local_watches.lock().await[key.as_bytes()].told[&kp.peer_id()],
            256
        );
    }
    #[tokio::test]
    async fn refused_publications_report_failure() {
        let node = Node::new(Keypair::generate());
        let mut limits = StorageLimits::default();
        limits.max_records = 0;
        *node.dht_store.lock().await = DhtStore::with_limits(&node.peer_id(), limits);
        assert!(node.dht_put_content(b"no capacity").await.is_err());
        assert_eq!(node.dht_store.lock().await.record_count(), 0);
    }

    #[tokio::test]
    async fn an_offline_search_does_not_consume_a_walk_round() {
        let node = Node::new(Keypair::generate());
        let search = node
            .dht_search(DhtId([7; 64]), Instant::now() + Duration::from_secs(10))
            .await;
        assert!(search.rounds.is_empty());
        assert_eq!(search.rounds_left, SEARCH_ROUNDS);
    }

    #[test]
    fn an_offline_watch_does_not_delay_its_first_real_launch() {
        let mut watch = LocalWatch::new(Instant::now() + WATCH_REGISTRATION);
        assert!(!watch.new_round(Vec::new(), WATCH_REGISTRATION));
        assert!(watch.new_round(vec![([1; 32], PeerId([2; 32]))], WATCH_REGISTRATION));
    }
    #[test]
    fn short_watch_extensions_remain_bounded_without_dropping_live_paths() {
        let mut watch = LocalWatch::new(Instant::now() + WATCH_REGISTRATION);
        for round in 0..4 {
            assert!(watch.new_round(
                vec![([round; 32], PeerId([2; 32])); crate::dht::MAX_WALKS],
                Duration::from_secs(1)
            ));
        }
        assert!(!watch.new_round(vec![([9; 32], PeerId([2; 32]))], Duration::from_secs(1)));
        assert!(watch.owns(&[0; 32], &PeerId([2; 32])));
        assert_eq!(watch.tokens.len(), 4 * crate::dht::MAX_WALKS);
    }
}
