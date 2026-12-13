//! Small terminal UI for inspecting and managing the local daemon: its
//! identities, routing, service configuration, TNS records and DHT. The
//! daemon remains the source of truth for everything shown.

use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::DefaultTerminal;
use tarnet_api::service::{ServiceApi, TnsRecord, TnsResolution};
use tarnet_api::types::{
    ContentHandle, IdentityScheme, KemAlgo, LinkStatus, NodeStatus, PeerId, PeerStatus,
    PrivacyLevel, ServiceId, SigningAlgo,
};
use tarnet_client::IpcServiceApi;
use tarnet_expose::expose::ServiceConfig;

mod layout;

use crate::{connect_daemon, Cli};

// Tab indices, in display order.
const NODE: usize = 0;
const IDENTITIES: usize = 1;
const ROUTING: usize = 2;
const SERVICES: usize = 3;
const TNS: usize = 4;
const LOOKUP: usize = 5;
const DHT: usize = 6;
const TAB_COUNT: usize = 7;

/// How often the node status (peers, routing table) is re-polled.
const STATUS_REFRESH: Duration = Duration::from_secs(2);
/// How long a DHT playground GET waits for the network.
const DHT_GET_TIMEOUT_SECS: u32 = 15;
const DHT_HISTORY: usize = 50;

/// Bounds the identity form offers. The daemon takes any value; past these
/// circuits only get slower, and an intro point needs one each.
const MAX_HOPS: u8 = 6;
const MAX_INTRO_POINTS: u8 = 10;

/// A named identity as the daemon lists it.
struct Identity {
    name: String,
    sid: ServiceId,
    privacy: PrivacyLevel,
    hops: u8,
    scheme: IdentityScheme,
    signing: SigningAlgo,
    kem: Vec<KemAlgo>,
}

type Label = (String, Vec<TnsRecord>, bool);

struct ServiceFile {
    name: String,
    path: PathBuf,
    config: Result<ServiceConfig, String>,
}

struct App {
    client: Arc<IpcServiceApi>,
    services_dir: PathBuf,
    tab: usize,
    selected: usize,
    detail_scroll: u16,
    /// The identity whose zone TNS edits and lookups start from.
    identity: usize,
    identities: Vec<Identity>,
    labels: Vec<Label>,
    services: Vec<ServiceFile>,
    status: Option<NodeStatus>,
    lookup: Option<(String, String)>,
    lookup_task: Option<LookupTask>,
    message: String,
    input: Option<Input>,
    form: Option<IdentityForm>,
    last_refresh: Instant,
    dht_ops: Vec<DhtOp>,
    pending: Option<Pending>,
}

/// Cancel abandoned lookups on replacement or when the TUI closes.
struct LookupTask(tokio::task::JoinHandle<String>);

impl Drop for LookupTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One entry in the DHT playground history (newest first).
struct DhtOp {
    kind: &'static str,
    /// Hex content handle; empty when a PUT failed before producing one.
    handle: String,
    data: Option<Vec<u8>>,
    ok: bool,
    note: String,
}

/// A slow daemon call, deferred so the "working" state is drawn first.
enum Pending {
    DhtPut(Vec<u8>),
    DhtGet([u8; 64]),
    SaveIdentity(IdentityForm),
}

enum Input {
    Resolve(String),
    SetName(String),
    SetType {
        name: String,
        value: String,
    },
    SetValue {
        name: String,
        kind: String,
        value: String,
    },
    SetPublic {
        name: String,
        kind: String,
        value: String,
        answer: String,
    },
    Remove(String),
    DhtPut(String),
    DhtGet(String),
    /// Type the identity's name to delete it.
    DeleteIdentity {
        name: String,
        typed: String,
    },
}

impl Input {
    fn help(&self) -> &'static str {
        match self {
            Self::SetName(_) => "Give a Tarnet identity or service a name you can remember. A ServiceId is its long address; a zone is an identity's list of names.\nNames start from your selected identity's list, not a shared DNS root. Your alice can differ from someone else's alice.\nEnter one name, e.g. alice or ssh. Use @ for this identity itself.\nAn existing name's records will be replaced.",
            Self::SetType { .. } => "Choose what you want this name to do:\nzone: save someone's address book; reach their names as ssh.alice.\nidentity: give an identity's long address a short name.\nvhost: name a hosted service, such as a website.\nalias: give an existing name another name.\ntext: save a note, not a connection address.\nExample: enter zone to add someone as alice.",
            Self::SetValue { kind, .. } => match kind.to_ascii_lowercase().as_str() {
                "identity" => "Use this for a direct nickname for one identity. It does not let you look up names inside that identity's zone; use zone for that.\nExample: label alice + this value makes alice resolve to that identity.\nFormat: paste its full 52-character ServiceId, without quotes. Find your own on the Identities tab; ask the other person for theirs.\nExample: K8SGMKEVVV0R4C9SRFKN92RS4RTKWTTCTK146RYSQZEJ0K63AXSG",
                "zone" => "Use this to reach names someone else manages.\nExample: label alice + Alice's ServiceId lets ssh.alice look up ssh in Alice's records. Alice must publish ssh for you to find it.\nThere is no global DNS root. a.b.c.d is read d -> c -> b -> a: adding d is not enough. d, c and b must each lead to a zone with the next record.\nalice alone looks for @ in Alice's zone; it does not create a service there.\nFormat: paste the other identity's full 52-character ServiceId, without quotes.\nExample: K8SGMKEVVV0R4C9SRFKN92RS4RTKWTTCTK146RYSQZEJ0K63AXSG",
                "vhost" => "Use this to name a service hosted by an identity, such as blog.\nThe host must run a service configured for this exact record label. Adding the record does not start a server or expose a local port.\nAn alias can give it another name while keeping the original service destination.\nFormat: paste the hosting identity's full 52-character ServiceId, without quotes.\nExample: K8SGMKEVVV0R4C9SRFKN92RS4RTKWTTCTK146RYSQZEJ0K63AXSG",
                "alias" => "Use this to give an existing name another name.\nExample: label blog + value @ sends blog to this zone's @ record. This is one-way: @ does not point back to blog.\nFormat: @, a name such as ssh.alice, or ssh.<ServiceId> to start in an explicit zone. Replace <ServiceId> with the full address; no quotes.\nTargets start in the alias's zone, not the caller's zone. You cannot jump back to a caller's private nicknames or a parent with '..'.\nNames to the left are kept: ssh.friend with friend -> alice becomes ssh.alice. The target must support that lookup.\nThe target must exist and be readable by the resolver. Publishing an alias does not publish its target; loops fail.",
                "text" => "Use this for a note attached to a name, such as contact details. It does not make the name connect to a service.\nFormat: non-empty plain text. Spaces are allowed; do not add quotes.\nExample: contact=alice@example.com",
                _ => "Choose identity, zone, vhost, alias, or text. Press Esc to cancel and start again.",
            },
            Self::SetPublic { .. } => "Should other people be able to look up this record?\ny or yes: save here and share through Tarnet's distributed network (DHT).\nn or blank: save only here. Useful for your own nicknames for other people.\nSharing does not reserve a global name. Others still need a path to your zone or your ServiceId. They also need access to each target record.\nAnyone who knows your ServiceId and guesses this label can read a shared record.",
            Self::DeleteIdentity { .. } => "Deleting an identity destroys its keys. Its ServiceId stops working for good: nobody can reach it, and it can never be recreated.\nIts TNS labels and published records are withdrawn, and services configured for it stop being reachable.\nType the identity's name exactly to confirm.",
            _ => "",
        }
    }

    fn value_mut(&mut self) -> &mut String {
        match self {
            Self::Resolve(v)
            | Self::SetName(v)
            | Self::Remove(v)
            | Self::DhtPut(v)
            | Self::DhtGet(v) => v,
            Self::SetType { value, .. } | Self::SetValue { value, .. } => value,
            Self::SetPublic { answer, .. } => answer,
            Self::DeleteIdentity { typed, .. } => typed,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Resolve(_) => "Resolve name".into(),
            Self::SetName(_) => "Record label (@, ssh, alice)".into(),
            Self::SetType { .. } => "Type (identity, zone, vhost, alias, text)".into(),
            Self::SetValue { .. } => "Value (ServiceId or text)".into(),
            Self::SetPublic { .. } => "Publish to DHT? (y/N)".into(),
            Self::Remove(_) => "Remove selected record? (y/N)".into(),
            Self::DhtPut(_) => "Put content (text, or @path to a file)".into(),
            Self::DhtGet(_) => "Get content handle (128 hex chars)".into(),
            Self::DeleteIdentity { name, .. } => format!("Delete identity '{name}'? Type its name"),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::Resolve(_) => "Lookup",
            Self::SetName(_) | Self::SetType { .. } | Self::SetValue { .. } | Self::SetPublic { .. } => {
                "Add TNS record"
            }
            Self::Remove(_) => "Remove record",
            Self::DhtPut(_) | Self::DhtGet(_) => "DHT",
            Self::DeleteIdentity { .. } => "Delete identity",
        }
    }

    /// Destructive prompts are drawn in the warning colour.
    fn destructive(&self) -> bool {
        matches!(self, Self::Remove(_) | Self::DeleteIdentity { .. })
    }
}

/// Ready-made privacy settings: (name, summary, hidden, intro points, hops).
const PRESETS: [(&str, &str, bool, u8, u8); 4] = [
    ("Public · direct", "fastest; this node's address is visible both ways", false, 0, 0),
    ("Public · relayed", "findable, but outgoing connections go through a relay", false, 0, 1),
    ("Hidden", "reached only by rendezvous; outgoing through 3 relays", true, 3, 3),
    ("Hidden · max", "more intro points and relays; slowest", true, 5, 5),
];

/// The preset a new identity starts from: Public · relayed.
const DEFAULT_PRESET: usize = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
    Name,
    Preset,
    Inbound,
    IntroPoints,
    Hops,
    Submit,
}

/// The create / change-privacy form for an identity.
#[derive(Clone)]
struct IdentityForm {
    /// The identity being changed and its current (privacy, hops); none
    /// when creating one.
    editing: Option<(String, PrivacyLevel, u8)>,
    name: String,
    hidden: bool,
    intro_points: u8,
    hops: u8,
    field: Field,
    /// The anonymity reduction was shown; the next submit goes ahead.
    confirmed: bool,
    error: Option<String>,
}

impl IdentityForm {
    fn create() -> Self {
        // Public by default: direct inbound connections are the fast path.
        // Hidden is one keypress away.
        let (_, _, hidden, _, hops) = PRESETS[DEFAULT_PRESET];
        Self {
            editing: None,
            name: String::new(),
            hidden,
            intro_points: 3,
            hops,
            field: Field::Name,
            confirmed: false,
            error: None,
        }
    }

    fn edit(identity: &Identity) -> Self {
        let (hidden, intro_points) = match identity.privacy {
            PrivacyLevel::Public => (false, 3),
            PrivacyLevel::Hidden { intro_points } => (true, intro_points),
        };
        Self {
            editing: Some((identity.name.clone(), identity.privacy, identity.hops)),
            name: identity.name.clone(),
            hidden,
            intro_points,
            hops: identity.hops,
            field: Field::Preset,
            confirmed: false,
            error: None,
        }
    }

    fn privacy(&self) -> PrivacyLevel {
        if self.hidden {
            PrivacyLevel::Hidden { intro_points: self.intro_points }
        } else {
            PrivacyLevel::Public
        }
    }

    /// The fields shown, in order.
    fn fields(&self) -> Vec<Field> {
        let mut fields = Vec::with_capacity(6);
        if self.editing.is_none() {
            fields.push(Field::Name);
        }
        fields.extend([Field::Preset, Field::Inbound]);
        if self.hidden {
            fields.push(Field::IntroPoints);
        }
        fields.extend([Field::Hops, Field::Submit]);
        fields
    }

    fn preset(&self) -> Option<usize> {
        preset_of(self.privacy(), self.hops)
    }

    fn step_field(&mut self, forward: bool) {
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.field).unwrap_or(0);
        let next = if forward {
            (at + 1).min(fields.len() - 1)
        } else {
            at.saturating_sub(1)
        };
        self.field = fields[next];
    }

    /// Change the focused field's value one step (←/→).
    fn adjust(&mut self, up: bool) {
        match self.field {
            Field::Preset => {
                let n = PRESETS.len();
                let next = match (self.preset(), up) {
                    (Some(i), true) => (i + 1) % n,
                    (Some(i), false) => (i + n - 1) % n,
                    (None, true) => 0,
                    (None, false) => n - 1,
                };
                let (_, _, hidden, intro, hops) = PRESETS[next];
                self.hidden = hidden;
                if hidden {
                    self.intro_points = intro;
                }
                self.hops = hops;
            }
            Field::Inbound => {
                self.hidden = !self.hidden;
                if self.hidden && self.intro_points == 0 {
                    self.intro_points = 3;
                }
            }
            Field::IntroPoints => {
                self.intro_points = if up {
                    (self.intro_points + 1).min(MAX_INTRO_POINTS)
                } else {
                    self.intro_points.saturating_sub(1).max(1)
                }
            }
            Field::Hops => {
                self.hops = if up {
                    (self.hops + 1).min(MAX_HOPS)
                } else {
                    self.hops.saturating_sub(1)
                }
            }
            Field::Name | Field::Submit => return,
        }
        self.confirmed = false;
        self.error = None;
    }

    /// What this change gives up, compared with the identity's current
    /// settings; empty when nothing (or when creating).
    fn reductions(&self) -> Vec<String> {
        let Some((_, old_privacy, old_hops)) = &self.editing else {
            return Vec::new();
        };
        let mut out = Vec::new();
        match (old_privacy, self.privacy()) {
            (PrivacyLevel::Hidden { .. }, PrivacyLevel::Public) => {
                out.push("hidden → public: this node's address becomes findable".to_string())
            }
            (PrivacyLevel::Hidden { intro_points: old }, PrivacyLevel::Hidden { intro_points: new })
                if new < *old =>
            {
                out.push(format!("intro points {old} → {new}: easier to take offline"))
            }
            _ => {}
        }
        if self.hops < *old_hops {
            out.push(format!("outbound hops {old_hops} → {}: fewer relays between you and destinations", self.hops));
        }
        out
    }
}

/// The preset matching these settings, if any.
fn preset_of(privacy: PrivacyLevel, hops: u8) -> Option<usize> {
    PRESETS.iter().position(|&(_, _, hidden, intro, h)| {
        h == hops
            && match privacy {
                PrivacyLevel::Public => !hidden,
                PrivacyLevel::Hidden { intro_points } => hidden && intro == intro_points,
            }
    })
}

/// Identity labels the TUI accepts: what a TNS label and a services file
/// can name without quoting.
fn valid_identity_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("Give the identity a name");
    }
    if name.len() > 63 {
        return Err("Names are at most 63 characters");
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("Use letters, digits, - and _ only");
    }
    Ok(())
}

pub(super) async fn run(cli: &Cli, services_dir: Option<&Path>) {
    let client = connect_daemon(cli).await;
    let mut app = App {
        client,
        services_dir: services_dir.map(Path::to_path_buf).unwrap_or_else(|| {
            tarnet_api::ipc::services_dir_for(&tarnet_api::ipc::default_config_dir())
        }),
        tab: 0,
        selected: 0,
        detail_scroll: 0,
        identity: 0,
        identities: Vec::new(),
        labels: Vec::new(),
        services: Vec::new(),
        status: None,
        lookup: None,
        lookup_task: None,
        message: String::new(),
        input: None,
        form: None,
        last_refresh: Instant::now(),
        dht_ops: Vec::new(),
        pending: None,
    };
    app.refresh().await;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!("tarnet tui requires a terminal");
        return;
    }
    let mut terminal = match ratatui::try_init() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}", e);
            return;
        }
    };
    let result = app.event_loop(&mut terminal).await;
    ratatui::restore();
    if let Err(e) = result {
        eprintln!("TUI error: {}", e);
    }
}

impl App {
    fn identity_name(&self) -> &str {
        self.identities
            .get(self.identity)
            .map(|i| i.name.as_str())
            .unwrap_or("default")
    }

    async fn refresh(&mut self) {
        self.refresh_identities().await;
        self.refresh_labels().await;
        self.refresh_status().await;
        self.services = read_services(&self.services_dir);
        if !self.services_dir.is_dir() {
            self.message = format!("Service directory not found: {} (use --services-dir for a custom daemon directory)", self.services_dir.display());
        }
        self.selected = self.selected.min(self.item_count().saturating_sub(1));
    }

    /// Re-list identities, keeping the active zone by name.
    async fn refresh_identities(&mut self) {
        let old_name = self.identity_name().to_string();
        match self.client.list_identities().await {
            Ok(ids) => {
                self.identities = ids
                    .into_iter()
                    .map(|(name, sid, privacy, hops, scheme, signing, kem)| Identity {
                        name,
                        sid,
                        privacy,
                        hops,
                        scheme,
                        signing,
                        kem,
                    })
                    .collect();
                self.identity = self
                    .identities
                    .iter()
                    .position(|i| i.name == old_name)
                    .or_else(|| self.identities.iter().position(|i| i.name == "default"))
                    .unwrap_or(0);
            }
            Err(e) => self.message = format!("Identity lookup failed: {e}"),
        }
    }

    /// Re-poll the daemon status. On the routing and node tabs the selection
    /// follows its peer, so a re-sorted table doesn't move the cursor.
    async fn refresh_status(&mut self) {
        let keep = match self.tab {
            ROUTING => self.sorted_routes().get(self.selected).map(|r| r.0),
            NODE => self.sorted_peers().get(self.selected).map(|p| p.peer_id),
            _ => None,
        };
        self.status = Some(self.client.node_status().await);
        self.last_refresh = Instant::now();
        if let Some(peer) = keep {
            let found = match self.tab {
                ROUTING => self.sorted_routes().iter().position(|r| r.0 == peer),
                _ => self.sorted_peers().iter().position(|p| p.peer_id == peer),
            };
            if let Some(i) = found {
                self.selected = i;
            }
        }
        self.selected = self.selected.min(self.item_count().saturating_sub(1));
    }

    /// Routes ordered by cost, then destination, so the table is stable
    /// between polls.
    fn sorted_routes(&self) -> Vec<&(PeerId, PeerId, u32)> {
        let mut routes: Vec<_> = self
            .status
            .as_ref()
            .map(|s| s.routes.iter().collect())
            .unwrap_or_default();
        routes.sort_by_key(|(dest, _, cost)| (*cost, *dest));
        routes
    }

    /// Connected peers, fastest active link first.
    fn sorted_peers(&self) -> Vec<&PeerStatus> {
        let mut peers: Vec<_> = self
            .status
            .as_ref()
            .map(|s| s.peers.iter().collect())
            .unwrap_or_default();
        peers.sort_by_key(|p| {
            let rtt = best_link(p).map_or(u64::MAX, |l| if l.rtt_us == 0 { u64::MAX - 1 } else { l.rtt_us });
            (rtt, p.peer_id)
        });
        peers
    }

    /// The link a packet to `next_hop` leaves on: its active link, or any.
    fn link_to(&self, next_hop: &PeerId) -> Option<&LinkStatus> {
        let peer = self
            .status
            .as_ref()?
            .peers
            .iter()
            .find(|p| p.peer_id == *next_hop)?;
        best_link(peer)
    }

    fn set_tab(&mut self, tab: usize) {
        self.tab = tab % TAB_COUNT;
        self.selected = if self.tab == IDENTITIES { self.identity } else { 0 };
        self.detail_scroll = 0;
    }

    async fn refresh_labels(&mut self) {
        match self
            .client
            .tns_list_labels(Some(self.identity_name()))
            .await
        {
            Ok(labels) => self.labels = labels,
            Err(e) => {
                self.labels.clear();
                self.message = format!("TNS labels: {e}");
            }
        }
    }

    fn item_count(&self) -> usize {
        match self.tab {
            NODE => self.status.as_ref().map_or(0, |s| s.peers.len()),
            IDENTITIES => self.identities.len(),
            ROUTING => self.status.as_ref().map_or(0, |s| s.routes.len()),
            SERVICES => self.services.len(),
            TNS => self.labels.len(),
            DHT => self.dht_ops.len(),
            _ => 0,
        }
    }

    /// Make identity `index` the zone TNS edits and lookups start from.
    async fn use_identity(&mut self, index: usize) {
        if index < self.identities.len() {
            self.identity = index;
            self.message = format!("Zone is now {}", self.identity_name());
            self.refresh_labels().await;
        }
    }

    async fn event_loop(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        loop {
            self.poll_lookup().await;
            if self.last_refresh.elapsed() >= STATUS_REFRESH {
                self.refresh_status().await;
            }
            self.draw(terminal)?;
            if let Some(pending) = self.pending.take() {
                self.run_pending(pending).await;
                continue;
            }
            // Wake periodically so the node and routing views stay live.
            if !event::poll(Duration::from_millis(500))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press && key.kind != KeyEventKind::Repeat {
                continue;
            }
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                break;
            }
            if self.form.is_some() {
                self.form_key(key);
                continue;
            }
            if self.input.is_some() {
                match key.code {
                    KeyCode::Esc => self.input = None,
                    KeyCode::PageDown => self.detail_scroll = self.detail_scroll.saturating_add(3),
                    KeyCode::PageUp => self.detail_scroll = self.detail_scroll.saturating_sub(3),
                    KeyCode::Backspace => {
                        self.input.as_mut().unwrap().value_mut().pop();
                    }
                    KeyCode::Enter => self.submit().await,
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        self.input.as_mut().unwrap().value_mut().push(c)
                    }
                    _ => {}
                }
                continue;
            }
            match key.code {
                KeyCode::Char('q') => break,
                KeyCode::Char(c @ '1'..='7') => self.set_tab((c as u8 - b'1') as usize),
                KeyCode::Tab | KeyCode::Right => self.set_tab(self.tab + 1),
                KeyCode::BackTab | KeyCode::Left => self.set_tab(self.tab + TAB_COUNT - 1),
                KeyCode::Char('j') | KeyCode::Down => {
                    self.selected = (self.selected + 1).min(self.item_count().saturating_sub(1));
                    self.detail_scroll = 0;
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.selected = self.selected.saturating_sub(1);
                    self.detail_scroll = 0;
                }
                KeyCode::Home => self.selected = 0,
                KeyCode::End => self.selected = self.item_count().saturating_sub(1),
                KeyCode::PageDown => self.detail_scroll = self.detail_scroll.saturating_add(5),
                KeyCode::PageUp => self.detail_scroll = self.detail_scroll.saturating_sub(5),
                KeyCode::Char('r') => {
                    self.message = "Refreshed".into();
                    self.refresh().await;
                }
                KeyCode::Char('z') => {
                    if !self.identities.is_empty() {
                        let next = (self.identity + 1) % self.identities.len();
                        self.use_identity(next).await;
                        if self.tab != IDENTITIES {
                            self.selected = 0;
                        }
                        self.detail_scroll = 0;
                    }
                }
                KeyCode::Char('/') => {
                    self.tab = LOOKUP;
                    self.detail_scroll = 0;
                    self.input = Some(Input::Resolve(String::new()));
                }
                // Identities
                KeyCode::Char('n') if self.tab == IDENTITIES => {
                    self.form = Some(IdentityForm::create());
                }
                KeyCode::Char('e') if self.tab == IDENTITIES => {
                    if let Some(identity) = self.identities.get(self.selected) {
                        if identity.scheme == IdentityScheme::Throwaway {
                            self.message = "Throwaway identities are configured when created".into();
                        } else {
                            self.form = Some(IdentityForm::edit(identity));
                        }
                    }
                }
                KeyCode::Char('x') | KeyCode::Delete if self.tab == IDENTITIES => {
                    match self.identities.get(self.selected) {
                        Some(i) if i.name == "default" => {
                            self.message = "The default identity can't be deleted (failed)".into()
                        }
                        Some(i) => {
                            self.detail_scroll = 0;
                            self.input = Some(Input::DeleteIdentity {
                                name: i.name.clone(),
                                typed: String::new(),
                            })
                        }
                        None => {}
                    }
                }
                KeyCode::Enter | KeyCode::Char(' ') if self.tab == IDENTITIES => {
                    self.use_identity(self.selected).await
                }
                // TNS
                KeyCode::Char('a') if self.tab == TNS => {
                    self.detail_scroll = 0;
                    self.input = Some(Input::SetName(String::new()))
                }
                KeyCode::Char('d') if self.tab == TNS && self.selected < self.labels.len() => {
                    self.input = Some(Input::Remove(String::new()))
                }
                // Services
                KeyCode::Char('e')
                    if self.tab == SERVICES && self.selected < self.services.len() =>
                {
                    self.edit_service(terminal).await?
                }
                KeyCode::Char('R') => match self.client.reload().await {
                    Ok(()) => {
                        self.message = "Daemon reload requested; use <r> to inspect again".into()
                    }
                    Err(e) => self.message = format!("Reload failed: {e}"),
                },
                // DHT
                KeyCode::Char('p') if self.tab == DHT => {
                    self.input = Some(Input::DhtPut(String::new()))
                }
                KeyCode::Char('g') if self.tab == DHT => {
                    self.input = Some(Input::DhtGet(String::new()))
                }
                KeyCode::Enter if self.tab == DHT => {
                    // Re-fetch the selected entry's handle from the network.
                    if let Some(h) = self
                        .dht_ops
                        .get(self.selected)
                        .and_then(|op| parse_handle(&op.handle).ok())
                    {
                        self.start_get(h);
                    }
                }
                KeyCode::Enter if self.tab == SERVICES => self.inspect_service().await,
                KeyCode::Enter if self.tab == TNS => self.inspect_label().await,
                _ => {}
            }
        }
        Ok(())
    }

    /// A key while the identity form is open.
    fn form_key(&mut self, key: KeyEvent) {
        let form = self.form.as_mut().unwrap();
        match key.code {
            KeyCode::Esc => self.form = None,
            KeyCode::Tab | KeyCode::Down => form.step_field(true),
            KeyCode::BackTab | KeyCode::Up => form.step_field(false),
            KeyCode::Left => form.adjust(false),
            KeyCode::Right => form.adjust(true),
            KeyCode::Char(' ') if form.field != Field::Name => form.adjust(true),
            KeyCode::Char('-') if form.field != Field::Name => form.adjust(false),
            KeyCode::Char('+') if form.field != Field::Name => form.adjust(true),
            KeyCode::Backspace if form.field == Field::Name => {
                form.name.pop();
                form.error = None;
            }
            KeyCode::Char(c)
                if form.field == Field::Name && !key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                form.name.push(c);
                form.error = None;
            }
            KeyCode::Enter => {
                if form.editing.is_none() {
                    if let Err(e) = valid_identity_name(&form.name) {
                        form.error = Some(e.into());
                        form.field = Field::Name;
                        return;
                    }
                    if self.identities.iter().any(|i| i.name == form.name) {
                        form.error = Some(format!("An identity named '{}' already exists", form.name));
                        form.field = Field::Name;
                        return;
                    }
                }
                if !form.reductions().is_empty() && !form.confirmed {
                    form.confirmed = true;
                    form.field = Field::Submit;
                    return;
                }
                let form = self.form.take().unwrap();
                self.message = match &form.editing {
                    None => format!("Creating identity '{}' (generating post-quantum keys)…", form.name),
                    Some((name, ..)) => format!("Updating '{name}'…"),
                };
                self.pending = Some(Pending::SaveIdentity(form));
            }
            _ => {}
        }
    }

    async fn submit(&mut self) {
        self.detail_scroll = 0;
        let input = self.input.take().unwrap();
        match input {
            Input::Resolve(name) if !name.trim().is_empty() => self.resolve(&name),
            Input::SetName(name) if !name.trim().is_empty() => {
                self.input = Some(Input::SetType {
                    name,
                    value: String::new(),
                })
            }
            Input::SetType { name, value } if !value.trim().is_empty() => {
                self.input = Some(Input::SetValue {
                    name,
                    kind: value,
                    value: String::new(),
                })
            }
            Input::SetValue { name, kind, value } if !value.trim().is_empty() => {
                self.input = Some(Input::SetPublic {
                    name,
                    kind,
                    value,
                    answer: String::new(),
                })
            }
            Input::SetPublic {
                name,
                kind,
                value,
                answer,
            } => {
                let record = match parse_record(&kind, &value) {
                    Ok(r) => r,
                    Err(e) => {
                        self.message = e;
                        return;
                    }
                };
                let public = answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes");
                match self
                    .client
                    .tns_set_label(Some(self.identity_name()), &name, vec![record], public)
                    .await
                {
                    Ok(()) => {
                        self.message = format!(
                            "Set {name} in {} ({})",
                            self.identity_name(),
                            if public { "public" } else { "private" }
                        );
                        self.refresh_labels().await;
                    }
                    Err(e) => self.message = format!("Set failed: {e}"),
                }
            }
            Input::DhtPut(text) if !text.is_empty() => {
                let data = match text.strip_prefix('@') {
                    Some(path) => match fs::read(path.trim()) {
                        Ok(d) => d,
                        Err(e) => {
                            self.message = format!("Cannot read {}: {e} (failed)", path.trim());
                            return;
                        }
                    },
                    None => text.into_bytes(),
                };
                self.message = format!("Storing {} bytes in the DHT…", data.len());
                self.pending = Some(Pending::DhtPut(data));
            }
            Input::DhtGet(handle) if !handle.trim().is_empty() => match parse_handle(&handle) {
                Ok(h) => self.start_get(h),
                Err(e) => self.message = format!("Invalid handle: {e}"),
            },
            Input::Remove(answer)
                if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") =>
            {
                if let Some((name, _, _)) = self.labels.get(self.selected) {
                    let name = name.clone();
                    match self
                        .client
                        .tns_remove_label(Some(self.identity_name()), &name)
                        .await
                    {
                        Ok(()) => {
                            self.message = format!("Removed {name}");
                            self.refresh_labels().await;
                            self.selected = self.selected.min(self.labels.len().saturating_sub(1));
                        }
                        Err(e) => self.message = format!("Remove failed: {e}"),
                    }
                }
            }
            Input::DeleteIdentity { name, typed } => {
                if typed != name {
                    self.message = format!("Not deleted: the name didn't match '{name}'");
                    return;
                }
                match self.client.delete_identity(&name).await {
                    Ok(()) => {
                        self.message = format!("Deleted identity '{name}'");
                        self.refresh_identities().await;
                        self.refresh_labels().await;
                        self.selected = self.selected.min(self.identities.len().saturating_sub(1));
                    }
                    Err(e) => self.message = format!("Delete failed: {e}"),
                }
            }
            _ => {}
        }
    }

    fn start_get(&mut self, handle: [u8; 64]) {
        self.message = format!("Fetching from the DHT (up to {DHT_GET_TIMEOUT_SECS}s)…");
        self.pending = Some(Pending::DhtGet(handle));
    }

    async fn run_pending(&mut self, pending: Pending) {
        let op = match pending {
            Pending::SaveIdentity(form) => return self.save_identity(form).await,
            Pending::DhtPut(data) => match self.client.dht_put(&data).await {
                Ok(handle) => DhtOp {
                    kind: "PUT",
                    handle: hex(handle.as_bytes()),
                    note: format!("stored {} bytes", data.len()),
                    data: Some(data),
                    ok: true,
                },
                Err(e) => DhtOp {
                    kind: "PUT",
                    handle: String::new(),
                    data: None,
                    ok: false,
                    note: format!("put failed: {e}"),
                },
            },
            Pending::DhtGet(handle) => {
                match self
                    .client
                    .dht_get(&ContentHandle(handle), DHT_GET_TIMEOUT_SECS)
                    .await
                {
                    Some(data) => DhtOp {
                        kind: "GET",
                        handle: hex(&handle),
                        note: format!("retrieved {} bytes", data.len()),
                        data: Some(data),
                        ok: true,
                    },
                    None => DhtOp {
                        kind: "GET",
                        handle: hex(&handle),
                        data: None,
                        ok: false,
                        note: format!("not found within {DHT_GET_TIMEOUT_SECS}s"),
                    },
                }
            }
        };
        self.message = format!("{} {}", op.kind, op.note);
        if !op.ok {
            self.message.push_str(" (failed)");
        }
        self.dht_ops.insert(0, op);
        self.dht_ops.truncate(DHT_HISTORY);
        self.selected = 0;
        self.detail_scroll = 0;
        self.tab = DHT;
    }

    /// Create or update the identity the form describes. On failure the
    /// form comes back with the daemon's error.
    async fn save_identity(&mut self, mut form: IdentityForm) {
        let privacy = form.privacy();
        let result = match &form.editing {
            None => self
                .client
                .create_identity(&form.name, privacy, form.hops, IdentityScheme::DEFAULT)
                .await
                .map(|_| format!("Created identity '{}'", form.name)),
            Some((name, ..)) => self
                .client
                .update_identity(name, privacy, form.hops)
                .await
                .map(|_| format!("Updated '{name}': {}", describe_privacy(privacy, form.hops))),
        };
        match result {
            Ok(message) => {
                self.message = message;
                self.refresh_identities().await;
                if let Some(i) = self.identities.iter().position(|i| i.name == form.name) {
                    self.selected = i;
                    if form.editing.is_none() {
                        self.use_identity(i).await;
                        self.message = format!("Created identity '{}'; it is now the active zone", form.name);
                    }
                }
                self.tab = IDENTITIES;
            }
            Err(e) => {
                self.message = format!("Saving the identity failed: {e}");
                form.error = Some(e.to_string());
                form.confirmed = false;
                self.form = Some(form);
            }
        }
    }

    fn start_lookup<F>(&mut self, title: String, work: F)
    where
        F: std::future::Future<Output = String> + Send + 'static,
    {
        self.lookup_task = Some(LookupTask(tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(30), work).await {
                Ok(description) => description,
                Err(_) => "Resolution timed out without a conclusive answer".into(),
            }
        })));
        self.lookup = Some((title, "Resolving… (waiting for a response)".into()));
        self.tab = LOOKUP;
        self.detail_scroll = 0;
    }

    async fn poll_lookup(&mut self) {
        if self
            .lookup_task
            .as_ref()
            .is_some_and(|task| task.0.is_finished())
        {
            let mut task = self.lookup_task.take().unwrap();
            let description = match (&mut task.0).await {
                Ok(description) => description,
                Err(e) => format!("Lookup failed: {e}"),
            };
            if let Some((_, text)) = &mut self.lookup {
                *text = description;
            }
        }
    }

    fn resolve(&mut self, name: &str) {
        let zone = self.identities.get(self.identity).map(|i| i.sid);
        let client = Arc::clone(&self.client);
        let name = name.to_string();
        self.start_lookup(name.clone(), async move {
            let zone = match zone {
                Some(zone) => zone,
                None => client.default_service_id().await,
            };
            let client = client.as_ref();
            let lookup =
                |zone, label: String| async move { client.tns_lookup_label(zone, &label).await };
            let mut steps = Vec::new();
            let result = resolve_lookup(&lookup, zone, &name, 0, &mut steps).await;
            describe_trace(&steps, &result)
        });
    }

    async fn inspect_label(&mut self) {
        if let Some((name, _, _)) = self.labels.get(self.selected) {
            let name = name.clone();
            self.resolve(&name);
        }
    }

    async fn inspect_service(&mut self) {
        let Some(file) = self.services.get(self.selected) else {
            return;
        };
        let Ok(cfg) = &file.config else {
            self.message = "Fix the TOML error before resolving".into();
            return;
        };
        if !cfg.publish {
            self.message = "This service has publish = false; no TNS record is expected".into();
            return;
        }
        let name = cfg.subdomain.clone().unwrap_or_else(|| "@".into());
        let zone_name = cfg.identity.as_deref().unwrap_or("default");
        let Some(zone) = self.identities.iter().find(|i| i.name == zone_name).map(|i| i.sid) else {
            self.message = format!("Identity '{zone_name}' is absent on this daemon");
            return;
        };
        let expected_sid = match cfg.target.as_deref() {
            Some(target) => match ServiceId::parse(target) {
                Ok(sid) => sid,
                Err(e) => {
                    self.message = format!("Invalid target in {}: {e}", file.name);
                    return;
                }
            },
            None => zone,
        };
        let expected_kind = if cfg.subdomain.is_none() || cfg.record.as_deref() == Some("identity")
        {
            "IDENTITY"
        } else {
            "VHOST"
        };
        let use_default = zone_name == "default";
        let title = format!("{}.{} (service {})", name, zone_name, file.name);
        let client = Arc::clone(&self.client);
        self.start_lookup(title, async move {
            let result = if use_default {
                client.tns_resolve_name(&name).await
            } else {
                client.tns_resolve(zone, &name).await
            };
            match result {
                Ok(ref r) => compare_resolution(r, expected_kind, expected_sid),
                Err(e) => format!("Lookup failed: {e}"),
            }
        });
    }

    async fn edit_service(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        let path = self.services[self.selected].path.clone();
        ratatui::restore();
        let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".into());
        let result = Command::new(&editor).arg(&path).status();
        *terminal = ratatui::try_init()?;
        self.message = match result {
            Ok(s) if s.success() => {
                format!("Saved {}. Use <R> to reload the daemon", path.display())
            }
            Ok(s) => format!("Editor exited with {s}"),
            Err(e) => format!("Could not open editor: {e}"),
        };
        self.services = read_services(&self.services_dir);
        Ok(())
    }

    fn draw(&self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        terminal.draw(|frame| layout::render(frame, self))?;
        Ok(())
    }
}

/// A peer's active link, or any.
fn best_link(peer: &PeerStatus) -> Option<&LinkStatus> {
    peer.links
        .iter()
        .filter(|l| l.state == "active")
        .min_by_key(|l| l.rtt_us)
        .or_else(|| peer.links.first())
}

/// One line on what these settings mean, e.g. "hidden (3 intro points), 3 hops".
fn describe_privacy(privacy: PrivacyLevel, hops: u8) -> String {
    let inbound = match privacy {
        PrivacyLevel::Public => "public".to_string(),
        PrivacyLevel::Hidden { intro_points } => format!("hidden ({intro_points} intro points)"),
    };
    let outbound = match hops {
        0 => "direct".to_string(),
        1 => "1 hop".to_string(),
        n => format!("{n} hops"),
    };
    format!("{inbound}, {outbound}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a 64-byte content handle from 128 hex characters.
fn parse_handle(text: &str) -> Result<[u8; 64], String> {
    let text = text.trim();
    if text.len() != 128 || !text.is_ascii() {
        return Err(format!("expected 128 hex chars, got {}", text.len()));
    }
    let mut out = [0u8; 64];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| "not valid hex".to_string())?;
    }
    Ok(out)
}

fn read_services(dir: &Path) -> Vec<ServiceFile> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let name = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let config = fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|s| toml::from_str(&s).map_err(|e| e.to_string()));
            ServiceFile { name, path, config }
        })
        .collect()
}

fn short_record(record: &TnsRecord) -> String {
    match record {
        TnsRecord::Identity(s) => format!("IDENTITY {s}"),
        TnsRecord::Zone(s) => format!("ZONE {s}"),
        TnsRecord::VHost(s) => format!("VHOST {s}"),
        TnsRecord::Alias(a) => format!("ALIAS {a}"),
        TnsRecord::Text(t) => format!("TEXT {t}"),
        other => format!("{other:?}"),
    }
}

struct LookupStep {
    zone: ServiceId,
    label: String,
    records: Vec<TnsRecord>,
    direct_zone: bool,
}

async fn resolve_lookup<F, Fut>(
    lookup: &F,
    zone: ServiceId,
    name: &str,
    depth: usize,
    steps: &mut Vec<LookupStep>,
) -> TnsResolution
where
    F: Fn(ServiceId, String) -> Fut,
    Fut: std::future::Future<Output = tarnet_api::error::ApiResult<Vec<TnsRecord>>>,
{
    if depth >= 16 {
        return TnsResolution::Error("max delegation/redirect depth exceeded".into());
    }

    let labels: Vec<&str> = name.split('.').rev().collect();
    if labels.is_empty() || labels.iter().any(|l| l.is_empty()) {
        return TnsResolution::Error("invalid name: empty label".into());
    }

    let mut current_zone = zone;
    let mut current_depth = depth;
    let mut label_idx = 0;

    while label_idx < labels.len() {
        if current_depth >= 16 {
            return TnsResolution::Error("max delegation/redirect depth exceeded".into());
        }
        current_depth += 1;

        let label = labels[label_idx];
        let is_terminal = label_idx == labels.len() - 1;

        if !is_terminal {
            if let Some(zone_id) = tarnet_api::types::decode_base32(label)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .map(ServiceId)
            {
                steps.push(LookupStep {
                    zone: current_zone,
                    label: label.into(),
                    records: vec![TnsRecord::Zone(zone_id)],
                    direct_zone: true,
                });
                current_zone = zone_id;
                label_idx += 1;
                continue;
            }
        }

        let step = steps.len();
        steps.push(LookupStep {
            zone: current_zone,
            label: label.into(),
            records: Vec::new(),
            direct_zone: false,
        });
        let records = match lookup(current_zone, label.to_string()).await {
            Ok(records) => records,
            Err(e) => return TnsResolution::Error(e.to_string()),
        };
        steps[step].records = records.clone();

        if records.is_empty() {
            return TnsResolution::NotFound;
        }

        if let Some(alias_target) = records.iter().find_map(|r| match r {
            TnsRecord::Alias(s) => Some(s.clone()),
            _ => None,
        }) {
            let remaining: Vec<&str> = labels[label_idx + 1..].iter().rev().copied().collect();
            let new_name = if remaining.is_empty() {
                alias_target.clone()
            } else {
                format!("{}.{}", remaining.join("."), alias_target)
            };

            return Box::pin(resolve_lookup(
                lookup,
                current_zone,
                &new_name,
                current_depth,
                steps,
            ))
            .await;
        }

        if is_terminal {
            if let Some(serving) = records.iter().find_map(|r| match r {
                TnsRecord::VHost(sid) => Some(*sid),
                _ => None,
            }) {
                return TnsResolution::VHost {
                    serving,
                    canonical_label: label.to_string(),
                };
            }

            if let Some(zone_sid) = records.iter().find_map(|r| match r {
                TnsRecord::Zone(sid) => Some(*sid),
                _ => None,
            }) {
                return match Box::pin(resolve_lookup(lookup, zone_sid, "@", current_depth, steps))
                    .await
                {
                    TnsResolution::NotFound => TnsResolution::Records(records),
                    apex => apex,
                };
            }
            return TnsResolution::Records(records);
        }

        if let Some(next_zone) = records.iter().find_map(|r| match r {
            TnsRecord::Zone(sid) => Some(*sid),
            _ => None,
        }) {
            current_zone = next_zone;
            label_idx += 1;
        } else {
            return TnsResolution::Error(format!(
                "non-terminal label '{}' has no Zone or Alias",
                label
            ));
        }
    }

    TnsResolution::NotFound
}

fn describe_trace(steps: &[LookupStep], result: &TnsResolution) -> String {
    let mut lines = vec!["Recursive resolution (rightmost label first):".to_string()];
    for (i, step) in steps.iter().enumerate() {
        lines.push(format!(
            "\n{}. {} in zone {}{}",
            i + 1,
            step.label,
            step.zone,
            if step.direct_zone {
                " (direct zone)"
            } else {
                ""
            }
        ));
        if step.records.is_empty() {
            lines.push("   No records returned".into());
        } else {
            lines.extend(
                step.records
                    .iter()
                    .map(|r| format!("   {}", short_record(r))),
            );
        }
    }
    lines.push(format!("\nResult:\n{}", describe_resolution(result)));
    lines.join("\n")
}

fn describe_resolution(result: &TnsResolution) -> String {
    match result {
        TnsResolution::Records(records) if records.is_empty() => "No terminal records returned".into(),
        TnsResolution::Records(records) => records.iter().map(short_record).collect::<Vec<_>>().join("\n"),
        TnsResolution::VHost { serving, canonical_label } => format!("VHOST {serving}\nCanonical label: {canonical_label}"),
        TnsResolution::NotFound => "Not found in this zone. Check the zone, delegation, publication, and daemon connectivity.".into(),
        TnsResolution::Error(e) => format!("Resolution error: {e}"),
    }
}

fn compare_resolution(result: &TnsResolution, kind: &str, sid: ServiceId) -> String {
    let actual = describe_resolution(result);
    let matches = match result {
        TnsResolution::VHost { serving, .. } => kind == "VHOST" && *serving == sid,
        TnsResolution::Records(records) => records.iter().any(|r| match r {
            TnsRecord::Identity(s) => kind == "IDENTITY" && *s == sid,
            TnsRecord::VHost(s) => kind == "VHOST" && *s == sid,
            _ => false,
        }),
        _ => false,
    };
    format!(
        "Expected: {kind} {sid}\nObserved: {actual}\n{}",
        if matches {
            "MATCH: TNS points to the configured service identity."
        } else {
            "MISMATCH: inspect target, identity, publication, and reload state."
        }
    )
}

fn parse_record(kind: &str, value: &str) -> Result<TnsRecord, String> {
    match kind.to_ascii_lowercase().as_str() {
        "identity" => ServiceId::parse(value)
            .map(TnsRecord::Identity)
            .map_err(|e| e.to_string()),
        "zone" => ServiceId::parse(value)
            .map(TnsRecord::Zone)
            .map_err(|e| e.to_string()),
        "vhost" => ServiceId::parse(value)
            .map(TnsRecord::VHost)
            .map_err(|e| e.to_string()),
        "alias" => Ok(TnsRecord::Alias(value.into())),
        "text" => Ok(TnsRecord::Text(value.into())),
        _ => Err("Type must be identity, zone, vhost, alias, or text".into()),
    }
}

fn input_text(input: &Input) -> &str {
    match input {
        Input::Resolve(s)
        | Input::SetName(s)
        | Input::Remove(s)
        | Input::DhtPut(s)
        | Input::DhtGet(s) => s,
        Input::SetType { value, .. } | Input::SetValue { value, .. } => value,
        Input::SetPublic { answer, .. } => answer,
        Input::DeleteIdentity { typed, .. } => typed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unanswered_lookup_keeps_ui_available_and_can_be_replaced() {
        // No daemon connection is needed to exercise background lookup handling.
        let mut task = LookupTask(tokio::spawn(std::future::pending::<String>()));
        tokio::task::yield_now().await;
        assert!(!task.0.is_finished());
        // Checking for a result must return even when no NX response arrives.
        assert!(tokio::time::timeout(Duration::from_millis(100), async {
            if task.0.is_finished() {
                let _ = (&mut task.0).await;
            }
        })
        .await
        .is_ok());
        let abandoned = task.0.abort_handle();
        drop(task);
        tokio::task::yield_now().await;
        assert!(abandoned.is_finished());
        let mut replacement = LookupTask(tokio::spawn(async { "answer".to_string() }));
        assert_eq!((&mut replacement.0).await.unwrap(), "answer");
    }

    #[tokio::test]
    async fn recursive_lookup_traces_delegation_alias_and_apex() {
        let home = ServiceId([1; 32]);
        let friend = ServiceId([2; 32]);
        let target = ServiceId([3; 32]);
        let lookup = |zone, label: String| {
            std::future::ready(Ok(match (zone, label.as_str()) {
                (z, "friend") if z == home => vec![TnsRecord::Zone(friend)],
                (z, "site") if z == friend => vec![TnsRecord::Alias("@".into())],
                (z, "@") if z == friend => vec![TnsRecord::VHost(target)],
                _ => vec![],
            }))
        };
        for (name, expected) in [
            ("site.friend".to_string(), vec!["friend", "site", "@"]),
            ("friend".to_string(), vec!["friend", "@"]),
            (format!("site.{friend}"), vec!["direct", "site", "@"]),
        ] {
            let mut steps = Vec::new();
            let result = resolve_lookup(&lookup, home, &name, 0, &mut steps).await;
            assert!(
                matches!(result, TnsResolution::VHost { serving, ref canonical_label } if serving == target && canonical_label == "@")
            );
            let labels: Vec<_> = steps
                .iter()
                .map(|s| {
                    if s.direct_zone {
                        "direct"
                    } else {
                        s.label.as_str()
                    }
                })
                .collect();
            assert_eq!(labels, expected);
            assert_eq!(steps.last().unwrap().zone, friend);
            let display = describe_trace(&steps, &result);
            assert!(display.contains("1."));
            assert!(display.contains("Result:"));
        }
    }

    #[tokio::test]
    async fn recursive_lookup_bounds_cycles_and_reports_missing_labels() {
        let zone = ServiceId([1; 32]);
        let lookup = |_, label: String| {
            std::future::ready(Ok(if label == "loop" {
                vec![TnsRecord::Alias("loop".into())]
            } else {
                vec![]
            }))
        };
        let mut steps = Vec::new();
        let result = resolve_lookup(&lookup, zone, "loop", 0, &mut steps).await;
        assert!(matches!(result, TnsResolution::Error(_)));
        assert_eq!(steps.len(), 16);
        steps.clear();
        let result = resolve_lookup(&lookup, zone, "missing", 0, &mut steps).await;
        assert!(matches!(result, TnsResolution::NotFound));
        assert_eq!(steps.len(), 1);
        steps.clear();
        let result = resolve_lookup(&lookup, zone, "bad..name", 0, &mut steps).await;
        assert!(matches!(result, TnsResolution::Error(_)));
        assert!(steps.is_empty());
    }

    #[test]
    fn identity_form_presets_round_trip_and_flag_reductions() {
        let mut form = IdentityForm::create();
        assert_eq!(form.preset(), Some(DEFAULT_PRESET), "new identities start public, relayed");
        assert!(!form.hidden && form.hops == 1);
        assert_eq!(form.fields().first(), Some(&Field::Name));
        form.field = Field::Preset;
        form.adjust(true);
        assert_eq!(form.preset(), Some(2));
        assert_eq!(form.intro_points, 3);
        form.adjust(true);
        assert_eq!(form.preset(), Some(3));
        form.adjust(true);
        assert_eq!(form.preset(), Some(0));
        assert!(!form.hidden && form.hops == 0);
        assert!(!form.fields().contains(&Field::IntroPoints), "no intro points when public");
        form.field = Field::Hops;
        form.adjust(true);
        assert_eq!(form.preset(), Some(1));
        form.adjust(true);
        assert_eq!(form.preset(), None, "custom settings match no preset");

        let identity = Identity {
            name: "svc".into(),
            sid: ServiceId([1; 32]),
            privacy: PrivacyLevel::Hidden { intro_points: 3 },
            hops: 3,
            scheme: IdentityScheme::Rooted,
            signing: SigningAlgo::Rooted,
            kem: vec![KemAlgo::MlKem1024P521],
        };
        let mut edit = IdentityForm::edit(&identity);
        assert!(!edit.fields().contains(&Field::Name), "a name can't be changed");
        assert!(edit.reductions().is_empty());
        edit.field = Field::Inbound;
        edit.adjust(true);
        edit.field = Field::Hops;
        edit.adjust(false);
        assert_eq!(edit.reductions().len(), 2);
        for _ in 0..20 {
            edit.adjust(true);
        }
        assert_eq!(edit.hops, MAX_HOPS);
    }

    #[test]
    fn identity_names_are_checked_before_the_daemon() {
        assert!(valid_identity_name("entry-1").is_ok());
        assert!(valid_identity_name("").is_err());
        assert!(valid_identity_name("has space").is_err());
        assert!(valid_identity_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn handle_parsing_requires_128_hex_chars() {
        assert!(parse_handle(&"ab".repeat(64)).is_ok());
        assert!(parse_handle(&format!("  {}\n", "01".repeat(64))).is_ok());
        assert!(parse_handle("abcd").is_err());
        assert!(parse_handle(&"zz".repeat(64)).is_err());
        assert!(parse_handle(&"é".repeat(64)).is_err());
    }

    #[test]
    fn deployment_diagnostic_distinguishes_target_and_record_type() {
        let wanted = ServiceId([1; 32]);
        let other = ServiceId([2; 32]);
        let answer = TnsResolution::VHost {
            serving: wanted,
            canonical_label: "ssh".into(),
        };
        assert!(compare_resolution(&answer, "VHOST", wanted).contains("MATCH:"));
        assert!(compare_resolution(&answer, "VHOST", other).contains("MISMATCH:"));
        assert!(compare_resolution(&answer, "IDENTITY", wanted).contains("MISMATCH:"));
        assert!(
            compare_resolution(&TnsResolution::NotFound, "VHOST", wanted).contains("MISMATCH:")
        );
    }
}
