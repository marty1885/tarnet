//! Parser for the daemon's nftables-style firewall configuration.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tarnet_api::service::PortMode;
use tarnet_api::types::{decode_base32, ServiceId};

use super::{Action, ConnState, Firewall, Match};
use crate::types::PeerId;
use crate::wire::MessageType;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ServiceAction {
    Accept,
    Drop,
    Reject,
    Redirect { to: ServiceId, port: Option<String> },
}

struct ServiceRule {
    from: Option<Arc<HashSet<ServiceId>>>,
    port: Option<String>,
    mode: Option<PortMode>,
    action: ServiceAction,
}

struct ServiceChain {
    policy: ServiceAction,
    rules: Vec<ServiceRule>,
}

#[derive(Default)]
pub(crate) struct Ruleset {
    pub wire: Option<Firewall>,
    services: HashMap<ServiceId, ServiceChain>,
}

impl Ruleset {
    pub fn evaluate(
        &self,
        identity: ServiceId,
        from: ServiceId,
        port: &str,
        mode: PortMode,
    ) -> ServiceAction {
        let Some(chain) = self.services.get(&identity) else {
            return ServiceAction::Accept;
        };
        chain
            .rules
            .iter()
            .find(|rule| {
                rule.from.as_ref().is_none_or(|ids| ids.contains(&from))
                    && rule.port.as_deref().is_none_or(|p| p == port)
                    && rule.mode.is_none_or(|m| m == mode)
            })
            .map_or(&chain.policy, |rule| &rule.action)
            .clone()
    }

    pub fn parse(input: &str, resolve: impl Fn(&str) -> Option<ServiceId>) -> Result<Self, String> {
        let mut parser = Parser::new(input)?;
        let mut tables = HashSet::new();
        let mut ruleset = Self::default();
        while !parser.tokens.as_slice().is_empty() {
            parser.expect("table")?;
            let table = parser.value()?;
            if !tables.insert(table.clone()) {
                return Err(parser.error(format!("duplicate table {table}")));
            }
            parser.expect("{")?;
            let mut sets = HashMap::new();
            let mut service_chain = false;
            while !parser.take("}") {
                if parser.take("set") {
                    let name = parser.value()?;
                    parser.expect("{")?;
                    parser.expect("type")?;
                    parser.expect("service_id")?;
                    parser.expect(";")?;
                    parser.expect("elements")?;
                    parser.expect("=")?;
                    let ids = Arc::new(parser.sid_set()?);
                    parser.expect(";")?;
                    parser.expect("}")?;
                    if sets.insert(name.clone(), ids).is_some() {
                        return Err(parser.error(format!("duplicate set {name}")));
                    }
                    continue;
                }
                parser.expect("chain")?;
                if parser.take("wire") {
                    parser.expect("input")?;
                    if ruleset.wire.is_some() {
                        return Err(parser.error("only one wire input chain is allowed"));
                    }
                    ruleset.wire = Some(parser.wire_chain()?);
                } else {
                    parser.expect("input")?;
                    if service_chain {
                        return Err(
                            parser.error("only one identity input chain per table is allowed")
                        );
                    }
                    service_chain = true;
                    let (identity, chain) = parser.service_chain(&sets)?;
                    let sid = resolve(&identity).ok_or_else(|| {
                        parser.error(format!("unknown local identity {identity}"))
                    })?;
                    if ruleset.services.insert(sid, chain).is_some() {
                        return Err(parser.error(format!("duplicate input chain for {identity}")));
                    }
                }
            }
        }
        Ok(ruleset)
    }
}

struct Parser {
    tokens: std::vec::IntoIter<(usize, String, bool)>,
    line: usize,
}

impl Parser {
    fn new(input: &str) -> Result<Self, String> {
        let mut tokens = Vec::new();
        for (index, line) in input.lines().enumerate() {
            let line_no = index + 1;
            let mut chars = line.char_indices().peekable();
            while let Some((start, c)) = chars.next() {
                let (value, quoted) = match c {
                    c if c.is_whitespace() => continue,
                    '#' => break,
                    '{' | '}' | ';' | ',' | '(' | ')' | '=' => (c.to_string(), false),
                    '!' if chars.next_if(|&(_, c)| c == '=').is_some() => ("!=".into(), false),
                    '"' => {
                        let mut end = None;
                        while let Some((i, c)) = chars.next() {
                            if c == '"' {
                                end = Some(i + 1);
                                break;
                            }
                            if c == '\\' {
                                chars.next();
                            }
                        }
                        let end =
                            end.ok_or_else(|| format!("line {line_no}: unterminated string"))?;
                        let value = serde_json::from_str(&line[start..end])
                            .map_err(|e| format!("line {line_no}: invalid string: {e}"))?;
                        (value, true)
                    }
                    c if c.is_ascii_alphanumeric() || matches!(c, '@' | '_' | '-' | '.') => {
                        while chars
                            .next_if(|&(_, c)| {
                                c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
                            })
                            .is_some()
                        {}
                        let end = chars.peek().map_or(line.len(), |&(i, _)| i);
                        (line[start..end].into(), false)
                    }
                    _ => return Err(format!("line {line_no}: unexpected character {c:?}")),
                };
                tokens.push((line_no, value, quoted));
            }
        }
        Ok(Self {
            tokens: tokens.into_iter(),
            line: 1,
        })
    }

    fn error(&self, reason: impl std::fmt::Display) -> String {
        let line = self.tokens.as_slice().first().map_or(self.line, |t| t.0);
        format!("line {line}: {reason}")
    }

    fn peek(&self) -> Option<&str> {
        self.tokens
            .as_slice()
            .first()
            .filter(|(_, _, quoted)| !quoted)
            .map(|(_, value, _)| value.as_str())
    }

    fn take(&mut self, token: &str) -> bool {
        if self.peek() != Some(token) {
            return false;
        }
        self.line = self.tokens.next().unwrap().0;
        true
    }

    fn expect(&mut self, token: &str) -> Result<(), String> {
        if self.take(token) {
            Ok(())
        } else {
            Err(self.error(format!("expected {token:?}")))
        }
    }

    fn value(&mut self) -> Result<String, String> {
        match self.tokens.as_slice().first() {
            Some((_, value, false))
                if matches!(
                    value.as_str(),
                    "{" | "}" | ";" | "," | "(" | ")" | "=" | "!="
                ) =>
            {
                Err(self.error("expected a value"))
            }
            Some(_) => {
                let (line, value, _) = self.tokens.next().unwrap();
                self.line = line;
                Ok(value)
            }
            None => Err(self.error("expected a value")),
        }
    }

    fn sid(&mut self) -> Result<ServiceId, String> {
        let value = self.value()?;
        let sid = decode_base32(&value)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(ServiceId);
        sid.filter(|id| !id.is_local() && !id.is_all())
            .ok_or_else(|| self.error(format!("invalid ServiceId {value:?}")))
    }

    fn sid_set(&mut self) -> Result<HashSet<ServiceId>, String> {
        self.expect("{")?;
        let mut ids = HashSet::new();
        loop {
            ids.insert(self.sid()?);
            if self.take("}") {
                return Ok(ids);
            }
            self.expect(",")?;
        }
    }

    fn port(&mut self) -> Result<String, String> {
        let port = self.value()?;
        if port.len() > u16::MAX as usize {
            return Err(self.error("port name too long"));
        }
        Ok(port)
    }

    fn service_action(&mut self, redirect: bool) -> Result<ServiceAction, String> {
        if self.take("accept") {
            return Ok(ServiceAction::Accept);
        }
        if self.take("drop") {
            return Ok(ServiceAction::Drop);
        }
        if self.take("reject") {
            return Ok(ServiceAction::Reject);
        }
        if redirect && self.take("redirect") {
            self.expect("to")?;
            let to = self.sid()?;
            let port = if self.take("port") {
                Some(self.port()?)
            } else {
                None
            };
            return Ok(ServiceAction::Redirect { to, port });
        }
        Err(self.error("expected a service verdict"))
    }

    fn service_chain(
        &mut self,
        sets: &HashMap<String, Arc<HashSet<ServiceId>>>,
    ) -> Result<(String, ServiceChain), String> {
        self.expect("{")?;
        self.expect("identity")?;
        let identity = self.value()?;
        self.expect(";")?;
        self.expect("policy")?;
        let policy = self.service_action(false)?;
        self.expect(";")?;

        let mut rules = Vec::new();
        while !self.take("}") {
            let (mut from, mut port, mut mode) = (None, None, None);
            loop {
                if from.is_none() && self.take("from") {
                    from = Some(if self.peek() == Some("{") {
                        Arc::new(self.sid_set()?)
                    } else if self.peek().is_some_and(|v| v.starts_with('@')) {
                        let name = self.value()?;
                        sets.get(&name[1..])
                            .cloned()
                            .ok_or_else(|| self.error(format!("unknown set {name}")))?
                    } else {
                        Arc::new(HashSet::from([self.sid()?]))
                    });
                } else if port.is_none() && self.take("port") {
                    port = Some(self.port()?);
                } else if mode.is_none() && self.take("mode") {
                    mode = Some(match self.value()?.as_str() {
                        "reliable-ordered" => PortMode::ReliableOrdered,
                        "reliable-unordered" => PortMode::ReliableUnordered,
                        "unreliable-unordered" => PortMode::UnreliableUnordered,
                        _ => return Err(self.error("unknown port mode")),
                    });
                } else {
                    break;
                }
            }
            let action = self.service_action(true)?;
            self.expect(";")?;
            rules.push(ServiceRule {
                from,
                port,
                mode,
                action,
            });
        }
        Ok((identity, ServiceChain { policy, rules }))
    }

    fn wire_action(&mut self) -> Result<Action, String> {
        if self.take("accept") {
            Ok(Action::Accept)
        } else if self.take("drop") {
            Ok(Action::Drop)
        } else {
            Err(self.error("expected accept or drop"))
        }
    }

    fn wire_chain(&mut self) -> Result<Firewall, String> {
        self.expect("{")?;
        self.expect("policy")?;
        let mut firewall = Firewall::with_policy(self.wire_action()?);
        self.expect(";")?;
        while !self.take("}") {
            let label = if self.take("label") {
                Some(self.value()?)
            } else {
                None
            };
            let mut conditions = Vec::new();
            while !matches!(self.peek(), Some("accept" | "drop")) {
                conditions.push(self.wire_match(0)?);
            }
            let action = self.wire_action()?;
            self.expect(";")?;
            firewall.add_rule_labeled(label, Match::All(conditions), action);
        }
        Ok(firewall)
    }

    fn wire_match(&mut self, depth: usize) -> Result<Match, String> {
        if self.take("not") {
            if depth >= 32 {
                return Err(self.error("wire predicate nested too deeply"));
            }
            self.expect("(")?;
            let mut group = vec![self.wire_match(depth + 1)?];
            while !self.take(")") {
                group.push(self.wire_match(depth + 1)?);
            }
            return Ok(Match::Not(Box::new(Match::All(group))));
        }
        if self.take("any") {
            return Ok(Match::Any);
        }
        let field = self.value()?;
        let negated = self.take("!=");
        let value = self.value()?;
        let condition = match field.as_str() {
            "peer" => Match::Peer(parse_peer(&value).ok_or_else(|| self.error("invalid PeerId"))?),
            "message-type" => Match::MsgType(
                MessageType::from_name(&value)
                    .ok_or_else(|| self.error(format!("unknown message type {value}")))?,
            ),
            "state" => Match::State(match value.as_str() {
                "new" => ConnState::New,
                "established" => ConnState::Established,
                _ => return Err(self.error("expected new or established")),
            }),
            "probability" => Match::Probability(
                value
                    .parse::<f64>()
                    .ok()
                    .filter(|p| (0.0..=1.0).contains(p))
                    .ok_or_else(|| self.error("expected a probability from 0 to 1"))?,
            ),
            _ => return Err(self.error(format!("unknown wire predicate {field}"))),
        };
        Ok(if negated {
            Match::Not(Box::new(condition))
        } else {
            condition
        })
    }
}

fn parse_peer(value: &str) -> Option<PeerId> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut id = [0; 32];
    for (offset, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[offset * 2..offset * 2 + 2], 16).ok()?;
    }
    Some(PeerId(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::WireMessage;

    #[test]
    fn sample_exercises_service_and_wire_syntax() {
        let gateway = ServiceId([1; 32]);
        let caller_a = ServiceId([2; 32]);
        let caller_b = ServiceId([3; 32]);
        let backend = ServiceId([4; 32]);
        let peer = PeerId([5; 32]);

        let sample = include_str!("../../crates/tarnetd/src/firewall.example.conf");
        let uncommented = ["# table gateway", "# table node"]
            .into_iter()
            .flat_map(|start| {
                sample
                    .lines()
                    .skip_while(move |line| !line.starts_with(start))
                    .take_while(|line| *line != "# }")
                    .filter_map(|line| line.strip_prefix("# "))
                    .chain(std::iter::once("}"))
            })
            .collect::<Vec<_>>()
            .join("\n")
            .replace("CALLER_SID_A", &caller_a.to_string())
            .replace("CALLER_SID_B", &caller_b.to_string())
            .replace("BACKEND_SID", &backend.to_string())
            .replace("PEER_ID_HEX", &peer.to_string());
        let mut rules =
            Ruleset::parse(&uncommented, |name| (name == "default").then_some(gateway)).unwrap();
        for caller in [caller_a, caller_b] {
            assert_eq!(
                rules.evaluate(gateway, caller, "ssh", PortMode::ReliableOrdered),
                ServiceAction::Redirect {
                    to: backend,
                    port: None
                },
            );
            assert_eq!(
                rules.evaluate(gateway, caller, "status", PortMode::ReliableUnordered),
                ServiceAction::Accept,
            );
            assert_eq!(
                rules.evaluate(gateway, caller, "ssh", PortMode::UnreliableUnordered),
                ServiceAction::Reject,
            );
        }
        assert_eq!(
            rules.evaluate(gateway, backend, "ssh", PortMode::ReliableOrdered),
            ServiceAction::Reject
        );
        assert_eq!(
            rules.evaluate(gateway, caller_a, "private", PortMode::ReliableOrdered),
            ServiceAction::Drop
        );
        let wire = rules.wire.as_mut().unwrap();
        assert_eq!(
            wire.evaluate(&peer, &WireMessage::new(MessageType::DhtGet, vec![]), false),
            Action::Accept
        );
        assert_eq!(
            wire.evaluate(&peer, &WireMessage::new(MessageType::DhtPut, vec![]), false),
            Action::Drop
        );
    }
}
