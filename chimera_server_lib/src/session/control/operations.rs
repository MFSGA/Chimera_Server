//! A retry observes the original selection. It never selects a second set of
//! streams, including after cache eviction or a core restart.
use super::{Grant, Selection, interrupt, panel_id};
use crate::inbound::managed::Panel;
use chimera_server_proto::chimera::app::sessions::{
    DropUsersRequest, Operation, SessionCount,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tonic::Status;

const MAX_AGE_MS: i64 = 60_000;
const MAX_OPERATIONS: usize = 1024;
const MAX_SIGNALS: usize = 65_536;
const RETENTION: Duration = Duration::from_secs(300);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX)
}

#[derive(Debug)]
pub(crate) struct History {
    pub instance: String,
    started: i64,
    anchor: Mutex<(i64, Instant)>,
    entries: Mutex<HashMap<String, Arc<Snapshot>>>,
}

impl Default for History {
    fn default() -> Self {
        Self {
            instance: format!("{:032x}", rand::random::<u128>()),
            started: now(),
            anchor: Mutex::new((now(), Instant::now())),
            entries: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Snapshot {
    key: String,
    birth: Instant,
    users: Vec<u64>,
    revoked: Option<Grant>,
    selected: Selection,
    unsupported: Vec<String>,
    retained: bool,
}

impl History {
    // Wall time can advance abruptly or run backwards. After admission the
    // age of a command must grow at least as fast as cache eviction does.
    fn logical_time(&self, wall: i64) -> i64 {
        let mut anchor = self.anchor.lock().expect("session clock poisoned");
        let elapsed = anchor
            .1
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(i64::MAX);
        let lower_bound = anchor.0.saturating_add(elapsed);
        if wall > lower_bound {
            *anchor = (wall, Instant::now());
        }
        wall.max(lower_bound)
    }

    pub fn get(&self, instance: &str, key: &str) -> Result<Arc<Snapshot>, Status> {
        if instance != self.instance {
            return Err(Status::failed_precondition("core instance changed"));
        }
        self.entries
            .lock()
            .expect("session history poisoned")
            .get(key)
            .filter(|s| s.birth.elapsed() < RETENTION)
            .cloned()
            .ok_or_else(|| Status::not_found("unknown or expired session operation"))
    }

    pub fn revoke(&self, grant: Grant, selected: Selection) -> Arc<Snapshot> {
        let key = format!("rev-{:032x}", rand::random::<u128>());
        let mut entries = self.entries.lock().expect("session history poisoned");
        let result = Arc::new(Snapshot {
            retained: has_capacity(&mut entries, selected.len()),
            key: key.clone(),
            birth: Instant::now(),
            users: vec![grant.user],
            revoked: Some(grant),
            selected,
            unsupported: vec![],
        });
        // Revocation must work even when there is no room for history.
        if result.retained {
            entries.insert(key, result.clone());
        }
        result
    }

    pub fn manual(
        &self,
        panel: &Panel,
        request: DropUsersRequest,
    ) -> Result<Arc<Snapshot>, Status> {
        let DropUsersRequest {
            instance,
            operation_id: key,
            user_ids,
            issued_at_ms,
        } = request;
        if self.instance != instance {
            return Err(Status::failed_precondition("core instance changed"));
        }
        let nonce = key
            .strip_prefix(&format!("{issued_at_ms}-"))
            .unwrap_or_default();
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || user_ids.is_empty()
            || user_ids.len() > 256
        {
            return Err(Status::invalid_argument("invalid session operation"));
        }
        let mut users = user_ids
            .iter()
            .map(|v| {
                panel_id(v)
                    .ok_or_else(|| Status::invalid_argument("invalid panel user ID"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        users.sort_unstable();
        users.dedup();
        let mut entries = self.entries.lock().expect("session history poisoned");
        if let Some(previous) = entries.get(&key) {
            if previous.birth.elapsed() >= RETENTION {
                return Err(Status::deadline_exceeded("expired session operation"));
            }
            if previous.users != users {
                return Err(Status::already_exists("operation ID reused"));
            }
            return Ok(previous.clone());
        }
        let age = self.logical_time(now()).saturating_sub(issued_at_ms);
        if issued_at_ms < self.started || !(-5_000..=MAX_AGE_MS).contains(&age) {
            return Err(Status::deadline_exceeded("stale session operation"));
        }
        if panel.scopes.values().all(Option::is_none) {
            return Err(Status::unimplemented("no managed session scopes"));
        }
        let selected = panel.index.select(&users);
        if !has_capacity(&mut entries, selected.len()) {
            return Err(Status::resource_exhausted("session history full"));
        }
        let snapshot = Arc::new(Snapshot {
            key: key.clone(),
            birth: Instant::now(),
            users,
            retained: true,
            revoked: None,
            selected,
            unsupported: panel
                .scopes
                .iter()
                .filter(|(_, s)| s.is_none())
                .map(|(tag, _)| tag.clone())
                .collect(),
        });
        entries.insert(key, snapshot.clone());
        drop(entries);
        interrupt(&snapshot.selected);
        Ok(snapshot)
    }
}

fn has_capacity(entries: &mut HashMap<String, Arc<Snapshot>>, extra: usize) -> bool {
    entries.retain(|_, entry| entry.birth.elapsed() < RETENTION);
    entries.len() < MAX_OPERATIONS
        && entries.values().map(|s| s.selected.len()).sum::<usize>() + extra
            <= MAX_SIGNALS
}

impl Snapshot {
    pub async fn report(&self, instance: &str, wait: Duration) -> Operation {
        let _ = tokio::time::timeout(wait, async {
            for signal in &self.selected {
                signal.exited.cancelled().await;
            }
        })
        .await;
        let mut grouped = BTreeMap::new();
        if let Some(grant) = &self.revoked {
            grouped.insert(grant, (0, 0));
        }
        for signal in &self.selected {
            let pair = grouped.entry(&signal.grant).or_insert((0, 0));
            pair.0 += 1;
            pair.1 += u64::from(signal.exited.is_cancelled());
        }
        let unmatched_user_ids = self
            .users
            .iter()
            .filter(|user| !grouped.keys().any(|g| g.user == **user))
            .map(ToString::to_string)
            .collect();
        let counts = grouped
            .into_iter()
            .map(|(g, (matched, closed))| SessionCount {
                user_id: g.user.to_string(),
                tag: g.tag.to_string(),
                inbound_generation: g.inbound,
                grant_generation: g.revision,
                matched,
                closed,
            })
            .collect();
        Operation {
            instance: instance.to_owned(),
            operation_id: self.key.clone(),
            counts,
            unsupported_tags: self.unsupported.clone(),
            unmatched_user_ids,
            revocation: self.revoked.is_some(),
            retained: self.retained,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[tokio::test]
    async fn eviction_and_clock_rollback_never_rearm_a_snapshot() {
        let mut panel = Panel::default();
        let scope = panel.index.attach("one", 1, "vless", HashSet::from([1]));
        panel.scopes.insert("one".into(), Some(scope.clone()));
        let h = &panel.history;
        let at = now();
        let req = DropUsersRequest {
            instance: h.instance.clone(),
            issued_at_ms: at,
            operation_id: format!("{at}-{:032x}", 1),
            user_ids: vec!["1".into()],
        };
        drop(h.manual(&panel, req.clone()).unwrap());
        let late = at + 310_000;
        assert_eq!(h.logical_time(late), late);
        assert!(h.logical_time(at - 100) >= late);
        {
            let mut entries = h.entries.lock().unwrap();
            Arc::get_mut(entries.get_mut(&req.operation_id).unwrap())
                .unwrap()
                .birth = Instant::now() - RETENTION;
        }
        assert!(h.get(&req.instance, &req.operation_id).is_err());
        assert!(h.manual(&panel, req.clone()).is_err());
        assert!(has_capacity(&mut h.entries.lock().unwrap(), 0));
        let _fresh = scope.handshake().register("one", "vless", "1").unwrap();
        assert!(h.manual(&panel, req).is_err());
        assert!(!panel.index.select(&[1])[0].cancel.is_cancelled());
    }

    #[tokio::test]
    async fn full_history_still_interrupts_and_discloses_untracked_exit() {
        let h = History::default();
        let index = crate::session::control::Index::default();
        let scope = index.attach("one", 1, "vless", HashSet::from([1]));
        let lease = scope.handshake().register("one", "vless", "1").unwrap();
        let (grant, selected) = scope.revoke(1);
        let grant = grant.unwrap();
        let stub = h.revoke(grant.clone(), vec![]);
        {
            let mut entries = h.entries.lock().unwrap();
            for i in 1..MAX_OPERATIONS {
                entries.insert(i.to_string(), stub.clone());
            }
        }
        assert!(selected[0].cancel.is_cancelled());
        let snapshot = h.revoke(grant, selected);
        let r = snapshot.report(&h.instance, Duration::ZERO).await;
        assert!(!r.retained);
        assert!(h.get(&h.instance, &r.operation_id).is_err());
        assert_eq!(r.counts[0].closed, 0);
        drop(lease);
        assert_eq!(
            snapshot.report(&h.instance, Duration::ZERO).await.counts[0].closed,
            1
        );
    }

    #[tokio::test]
    async fn retry_and_poll_follow_only_first_selection() {
        let mut panel = Panel::default();
        let scope = panel.index.attach("one", 1, "vless", HashSet::from([1, 2]));
        panel.scopes.insert("one".into(), Some(scope.clone()));
        panel.scopes.insert("unknown".into(), None);
        let h = &panel.history;
        let at = now();
        let req = DropUsersRequest {
            instance: h.instance.clone(),
            issued_at_ms: at,
            operation_id: format!("{at}-{:032x}", 42),
            user_ids: vec!["1".into(), "1".into(), "2".into()],
        };
        let a = scope.handshake().register("one", "vless", "1").unwrap();
        let first = h.manual(&panel, req.clone()).unwrap();
        let pending = first.report(&h.instance, Duration::ZERO).await;
        assert_eq!(pending.unsupported_tags, ["unknown"]);
        assert_eq!(pending.unmatched_user_ids, ["2"]);
        assert_eq!(pending.counts[0].matched, 1);
        assert_eq!(pending.counts[0].closed, 0);
        drop(a);
        let _new = scope.handshake().register("one", "vless", "1").unwrap();
        let second = h.manual(&panel, req.clone()).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!panel.index.select(&[1])[0].cancel.is_cancelled());
        let saved = h.get(&h.instance, &req.operation_id).unwrap();
        assert_eq!(
            saved.report(&h.instance, Duration::ZERO).await.counts[0].closed,
            1
        );
        let mut conflict = req.clone();
        conflict.user_ids = vec!["2".into()];
        assert!(h.manual(&panel, conflict).is_err());
        let mut stale = req.clone();
        stale.issued_at_ms = h.started - 1;
        stale.operation_id = format!("{}-{:032x}", stale.issued_at_ms, 43);
        assert!(h.manual(&panel, stale).is_err());
        assert!(History::default().manual(&panel, req).is_err());
    }
}
