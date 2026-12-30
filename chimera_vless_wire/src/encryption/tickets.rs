use std::{
    collections::{BTreeSet, HashMap, HashSet},
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

const TICKETS: usize = 4096;
const RESUMES_PER_TICKET: usize = 4096;
const TOTAL_RESUMES: usize = 65536;
type Ticket = [u8; 16];
type Secret = Zeroizing<[u8; 64]>;

struct Entry {
    secret: Secret,
    seen: HashSet<[u8; 32]>,
}

/// Tickets and their anti-replay state have identical lifetimes. If memory
/// is tight, evict the entire ticket and require another full handshake.
#[derive(Default)]
pub(super) struct Tickets {
    entries: HashMap<Ticket, Entry>,
    expiry: BTreeSet<(Instant, Ticket)>,
    resumes: usize,
}

pub(super) enum Resume {
    Accepted(Secret),
    Expired,
    Replay,
}

impl Tickets {
    fn expire(&mut self, now: Instant) {
        while let Some(&(end, _)) = self.expiry.first() {
            if end > now
                && self.entries.len() <= TICKETS
                && self.resumes < TOTAL_RESUMES
            {
                break;
            }
            let Some((_, ticket)) = self.expiry.pop_first() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&ticket) {
                self.resumes -= entry.seen.len();
            }
        }
    }

    pub(super) fn insert(&mut self, ticket: Ticket, secret: Secret, now: Instant) {
        let lifetime = u16::from_be_bytes([ticket[0], ticket[1]]);
        if lifetime == 0 || self.entries.contains_key(&ticket) {
            return;
        }
        let end = now + Duration::from_secs(u64::from(lifetime));
        self.entries.insert(
            ticket,
            Entry {
                secret,
                seen: HashSet::new(),
            },
        );
        self.expiry.insert((end, ticket));
        self.expire(now);
    }

    pub(super) fn take(
        &mut self,
        ticket: &Ticket,
        fingerprint: [u8; 32],
        now: Instant,
    ) -> Resume {
        self.expire(now);
        let Some(session) = self.entries.get_mut(ticket) else {
            return Resume::Expired;
        };
        if session.seen.len() >= RESUMES_PER_TICKET {
            return Resume::Expired;
        }
        if !session.seen.insert(fingerprint) {
            return Resume::Replay;
        }
        self.resumes += 1;
        Resume::Accepted(session.secret.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_state_cannot_outlive_or_be_evicted_before_its_ticket() {
        let mut table = Tickets::default();
        let now = Instant::now();
        let mut t = [0; 16];
        t[1] = 5;
        table.insert(t, Zeroizing::new([1; 64]), now);
        assert!(matches!(table.take(&t, [9; 32], now), Resume::Accepted(_)));
        assert!(matches!(table.take(&t, [9; 32], now), Resume::Replay));
        assert!(matches!(table.take(&t, [8; 32], now), Resume::Accepted(_)));
        assert!(matches!(
            table.take(&t, [9; 32], now + Duration::from_secs(5)),
            Resume::Expired
        ));
        assert!(table.entries.is_empty());
        assert_eq!(table.resumes, 0);
        for id in 0..=TICKETS {
            t[8..].copy_from_slice(&(id as u64).to_be_bytes());
            table.insert(t, Zeroizing::new([1; 64]), now);
        }
        assert_eq!(table.entries.len(), TICKETS);
        assert_eq!(table.expiry.len(), TICKETS);
    }
}
