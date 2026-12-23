// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::capsule::SealedCapsule;
use crate::error::ZenvError;
use crate::lease::IssuedLease;

const EVENT_HASH_DOMAIN: &[u8] = b"zenv/v2/event:";

pub type EventId = [u8; 32];
pub type DeviceKey = [u8; 32];
pub type StableId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventPayload {
    AuthorizeDevice { device: DeviceKey, label: String },
    RevokeDevice { device: DeviceKey, reason: String },
    UpsertCapsule { capsule: SealedCapsule },
    DeleteCapsule { stable_id: StableId },
    LeaseIssued { lease: IssuedLease },
    LeaseAttenuated { lease_id: StableId, depth: u8, delegate_pk: DeviceKey, read_only: bool },
    LeaseVerified { lease_id: StableId, depth: u8, valid: bool },
    LeaseRevoked { lease_id: StableId, revocation_epoch: u32, reason: String },
    EpochBumped { authority_scope: String, new_epoch: u32, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEvent {
    pub id: EventId,
    pub author: DeviceKey,
    pub parents: Vec<EventId>,
    pub lamport: u64,
    pub payload: EventPayload,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryResolution {
    Active(SealedCapsule),
    Tombstone,
    /// Concurrent offline edits on different branches are preserved instead of
    /// silently overwritten via last-writer-wins.
    Conflict(Vec<BranchCandidate>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchCandidate {
    pub event_id: EventId,
    pub author: DeviceKey,
    pub lamport: u64,
    pub action: BranchAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchAction {
    Upsert(SealedCapsule),
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedState {
    pub active_devices: BTreeMap<DeviceKey, String>,
    pub revoked_devices: BTreeMap<DeviceKey, String>,
    pub entries: BTreeMap<StableId, EntryResolution>,
    pub authority_epochs: BTreeMap<String, u32>,
    pub active_leases: BTreeMap<StableId, IssuedLease>,
    pub revoked_leases: BTreeMap<StableId, String>,
}

#[derive(Debug, Default, Clone)]
pub struct EventLog {
    genesis: Option<EventId>,
    events: HashMap<EventId, SignedEvent>,
    children: HashMap<EventId, Vec<EventId>>,
}

#[derive(Serialize)]
struct EventBodyRef<'a> {
    author: &'a DeviceKey,
    parents: &'a [EventId],
    lamport: u64,
    payload: &'a EventPayload,
}

fn compute_event_id(
    author: &DeviceKey,
    parents: &[EventId],
    lamport: u64,
    payload: &EventPayload,
) -> Result<EventId, ZenvError> {
    let encoded = postcard::to_allocvec(&EventBodyRef {
        author,
        parents,
        lamport,
        payload,
    })
    .map_err(|_| ZenvError::Encoding("encode event body"))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(EVENT_HASH_DOMAIN);
    hasher.update(&encoded);
    Ok(*hasher.finalize().as_bytes())
}

impl SignedEvent {
    /// Creates and signs a new event from a device's Ed25519 signing key.
    pub fn create(
        signing_key: &SigningKey,
        parents: Vec<EventId>,
        lamport: u64,
        payload: EventPayload,
    ) -> Result<Self, ZenvError> {
        let mut sorted_parents = parents;
        sorted_parents.sort_unstable();
        sorted_parents.dedup();

        let author = signing_key.verifying_key().to_bytes();
        let id = compute_event_id(&author, &sorted_parents, lamport, &payload)?;
        let sig: Signature = signing_key.sign(&id);

        Ok(Self {
            id,
            author,
            parents: sorted_parents,
            lamport,
            payload,
            signature: sig.to_bytes().to_vec(),
        })
    }

    pub fn verify_crypto(&self) -> Result<(), ZenvError> {
        let expected_id =
            compute_event_id(&self.author, &self.parents, self.lamport, &self.payload)?;
        if expected_id != self.id {
            return Err(ZenvError::HashMismatch);
        }

        let vk = VerifyingKey::from_bytes(&self.author).map_err(|_| ZenvError::InvalidSignature)?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ZenvError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&self.id, &sig)
            .map_err(|_| ZenvError::InvalidSignature)
    }
}

impl EventLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Current DAG tips (events not yet referenced as a parent by any local event).
    pub fn heads(&self) -> Vec<EventId> {
        let mut tips: Vec<EventId> = self
            .events
            .keys()
            .filter(|id| self.children.get(*id).is_none_or(Vec::is_empty))
            .copied()
            .collect();
        tips.sort_unstable();
        tips
    }

    pub fn next_lamport(&self) -> u64 {
        self.events
            .values()
            .map(|e| e.lamport)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Verifies hash, Ed25519 signature, causal parents, and device authorization before inserting.
    pub fn append(&mut self, event: SignedEvent) -> Result<bool, ZenvError> {
        event.verify_crypto()?;

        if self.events.contains_key(&event.id) {
            return Ok(false);
        }

        if event.parents.is_empty() {
            if self.genesis.is_some() {
                return Err(ZenvError::UnauthorizedDevice);
            }
            match &event.payload {
                EventPayload::AuthorizeDevice { device, .. } if *device == event.author => {
                    self.genesis = Some(event.id);
                }
                _ => return Err(ZenvError::UnauthorizedDevice),
            }
        } else {
            for parent in &event.parents {
                if !self.events.contains_key(parent) {
                    return Err(ZenvError::MissingParent);
                }
            }
            if !self.is_authorized_in_ancestry(&event.author, &event.parents) {
                return Err(ZenvError::UnauthorizedDevice);
            }
        }

        for parent in &event.parents {
            self.children.entry(*parent).or_default().push(event.id);
        }
        self.events.insert(event.id, event);
        Ok(true)
    }

    /// Returns events missing from `known_heads` in topological order for delta replication.
    pub fn delta_since(&self, known_heads: &[EventId]) -> Vec<SignedEvent> {
        let mut known = HashSet::new();
        let mut stack: Vec<EventId> = known_heads
            .iter()
            .filter(|id| self.events.contains_key(*id))
            .copied()
            .collect();

        while let Some(id) = stack.pop() {
            if known.insert(id) {
                if let Some(ev) = self.events.get(&id) {
                    stack.extend_from_slice(&ev.parents);
                }
            }
        }

        self.topo_order()
            .into_iter()
            .filter(|id| !known.contains(id))
            .filter_map(|id| self.events.get(&id).cloned())
            .collect()
    }

    pub fn apply_delta(&mut self, delta: Vec<SignedEvent>) -> Result<usize, ZenvError> {
        let mut applied = 0usize;
        for event in delta {
            if self.append(event)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Materializes devices and entry resolutions while flagging concurrent security conflicts.
    pub fn materialize(&self) -> MaterializedState {
        let order = self.topo_order();
        let mut active_devices = BTreeMap::new();
        let mut revoked_devices = BTreeMap::new();
        let mut entry_events: BTreeMap<StableId, Vec<EventId>> = BTreeMap::new();
        let mut authority_epochs: BTreeMap<String, u32> = BTreeMap::new();
        let mut active_leases: BTreeMap<StableId, IssuedLease> = BTreeMap::new();
        let mut revoked_leases: BTreeMap<StableId, String> = BTreeMap::new();

        for id in &order {
            let Some(ev) = self.events.get(id) else {
                continue;
            };
            match &ev.payload {
                EventPayload::AuthorizeDevice { device, label } => {
                    if !revoked_devices.contains_key(device) {
                        active_devices.insert(*device, label.clone());
                    }
                }
                EventPayload::RevokeDevice { device, reason } => {
                    active_devices.remove(device);
                    revoked_devices.insert(*device, reason.clone());
                }
                EventPayload::UpsertCapsule { capsule } => {
                    entry_events.entry(capsule.stable_id).or_default().push(*id);
                }
                EventPayload::DeleteCapsule { stable_id } => {
                    entry_events.entry(*stable_id).or_default().push(*id);
                }
                EventPayload::LeaseIssued { lease } => {
                    if !revoked_leases.contains_key(&lease.lease_id) {
                        active_leases.insert(lease.lease_id, lease.clone());
                    }
                }
                EventPayload::LeaseAttenuated { .. } | EventPayload::LeaseVerified { .. } => {}
                EventPayload::LeaseRevoked { lease_id, reason, .. } => {
                    active_leases.remove(lease_id);
                    revoked_leases.insert(*lease_id, reason.clone());
                }
                EventPayload::EpochBumped { authority_scope, new_epoch, .. } => {
                    let entry = authority_epochs.entry(authority_scope.clone()).or_insert(0);
                    if *new_epoch > *entry {
                        *entry = *new_epoch;
                    }
                }
            }
        }

        // Drop any lease whose authority scope has moved past the lease's epoch.
        active_leases.retain(|_, lease| {
            let current = authority_epochs.get(&lease.authority_scope).copied().unwrap_or(0);
            lease.revocation_epoch >= current
        });

        let mut entries = BTreeMap::new();
        for (stable_id, ids) in entry_events {
            entries.insert(stable_id, self.resolve_entry(&ids));
        }

        MaterializedState {
            active_devices,
            revoked_devices,
            entries,
            authority_epochs,
            active_leases,
            revoked_leases,
        }
    }

    fn resolve_entry(&self, ids: &[EventId]) -> EntryResolution {
        // Keep only events not dominated by another event touching the same `stable_id`.
        let id_set: HashSet<EventId> = ids.iter().copied().collect();
        let mut dominated = HashSet::new();

        for &id in ids {
            for anc in self.ancestors_of(&[id]) {
                if anc != id && id_set.contains(&anc) {
                    dominated.insert(anc);
                }
            }
        }

        let mut frontier: Vec<&SignedEvent> = ids
            .iter()
            .filter(|id| !dominated.contains(*id))
            .filter_map(|id| self.events.get(id))
            .collect();
        frontier.sort_by_key(|ev| (ev.lamport, ev.id));

        if frontier.len() == 1 {
            return match &frontier[0].payload {
                EventPayload::UpsertCapsule { capsule } => EntryResolution::Active(capsule.clone()),
                EventPayload::DeleteCapsule { .. } => EntryResolution::Tombstone,
                _ => EntryResolution::Tombstone,
            };
        }

        let all_deletes = frontier
            .iter()
            .all(|ev| matches!(ev.payload, EventPayload::DeleteCapsule { .. }));
        if all_deletes {
            return EntryResolution::Tombstone;
        }

        let branches = frontier
            .into_iter()
            .filter_map(|ev| {
                let action = match &ev.payload {
                    EventPayload::UpsertCapsule { capsule } => BranchAction::Upsert(capsule.clone()),
                    EventPayload::DeleteCapsule { .. } => BranchAction::Delete,
                    _ => return None,
                };
                Some(BranchCandidate {
                    event_id: ev.id,
                    author: ev.author,
                    lamport: ev.lamport,
                    action,
                })
            })
            .collect();

        EntryResolution::Conflict(branches)
    }

    fn is_authorized_in_ancestry(&self, author: &DeviceKey, parents: &[EventId]) -> bool {
        let ancestors = self.ancestors_of(parents);
        let mut authorized = false;
        for id in ancestors {
            let Some(ev) = self.events.get(&id) else {
                continue;
            };
            match &ev.payload {
                EventPayload::AuthorizeDevice { device, .. } if device == author => {
                    authorized = true;
                }
                EventPayload::RevokeDevice { device, .. } if device == author => {
                    return false;
                }
                _ => {}
            }
        }
        authorized
    }

    fn ancestors_of(&self, seeds: &[EventId]) -> HashSet<EventId> {
        let mut visited = HashSet::new();
        let mut stack = seeds.to_vec();
        while let Some(id) = stack.pop() {
            if visited.insert(id) {
                if let Some(ev) = self.events.get(&id) {
                    stack.extend_from_slice(&ev.parents);
                }
            }
        }
        visited
    }

    fn topo_order(&self) -> Vec<EventId> {
        let mut in_degree: HashMap<EventId, usize> = HashMap::with_capacity(self.events.len());
        for (id, ev) in &self.events {
            in_degree.insert(*id, ev.parents.len());
        }

        let mut ready: Vec<(u64, EventId)> = in_degree
            .iter()
            .filter_map(|(id, deg)| {
                if *deg == 0 {
                    Some((self.events[id].lamport, *id))
                } else {
                    None
                }
            })
            .collect();
        ready.sort_unstable();
        let mut queue: VecDeque<EventId> = ready.into_iter().map(|(_, id)| id).collect();

        let mut out = Vec::with_capacity(self.events.len());
        while let Some(id) = queue.pop_front() {
            out.push(id);
            if let Some(kids) = self.children.get(&id) {
                let mut newly_ready = Vec::new();
                for kid in kids {
                    if let Some(deg) = in_degree.get_mut(kid) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            newly_ready.push((self.events[kid].lamport, *kid));
                        }
                    }
                }
                newly_ready.sort_unstable();
                for (_, kid) in newly_ready {
                    queue.push_back(kid);
                }
            }
        }
        out
    }
}

/// Verifies every signature, event hash, parent reference, and device authorization
/// across a receipt bundle in slice order, returning the verified event IDs.
pub fn verify_receipt_bundle(events: &[SignedEvent]) -> Result<Vec<EventId>, ZenvError> {
    if events.is_empty() {
        return Err(ZenvError::InvalidPolicy("receipt log is empty"));
    }
    let mut log = EventLog::new();
    let mut verified_ids = Vec::with_capacity(events.len());
    for event in events {
        log.append(event.clone())?;
        verified_ids.push(event.id);
    }
    Ok(verified_ids)
}
