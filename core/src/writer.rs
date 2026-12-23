//! Immutable local writers and exact, complete candidate materializations.
//! No operation publishes a root or supplies an authorization proof.
use crate::{
    json::{binary, optional_decimal, some, Bytes},
    tree::*,
    *,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

pub const CANDIDATE: &str = "malt.authentication/6";
pub const DELTA: &str = "malt.authentication-delta/2";
pub const BATCH: &str = "malt.authentication-batch/3";
pub const RECEIPT: &str = "malt.authentication-receipt/3";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    #[serde(with = "binary")]
    pub reference: Vec<u8>,
    pub cells: Vec<Option<Bytes>>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub previous: String,
    pub profile: String,
    pub root: String,
    pub state: State,
    pub nodes: Vec<Vector>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    #[serde(with = "binary")]
    pub label: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub before: Option<String>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub after: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Delta {
    pub profile: String,
    pub changes: Vec<Change>,
    #[serde(
        default,
        with = "optional_decimal",
        skip_serializing_if = "Option::is_none"
    )]
    pub count: Option<u64>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub payload_cid: Option<String>,
}
impl Default for Delta {
    fn default() -> Self {
        Self {
            profile: DELTA.into(),
            changes: vec![],
            count: None,
            payload_cid: None,
        }
    }
}
fn canonical(s: &str) -> Result<Cid> {
    let c: Cid = s.parse()?;
    c.root()?;
    require(c.to_string() == s, "noncanonical root")?;
    Ok(c)
}
impl Candidate {
    fn validate_structure(&self) -> Result<Cid> {
        require(
            self.profile == CANDIDATE && !self.nodes.is_empty(),
            "invalid candidate",
        )?;
        let root: Cid = self.root.parse()?;
        require(
            root.root()?.0 == self.state.descriptor,
            "candidate descriptor mismatch",
        )?;
        if !self.previous.is_empty() {
            self.previous.parse::<Cid>()?.root()?;
        }
        let width = self.state.descriptor.vc_profile.slots();
        require(
            self.nodes
                .iter()
                .all(|n| !n.reference.is_empty() && n.cells.len() == width)
                && self.state.entries.iter().all(|e| !e.label.is_empty()),
            "invalid candidate vector or label",
        )?;
        Ok(root)
    }
    fn reserve_storage(&self, budget: &mut query::Budget) -> Result<()> {
        require(self.state.entries.len() <= 1 << 20, "too many entries")?;
        for entry in &self.state.entries {
            budget.reserve(0, 24 + entry.label.len())?;
        }
        for node in &self.nodes {
            budget.reserve(0, 48 + node.reference.len() + 24 * node.cells.len())?;
            for cell in node.cells.iter().flatten() {
                budget.reserve(0, cell.0.len())?;
            }
        }
        Ok(())
    }
    /// Check candidate shape and decoded storage before allocating the wire output.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        self.reserve_storage(&mut query::Budget::default())?;
        json::encode(self)
    }
    pub fn import(&self) -> Result<Writer> {
        let root = self.validate_structure()?;
        let mut w = Writer::build(self.state.clone())?;
        require(
            root == w.root && self.nodes.len() == w.nodes.0.len(),
            "candidate root or node count mismatch",
        )?;
        let mut seen = HashSet::new();
        for n in &self.nodes {
            let r = NodeRef::from_bytes(&n.reference)?;
            let cells = w.nodes.get_node(&r)?;
            require(
                seen.insert(r) && n.cells.len() == cells.len(),
                "duplicate or mis-sized vector",
            )?;
            for (raw, expected) in n.cells.iter().zip(cells.iter()) {
                let bytes = raw.as_ref().map_or(&[][..], |c| c.0.as_slice());
                require(bytes == expected, "incorrect candidate cell")?
            }
        }
        w.previous = self.previous.clone();
        Ok(w)
    }
    pub fn materialize(&self, out: &mut dyn Updater) -> Result<Cid> {
        let w = self.import()?;
        w.copy_to(out)?;
        Ok(w.root)
    }
}
#[derive(Clone, Debug)]
pub struct Writer {
    vector_charge: u64,
    root: Cid,
    previous: String,
    state: State,
    nodes: Nodes,
}
impl Writer {
    pub fn root(&self) -> &Cid {
        &self.root
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn nodes(&self) -> &dyn Lookup {
        &self.nodes
    }
    pub fn copy_to(&self, out: &mut dyn Updater) -> Result<()> {
        for (r, c) in &self.nodes.0 {
            out.put_node(r.clone(), Arc::clone(c))?
        }
        Ok(())
    }
    pub fn lookup(&self, label: &[u8]) -> Result<Option<&Cid>> {
        let d = self.state.descriptor;
        let key = d.coordinate(label)?;
        let pos = self
            .state
            .entries
            .binary_search_by_key(&key, |e| d.coordinate(&e.label).expect("validated entry"));
        if let Ok(i) = pos {
            let e = &self.state.entries[i];
            require(e.label == label, "coordinate collision")?;
            return Ok(Some(&e.target));
        }
        Ok(None)
    }
    pub fn build(state: State) -> Result<Self> {
        Self::create(state, None)
    }
    pub fn recover(root: &Cid, src: &dyn Lookup, max: usize) -> Result<Self> {
        Self::build(snapshot(root, src, max)?)
    }
    fn create(mut state: State, base: Option<&Writer>) -> Result<Self> {
        let mut nodes = Nodes::default();
        state.null_entries = false;
        let (root, vector_charge) = state.rebuild(&mut nodes, base.map(|w| &w.nodes))?;
        let d = state.descriptor;
        state
            .entries
            .sort_by_cached_key(|e| d.coordinate(&e.label).expect("validated entry"));
        let previous = match base {
            None => String::new(),
            Some(w) if w.root == root => w.previous.clone(),
            Some(w) => w.root.to_string(),
        };
        Ok(Self {
            root,
            previous,
            vector_charge,
            state,
            nodes,
        })
    }
    pub fn export(&self) -> Candidate {
        let mut nodes: Vec<_> = self
            .nodes
            .0
            .iter()
            .map(|(r, cells)| Vector {
                reference: r.bytes().expect("validated reference"),
                cells: cells
                    .iter()
                    .map(|c| (!c.is_empty()).then(|| Bytes(c.clone())))
                    .collect(),
            })
            .collect();
        nodes.sort_by(|a, b| a.reference.cmp(&b.reference));
        Candidate {
            profile: CANDIDATE.into(),
            root: self.root.to_string(),
            previous: self.previous.clone(),
            state: self.state.clone(),
            nodes,
        }
    }
    pub fn update(&self, state: State) -> Result<Self> {
        require(
            state.descriptor == self.state.descriptor,
            "cannot change descriptor",
        )?;
        Self::create(state, Some(self))
    }
    pub fn count(&self) -> Result<u64> {
        require(
            self.state.descriptor.layout == Layout::List,
            "expected List",
        )?;
        Ok(self.state.entries.last().map_or(0, |e| {
            u64::from_be_bytes(e.label.as_slice().try_into().unwrap()) + 1
        }))
    }
    pub fn append(&self, targets: &[Cid]) -> Result<(Self, u64)> {
        require(!targets.is_empty(), "empty append batch")?;
        let start = self.count()?;
        let mut state = self.state.clone();
        for (i, t) in targets.iter().enumerate() {
            state.insert(
                start
                    .checked_add(i as u64)
                    .ok_or("List overflow")?
                    .to_be_bytes(),
                t.clone(),
            )
        }
        Ok((self.update(state)?, start))
    }
    pub fn truncate(&self, n: u64) -> Result<Self> {
        require(n <= self.count()?, "cannot truncate beyond end")?;
        self.apply(&Delta {
            count: Some(n),
            ..Delta::default()
        })
    }
    pub fn apply(&self, delta: &Delta) -> Result<Self> {
        let d = self.state.descriptor;
        require(
            delta.profile == DELTA && delta.changes.len() <= 1 << 20,
            "invalid delta",
        )?;
        require(
            d.layout == Layout::List || delta.count.is_none() && delta.payload_cid.is_none(),
            "Map cannot have List metadata",
        )?;
        let mut entries: BTreeMap<_, _> = self
            .state
            .ordered()?
            .into_iter()
            .map(|(k, e)| (k, e.clone()))
            .collect();
        if let Some(n) = delta.count {
            entries.split_off(&Coordinate::Index(n));
        }
        let mut seen = HashSet::new();
        for c in &delta.changes {
            let k = d.coordinate(&c.label)?;
            require(
                seen.insert(k) && (c.before.is_some() || c.after.is_some()),
                "duplicate or empty change",
            )?;
            if let Coordinate::Index(i) = k {
                require(
                    i < delta.count.unwrap_or(u64::MAX),
                    "change outside List extent",
                )?
            }
            let old = entries.get(&k);
            require(
                old.is_none_or(|e| e.label == c.label),
                "coordinate collision",
            )?;
            let expected = c.before.as_deref().map(str::parse::<Cid>).transpose()?;
            require(
                old.map(|e| &e.target) == expected.as_ref(),
                "unexpected old target",
            )?;
            if let Some(new) = &c.after {
                entries.insert(
                    k,
                    Entry {
                        label: c.label.clone(),
                        target: new.parse()?,
                    },
                );
            } else {
                entries.remove(&k);
            }
        }
        if let Some(n) = delta.count {
            if n > self.count()? {
                require(
                    entries.contains_key(&Coordinate::Index(n - 1)),
                    "missing extended List tail",
                )?
            }
        }
        let payload_cid = match delta.payload_cid.as_deref() {
            None => self.state.payload_cid.clone(),
            Some("") => None,
            Some(s) => Some(s.parse()?),
        };
        self.update(State {
            null_entries: false,
            descriptor: d,
            entries: entries.into_values().collect(),
            payload_cid,
        })
    }
    pub fn charge(&self) -> u64 {
        let mut sum = self
            .state
            .payload_cid
            .as_ref()
            .map_or(0, |c| c.bytes().len() as u64);
        sum += 256 * self.state.entries.len().saturating_sub(1) as u64;
        for e in &self.state.entries {
            sum += 256 + 2 * (e.label.len() + e.target.bytes().len()) as u64
        }
        sum + self.vector_charge
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub profile: String,
    pub transaction_id: String,
    pub base: String,
    pub root: String,
    pub candidates: Vec<Candidate>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub profile: String,
    pub transaction_id: String,
    pub base: String,
    pub root: String,
    pub digest: String,
    pub durable_boundary: String,
}
impl Batch {
    /// Bind the structurally valid batch without attesting to its materialization.
    pub fn digest(&self) -> Result<String> {
        require(
            self.profile == BATCH
                && (1..=128).contains(&self.transaction_id.len())
                && self
                    .transaction_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "invalid batch header",
        )?;
        canonical(&self.base)?;
        require(
            (1..=4096).contains(&self.candidates.len())
                && self.candidates.last().unwrap().root == self.root,
            "invalid batch selection",
        )?;
        let mut positions = HashMap::new();
        for (i, c) in self.candidates.iter().enumerate() {
            require(
                positions.insert(canonical(&c.root)?, i).is_none(),
                "duplicate candidate root",
            )?;
        }
        for (i, c) in self.candidates.iter().enumerate() {
            let prev = (!c.previous.is_empty())
                .then(|| canonical(&c.previous))
                .transpose()?;
            for dep in prev
                .iter()
                .chain(c.state.payload_cid.iter())
                .chain(c.state.entries.iter().map(|e| &e.target))
            {
                require(
                    positions.get(dep).is_none_or(|&j| j < i),
                    "candidate dependency order",
                )?
            }
            c.validate_structure()?;
        }
        let mut digest = Sha256::new().chain_update(BATCH).chain_update([0]);
        serde_json::to_writer(&mut digest, self).map_err(|_| "batch encoding")?;
        Ok(hex::encode(digest.finalize()))
    }
    /// Validate every closed materialization and dependency before exposing the digest.
    pub fn validate(&self) -> Result<String> {
        let digest = self.digest()?;
        for c in &self.candidates {
            c.import()?;
        }
        Ok(digest)
    }
}
impl Receipt {
    /// Check the acknowledgement only. Use Batch::validate for the materializations.
    pub fn validate(&self, batch: &Batch) -> Result<Cid> {
        require(
            self.profile == RECEIPT
                && self.transaction_id == batch.transaction_id
                && self.base == batch.base
                && self.root == batch.root
                && !self.durable_boundary.trim().is_empty()
                && self.digest == batch.digest()?,
            "receipt mismatch",
        )?;
        canonical(&self.root)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handle {
    pub handle: String,
    pub root: String,
}
/// A session requires exclusive access for edits. IDs are never recycled.
pub struct Session {
    max: usize,
    limit: u64,
    used: u64,
    next: u64,
    writers: HashMap<String, Writer>,
}
impl Default for Session {
    fn default() -> Self {
        Self::new(64, 64 << 20)
    }
}
impl Session {
    pub fn new(max: usize, limit: u64) -> Self {
        Self {
            max,
            limit,
            used: 0,
            next: 0,
            writers: HashMap::new(),
        }
    }
    pub fn retain(&mut self, w: Writer) -> Result<Handle> {
        let charge = w.charge();
        require(
            self.writers.len() < self.max && charge <= self.limit - self.used,
            "session limit",
        )?;
        self.next = self.next.checked_add(1).ok_or("handle limit")?;
        let h = Handle {
            handle: self.next.to_string(),
            root: w.root.to_string(),
        };
        self.used += charge;
        self.writers.insert(h.handle.clone(), w);
        Ok(h)
    }
    pub fn get(&self, id: &str) -> Result<&Writer> {
        self.writers.get(id).ok_or("unknown handle")
    }
    pub fn apply(&mut self, id: &str, delta: &Delta) -> Result<Handle> {
        require(self.writers.len() < self.max, "session full")?;
        self.retain(self.get(id)?.apply(delta)?)
    }
    pub fn discard(&mut self, id: &str) -> Result<()> {
        self.used -= self.writers.remove(id).ok_or("unknown handle")?.charge();
        Ok(())
    }
    pub fn clear(&mut self) {
        self.writers.clear();
        self.used = 0
    }
}

#[test]
fn candidate_storage_charges_entries_references_and_cells() {
    let mut state = State::new(Descriptor::map(Profile::Ipa256));
    state.insert(b"x", Cid::raw(b"target"));
    let candidate = Writer::build(state).unwrap().export();
    let node = &candidate.nodes[0];
    let used = 24
        + 1
        + 48
        + node.reference.len()
        + 24 * 256
        + node
            .cells
            .iter()
            .flatten()
            .map(|c| c.0.len())
            .sum::<usize>();
    for remaining in [used, used - 1] {
        let mut budget = query::Budget::default();
        budget.reserve(0, MAX_BYTES - remaining).unwrap();
        assert_eq!(
            candidate.reserve_storage(&mut budget).is_ok(),
            remaining == used
        );
    }
    assert_eq!(
        json::decode::<Candidate>(&candidate.encode().unwrap()).unwrap(),
        candidate
    );
}
