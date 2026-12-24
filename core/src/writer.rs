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
    collections::{HashMap, HashSet},
    sync::{Arc, OnceLock},
};

mod index;
use index::Index;

pub const CANDIDATE: &str = "malt.authentication/6";
pub const DELTA: &str = "malt.authentication-delta/2";
pub const BATCH: &str = "malt.authentication-batch/3";
pub const RECEIPT: &str = "malt.authentication-receipt/3";

mod model;
pub type Vector = model::Vector<Vec<Option<Bytes>>>;
pub type Candidate = model::Candidate<Vec<Option<Bytes>>>;
pub type Batch = model::Batch<Vec<Option<Bytes>>>;
pub(crate) type InputCandidate = model::Candidate<model::SparseCells>;
pub(crate) type InputBatch = model::Batch<model::SparseCells>;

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
impl Change {
    pub(crate) fn replacement(&self, actual: Option<&Cid>) -> Result<Option<Cid>> {
        let expected = self.before.as_deref().map(str::parse::<Cid>).transpose()?;
        require(actual == expected.as_ref(), "unexpected old target")?;
        self.after.as_deref().map(str::parse).transpose()
    }
}
impl Delta {
    pub(crate) fn ordered(&self, d: Descriptor) -> Result<Vec<(Coordinate, &Change)>> {
        require(
            self.profile == DELTA && self.changes.len() <= 1 << 20,
            "invalid delta",
        )?;
        require(
            d.layout == Layout::List || self.count.is_none() && self.payload_cid.is_none(),
            "Map cannot have List metadata",
        )?;
        let mut changes = Vec::with_capacity(self.changes.len());
        for c in &self.changes {
            let k = d.coordinate(&c.label)?;
            require(c.before.is_some() || c.after.is_some(), "empty change")?;
            if let Coordinate::Index(i) = k {
                require(
                    i < self.count.unwrap_or(u64::MAX),
                    "change outside List extent",
                )?;
            }
            changes.push((k, c));
        }
        changes.sort_unstable_by_key(|&(k, _)| k);
        require(
            changes.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "duplicate coordinate",
        )?;
        Ok(changes)
    }
    pub(crate) fn payload(&self, old: Option<&Cid>) -> Result<Option<Cid>> {
        match self.payload_cid.as_deref() {
            None => Ok(old.cloned()),
            Some("") => Ok(None),
            Some(s) => Ok(Some(s.parse()?)),
        }
    }
}
fn canonical(s: &str) -> Result<Cid> {
    let c: Cid = s.parse()?;
    c.root()?;
    require(c.to_string() == s, "noncanonical root")?;
    Ok(c)
}
impl<C: model::CellSequence> model::Candidate<C> {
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
                .all(|n| !n.reference.is_empty() && n.cells.width() == width)
                && self.state.entries.iter().all(|e| !e.label.is_empty()),
            "invalid candidate vector or label",
        )?;
        Ok(root)
    }
    /// Validate the candidate shape before encoding its wire representation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        require(self.state.entries.len() <= 1 << 20, "too many entries")?;
        json::encode(self)
    }
    pub fn import(&self) -> Result<Writer> {
        self.import_with(&Execution::default())
    }
    pub fn import_with(&self, execution: &Execution) -> Result<Writer> {
        let root = self.validate_structure()?;
        let mut w = execution.writer(self.state.clone())?;
        require(
            root == w.root && self.nodes.len() == w.index.node_count(),
            "candidate root or node count mismatch",
        )?;
        let mut seen = HashSet::new();
        for n in &self.nodes {
            let r = NodeRef::from_bytes(&n.reference)?;
            let cells = w.index.vector(&r)?;
            require(seen.insert(r), "duplicate vector")?;
            for (raw, expected) in n.cells.slots().zip(cells) {
                let bytes = raw.map_or(&[][..], |c| c.0.as_slice());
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
    index: Index,
    root: Cid,
    previous: String,
    state: Arc<OnceLock<State>>,
}
impl Execution {
    pub fn writer(&self, state: State) -> Result<Writer> {
        let (index, root) = Index::build(self, state)?;
        Ok(Writer::from_index(index, root, None))
    }
    pub fn recover(&self, root: &Cid, src: &dyn Lookup, max: usize) -> Result<Writer> {
        self.writer(self.snapshot(root, src, max)?)
    }
}
impl Writer {
    pub fn execution(&self) -> &Execution {
        &self.index.execution
    }
    pub fn root(&self) -> &Cid {
        &self.root
    }
    pub fn state(&self) -> &State {
        self.state.get_or_init(|| self.index.state())
    }
    pub fn nodes(&self) -> &dyn Lookup {
        &self.index
    }
    pub fn copy_to(&self, out: &mut dyn Updater) -> Result<()> {
        for (r, c) in self.index.nodes() {
            out.put_node(r.clone(), c.clone())?
        }
        Ok(())
    }
    pub fn lookup(&self, label: &[u8]) -> Result<Option<&Cid>> {
        let key = self.index.descriptor.coordinate(label)?;
        if let Some(e) = self.index.entries.get(&key) {
            require(e.label == label, "coordinate collision")?;
            return Ok(Some(&e.target));
        }
        Ok(None)
    }
    pub fn build(state: State) -> Result<Self> {
        Execution::default().writer(state)
    }
    pub fn recover(root: &Cid, src: &dyn Lookup, max: usize) -> Result<Self> {
        Execution::default().recover(root, src, max)
    }
    fn from_index(index: Index, root: Cid, base: Option<&Writer>) -> Self {
        if let Some(old) = base {
            if old.root == root {
                return old.clone();
            }
        }
        Self {
            index,
            root,
            previous: base.map_or_else(String::new, |w| w.root.to_string()),
            state: Arc::default(),
        }
    }
    // The encoded form sorts by canonical reference bytes. Keep only these
    // keys and borrowed iterators while serializing one vector at a time.
    fn sorted_vectors(&self) -> impl Iterator<Item = Vector> + '_ {
        let mut nodes: Vec<_> = self
            .index
            .vectors()
            .map(|(r, cells)| (r.bytes().expect("validated reference"), cells))
            .collect();
        nodes.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        nodes.into_iter().map(|(reference, cells)| Vector {
            reference,
            cells: cells
                .map(|c| (!c.is_empty()).then(|| Bytes(c.clone())))
                .collect(),
        })
    }
    /// Write the same JSON as export().encode() without a dense candidate copy.
    pub fn encode(&self) -> Result<Vec<u8>> {
        // Every slot emits at least "null," or a longer encoded value.
        // Start at the corresponding Vec growth step so a large sparse
        // export does not repeatedly grow and copy the WASM heap.
        let minimum = self
            .index
            .node_count()
            .checked_mul(self.index.descriptor.vc_profile.slots() * 5)
            .ok_or("candidate length overflow")?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(minimum.checked_next_power_of_two().unwrap_or(minimum))
            .map_err(|_| "candidate output allocation failed")?;
        self.write_candidate(&mut bytes)
            .map_err(|_| "JSON encoding")?;
        Ok(bytes)
    }
    /// Stream candidate JSON to a caller-managed sink. The sink controls the
    /// byte limit and may contain a partial document if writing fails.
    pub fn write_candidate(&self, sink: impl std::io::Write) -> std::io::Result<()> {
        serde_json::to_writer(sink, &self.candidate_view())?;
        Ok(())
    }
    fn candidate_view(&self) -> impl Serialize + '_ {
        struct Nodes<'a>(&'a Writer);
        impl Serialize for Nodes<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.collect_seq(self.0.sorted_vectors())
            }
        }
        #[derive(Serialize)]
        struct View<'a> {
            #[serde(skip_serializing_if = "str::is_empty")]
            previous: &'a str,
            profile: &'static str,
            root: String,
            state: &'a State,
            nodes: Nodes<'a>,
        }
        View {
            previous: &self.previous,
            profile: CANDIDATE,
            root: self.root.to_string(),
            state: self.state(),
            nodes: Nodes(self),
        }
    }
    pub fn export(&self) -> Candidate {
        let nodes = self.sorted_vectors().collect();
        Candidate {
            profile: CANDIDATE.into(),
            root: self.root.to_string(),
            previous: self.previous.clone(),
            state: self.state().clone(),
            nodes,
        }
    }
    pub fn update(&self, state: State) -> Result<Self> {
        require(
            state.descriptor == self.index.descriptor,
            "cannot change descriptor",
        )?;
        let ordered = state.ordered()?;
        let mut index = self.index.clone();
        let mut changed = vec![];
        let mut old = self.index.entries.iter().peekable();
        for (k, e) in ordered {
            while old.peek().is_some_and(|(key, _)| **key < k) {
                let key = *old.next().unwrap().0;
                index.set(key, None);
                changed.push(key);
            }
            if old.peek().is_some_and(|(key, _)| **key == k) && old.next().unwrap().1 == e {
                continue;
            }
            if matches!(k, Coordinate::Index(u64::MAX)) {
                return Err("List overflow");
            }
            index.set(k, Some(e.clone()));
            changed.push(k);
        }
        for (&key, _) in old {
            index.set(key, None);
            changed.push(key);
        }
        index.payload = state.payload_cid;
        index.finish(self, changed)
    }
    pub fn count(&self) -> Result<u64> {
        require(
            self.index.descriptor.layout == Layout::List,
            "expected List",
        )?;
        Ok(self.index.count())
    }
    pub fn append(&self, targets: &[Cid]) -> Result<(Self, u64)> {
        require(!targets.is_empty(), "empty append batch")?;
        let start = self.count()?;
        let end = start
            .checked_add(targets.len() as u64)
            .ok_or("List overflow")?;
        require(
            targets.len() <= (1 << 20) - self.index.entries.size(),
            "too many entries",
        )?;
        let mut index = self.index.clone();
        let mut changed = Vec::with_capacity(targets.len());
        for (i, target) in (start..end).zip(targets) {
            let k = Coordinate::Index(i);
            index.set(
                k,
                Some(Entry {
                    label: i.to_be_bytes().to_vec(),
                    target: target.clone(),
                }),
            );
            changed.push(k)
        }
        Ok((index.finish(self, changed)?, start))
    }
    pub fn truncate(&self, n: u64) -> Result<Self> {
        require(n <= self.count()?, "cannot truncate beyond end")?;
        self.apply(&Delta {
            count: Some(n),
            ..Delta::default()
        })
    }
    pub fn apply(&self, delta: &Delta) -> Result<Self> {
        let d = self.index.descriptor;
        let changes = delta.ordered(d)?;
        let mut index = self.index.clone();
        let mut changed = Vec::new();
        if let Some(n) = delta.count {
            for (&key, _) in self.index.entries.range(Coordinate::Index(n)..) {
                index.set(key, None);
                changed.push(key);
            }
        }
        for (k, c) in changes {
            let old = self.index.entries.get(&k);
            require(
                old.is_none_or(|e| e.label == c.label),
                "coordinate collision",
            )?;
            let target = c.replacement(old.map(|e| &e.target))?;
            index.set(
                k,
                target.map(|target| Entry {
                    label: c.label.clone(),
                    target,
                }),
            );
            changed.push(k);
        }
        if let Some(n) = delta.count {
            if n > self.count()? {
                require(
                    index.entries.contains_key(&Coordinate::Index(n - 1)),
                    "missing extended List tail",
                )?
            }
        }
        index.payload = delta.payload(self.index.payload.as_ref())?;
        index.finish(self, changed)
    }
    pub fn charge(&self) -> u64 {
        self.index.charge()
    }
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
impl<C: model::CellSequence> model::Batch<C> {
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
        self.validate_with(&Execution::default())
    }
    pub(crate) fn validate_with(&self, execution: &Execution) -> Result<String> {
        let digest = self.digest()?;
        for c in &self.candidates {
            c.import_with(execution)?;
        }
        Ok(digest)
    }
}
impl Receipt {
    /// Check the acknowledgement only. Use Batch::validate for the materializations.
    pub fn validate(&self, batch: &Batch) -> Result<Cid> {
        self.check(batch)
    }
    pub(crate) fn check<C: model::CellSequence>(&self, batch: &model::Batch<C>) -> Result<Cid> {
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
/// Default sessions have no application quota. Hosts can opt into a handle
/// count and an estimated retention quota with Session::new.
pub struct Session {
    max: usize,
    limit: u64,
    used: u64,
    next: u64,
    writers: HashMap<String, Writer>,
}
impl Default for Session {
    fn default() -> Self {
        Self::new(usize::MAX, u64::MAX)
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
fn candidate_wire_roundtrip() {
    let mut state = State::new(Descriptor::map(Profile::Ipa256));
    state.insert(b"x", Cid::raw(b"target"));
    let candidate = Writer::build(state).unwrap().export();
    assert_eq!(
        json::decode::<Candidate>(&candidate.encode().unwrap()).unwrap(),
        candidate
    );
}
