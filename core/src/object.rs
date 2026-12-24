//! Mutable object DAG with atomic local snapshots. IDs identify vertices inside
//! one graph. Ordinary Rust structs can project named fields with `tagged`.
use crate::{
    tree::{State, Updater},
    writer::{Candidate, Change, Writer},
    *,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Id {
    owner: u64,
    index: usize,
}
enum Vertex {
    Block(Arc<[u8]>),
    External(Cid),
    Collection {
        d: Descriptor,
        payload: Option<Cid>,
        edges: BTreeMap<Vec<u8>, Id>,
    },
}
pub struct Graph {
    execution: Execution,
    owner: u64,
    objects: Vec<Vertex>,
    last: Option<Snapshot>,
}
impl Default for Graph {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let owner = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .expect("graph IDs exhausted");
        Self {
            execution: Execution::default(),
            owner,
            objects: vec![],
            last: None,
        }
    }
}
struct Snapshot {
    root: Cid,
    ids: HashMap<Id, Cid>,
    writers: HashMap<Cid, Arc<Writer>>,
    known: HashSet<Cid>,
}
pub struct ArcSetDelta {
    pub before: Option<Cid>,
    pub changes: Vec<Change>,
    pub writer: Arc<Writer>,
}
impl ArcSetDelta {
    pub fn export(&self) -> Candidate {
        let mut c = self.writer.export();
        c.previous = self
            .before
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        c
    }
}
pub struct GraphDelta {
    pub before: Option<Cid>,
    pub after: Cid,
    pub arc_sets: Vec<ArcSetDelta>,
    pub blocks: BTreeMap<Cid, Arc<[u8]>>,
    pub external: BTreeSet<Cid>,
}
impl GraphDelta {
    pub fn materialize(&self, out: &mut dyn Updater) -> Result<()> {
        for arc in &self.arc_sets {
            arc.writer.copy_to(out)?
        }
        Ok(())
    }
}
pub fn payload_label(d: Descriptor) -> Result<Vec<u8>> {
    d.check()?;
    require(d.layout == Layout::Map, "expected Map")?;
    if d.derivation_profile == 2 {
        return Ok(b"@payload".to_vec());
    }
    match Descriptor::map(d.vc_profile).coordinate(b"@payload")? {
        Coordinate::Key(k) => Ok(k.to_vec()),
        _ => Err("invalid payload coordinate"),
    }
}
fn differences(old: Option<&Writer>, new: &Writer) -> Vec<Change> {
    let mut map = BTreeMap::new();
    if let Some(w) = old {
        for e in &w.state().entries {
            map.insert(e.label.clone(), (Some(e.target.to_string()), None));
        }
    }
    for e in &new.state().entries {
        map.entry(e.label.clone()).or_default().1 = Some(e.target.to_string())
    }
    map.into_iter()
        .filter(|(_, v)| v.0 != v.1)
        .map(|(label, (before, after))| Change {
            label,
            before,
            after,
        })
        .collect()
}
impl Graph {
    pub fn with_execution(execution: Execution) -> Self {
        Self {
            execution,
            ..Self::default()
        }
    }
    fn push(&mut self, v: Vertex) -> Id {
        let id = Id {
            owner: self.owner,
            index: self.objects.len(),
        };
        self.objects.push(v);
        id
    }
    pub fn immutable(&mut self, data: impl Into<Vec<u8>>) -> Id {
        self.push(Vertex::Block(data.into().into()))
    }
    pub fn external(&mut self, cid: Cid) -> Id {
        self.push(Vertex::External(cid))
    }
    pub fn collection(&mut self, d: Descriptor) -> Result<Id> {
        d.check()?;
        Ok(self.push(Vertex::Collection {
            d,
            payload: None,
            edges: BTreeMap::new(),
        }))
    }
    pub fn tagged(&mut self, p: Profile, fields: &[(&str, Option<Id>)]) -> Result<Id> {
        let mut seen = HashSet::new();
        let mut edges = BTreeMap::new();
        for &(name, target) in fields {
            require(
                !name.is_empty() && name != "@payload" && seen.insert(name),
                "invalid or duplicate field",
            )?;
            if let Some(id) = target {
                self.vertex(id)?;
                edges.insert(name.as_bytes().to_vec(), id);
            }
        }
        Ok(self.push(Vertex::Collection {
            d: Descriptor::map(p),
            payload: None,
            edges,
        }))
    }
    fn vertex(&self, id: Id) -> Result<&Vertex> {
        require(self.owner == id.owner, "foreign vertex")?;
        self.objects.get(id.index).ok_or("unknown vertex")
    }
    fn vertex_mut(&mut self, id: Id) -> Result<&mut Vertex> {
        require(self.owner == id.owner, "foreign vertex")?;
        self.objects.get_mut(id.index).ok_or("unknown vertex")
    }
    pub fn set_payload(&mut self, id: Id, cid: Option<Cid>) -> Result<()> {
        let Vertex::Collection { payload, .. } = self.vertex_mut(id)? else {
            return Err("not a collection");
        };
        *payload = cid;
        Ok(())
    }
    pub fn set(&mut self, id: Id, label: impl Into<Vec<u8>>, child: Id) -> Result<()> {
        self.vertex(child)?;
        let Vertex::Collection { d, edges, .. } = self.vertex_mut(id)? else {
            return Err("not a collection");
        };
        let label = label.into();
        match d.coordinate(&label)? {
            Coordinate::Key(_) => require(label != payload_label(*d)?, "reserved payload label")?,
            Coordinate::Index(i) => require(i != u64::MAX, "List overflow")?,
        }
        edges.insert(label, child);
        Ok(())
    }
    pub fn get(&self, id: Id, label: &[u8]) -> Result<Option<Id>> {
        let Vertex::Collection { edges, .. } = self.vertex(id)? else {
            return Err("not a collection");
        };
        Ok(edges.get(label).copied())
    }
    pub fn delete(&mut self, id: Id, label: &[u8]) -> Result<bool> {
        let Vertex::Collection { edges, .. } = self.vertex_mut(id)? else {
            return Err("not a collection");
        };
        Ok(edges.remove(label).is_some())
    }
    /// User bindings, excluding the object payload and unoccupied positions.
    pub fn bindings(&self, id: Id) -> Result<usize> {
        let Vertex::Collection { edges, .. } = self.vertex(id)? else {
            return Err("not a collection");
        };
        Ok(edges.len())
    }
    pub fn payload(&self, id: Id) -> Result<Option<Cid>> {
        Ok(match self.vertex(id)? {
            Vertex::Block(bytes) => Some(Cid::raw(bytes)),
            Vertex::External(_) => None,
            Vertex::Collection { payload, .. } => payload.clone(),
        })
    }
    pub fn committed(&self, id: Id) -> Result<&Cid> {
        self.last
            .as_ref()
            .and_then(|s| s.ids.get(&id))
            .ok_or("not committed")
    }
    /// The List extent includes gaps and ends immediately after its last binding.
    pub fn count(&self, id: Id) -> Result<u64> {
        let Vertex::Collection { d, edges, .. } = self.vertex(id)? else {
            return Err("not a collection");
        };
        require(d.layout == Layout::List, "expected List")?;
        Ok(edges.last_key_value().map_or(0, |(k, _)| {
            u64::from_be_bytes(k.as_slice().try_into().unwrap()) + 1
        }))
    }
    pub fn at(&self, id: Id, index: u64) -> Result<Option<Id>> {
        require(index < self.count(id)?, "index outside List")?;
        self.get(id, &index.to_be_bytes())
    }
    pub fn set_at(&mut self, id: Id, index: u64, target: Id) -> Result<()> {
        require(index < self.count(id)?, "index outside List")?;
        self.set(id, index.to_be_bytes(), target)
    }
    /// Clear a position without changing the indices of surviving items.
    pub fn clear(&mut self, id: Id, index: u64) -> Result<()> {
        require(index < self.count(id)?, "index outside List")?;
        self.delete(id, &index.to_be_bytes())?;
        Ok(())
    }
    /// Remove a position (even a gap), shifting the subsequent sparse suffix.
    pub fn remove(&mut self, id: Id, index: u64) -> Result<()> {
        self.clear(id, index)?;
        let Vertex::Collection { edges, .. } = self.vertex_mut(id)? else {
            return Err("not a collection");
        };
        for (label, child) in edges.split_off(index.to_be_bytes().as_slice()) {
            let i = u64::from_be_bytes(label.try_into().expect("validated List index"));
            edges.insert((i - 1).to_be_bytes().to_vec(), child);
        }
        Ok(())
    }
    pub fn append(&mut self, id: Id, items: &[Id]) -> Result<u64> {
        let start = self.count(id)?;
        start
            .checked_add(items.len() as u64)
            .ok_or("List overflow")?;
        for &child in items {
            self.vertex(child)?;
        }
        for (i, &child) in items.iter().enumerate() {
            self.set(id, (start + i as u64).to_be_bytes(), child)?
        }
        Ok(start)
    }
    pub fn truncate(&mut self, id: Id, count: u64) -> Result<()> {
        require(count <= self.count(id)?, "invalid cutoff")?;
        if let Vertex::Collection { edges, .. } = self.vertex_mut(id)? {
            edges.split_off(count.to_be_bytes().as_slice());
        }
        Ok(())
    }
    pub fn writer(&self, id: Id) -> Result<&Writer> {
        require(
            matches!(self.vertex(id)?, Vertex::Collection { .. }),
            "not a collection",
        )?;
        let s = self.last.as_ref().ok_or("not committed")?;
        s.ids
            .get(&id)
            .and_then(|cid| s.writers.get(cid))
            .map(Arc::as_ref)
            .ok_or("no committed writer")
    }
    /// Re-read every reachable child. Publish the in-memory snapshot only after
    /// both the reference graph and CID dependency graph have been checked.
    pub fn commit(&mut self, id: Id) -> Result<GraphDelta> {
        let mut ids = HashMap::<Id, Cid>::new();
        let mut writers = HashMap::new();
        let mut origins = HashMap::new();
        let mut blocks = BTreeMap::new();
        let mut known = HashSet::new();
        let mut active = HashSet::new();
        let mut stack = vec![(id, false)];
        while let Some((key, finish)) = stack.pop() {
            if ids.contains_key(&key) {
                continue;
            }
            let v = self.vertex(key)?;
            if !finish {
                require(active.insert(key), "object cycle")?;
                stack.push((key, true));
                if let Vertex::Collection { edges, .. } = v {
                    stack.extend(edges.values().rev().map(|&child| (child, false)))
                }
                continue;
            }
            active.remove(&key);
            let cid = match v {
                Vertex::External(cid) => cid.clone(),
                Vertex::Block(bytes) => {
                    let cid = Cid::raw(bytes);
                    blocks.insert(cid.clone(), bytes.clone());
                    cid
                }
                Vertex::Collection { d, payload, edges } => {
                    let mut s = State::new(*d);
                    for (label, child) in edges {
                        s.insert(label.clone(), ids[child].clone())
                    }
                    if let Some(cid) = payload {
                        known.insert(cid.clone());
                        if d.layout == Layout::List {
                            s.payload_cid = Some(cid.clone())
                        } else {
                            s.insert(payload_label(*d)?, cid.clone())
                        }
                    }
                    let w = match self.writer(key) {
                        Ok(old) => old.update(s)?,
                        Err(_) => self.execution.writer(s)?,
                    };
                    let cid = w.root().clone();
                    writers.entry(cid.clone()).or_insert_with(|| Arc::new(w));
                    origins.entry(cid.clone()).or_insert(key);
                    cid
                }
            };
            ids.insert(key, cid.clone());
            known.insert(cid);
        }
        let root = ids[&id].clone();
        // Replacing a CID-only edge with its local materialization can reveal
        // descendants without changing the graph. Keep the richer snapshot
        // while reporting an empty delta for an unchanged outer root.
        let old = |c: &Cid| {
            self.last
                .as_ref()
                .is_some_and(|s| s.root == root || s.known.contains(c))
        };
        blocks.retain(|cid, _| !old(cid));
        let external = known
            .iter()
            .filter(|&cid| !old(cid) && !blocks.contains_key(cid) && !writers.contains_key(cid))
            .cloned()
            .collect();
        let mut arc_sets = vec![];
        let mut visiting = HashSet::new();
        let mut done = HashSet::new();
        let mut stack = vec![(&root, false)];
        while let Some((cid, finish)) = stack.pop() {
            let Some(w) = writers.get(cid) else { continue };
            if done.contains(cid) {
                continue;
            }
            if !finish {
                require(visiting.insert(cid), "CID cycle")?;
                stack.push((cid, true));
                stack.extend(
                    w.state()
                        .entries
                        .iter()
                        .map(|e| &e.target)
                        .chain(w.state().payload_cid.iter())
                        .map(|cid| (cid, false)),
                );
                continue;
            }
            visiting.remove(cid);
            done.insert(cid);
            if !old(cid) {
                let base = self.writer(origins[cid]).ok();
                arc_sets.push(ArcSetDelta {
                    before: base.map(|w| w.root().clone()),
                    changes: differences(base, w),
                    writer: w.clone(),
                })
            }
        }
        let delta = GraphDelta {
            before: self.last.as_ref().map(|s| s.root.clone()),
            after: root.clone(),
            arc_sets,
            blocks,
            external,
        };
        self.last = Some(Snapshot {
            root,
            ids,
            writers,
            known,
        });
        Ok(delta)
    }
}
