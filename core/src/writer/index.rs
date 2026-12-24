//! Persistent indexes for immutable writers. A node's count includes every
//! logical occurrence, including descendants of a repeated List page.
use super::*;
use crate::commitment::Cells;
use rpds::{HashTrieMapSync, RedBlackTreeMapSync};

// A retained writer shares unchanged chunks with earlier versions. Flatten
// only at the public Lookup / copy boundary, never to edit a single slot.
const BLOCK: usize = 32;
#[derive(Clone, Debug, PartialEq)]
struct Blocks(Vec<Arc<Cells>>);
impl Blocks {
    fn new(cells: Cells) -> Self {
        let mut blocks = Vec::with_capacity(cells.len().div_ceil(BLOCK));
        let mut cells = cells.into_iter();
        while cells.len() > 0 {
            let block = &cells.as_slice()[..BLOCK];
            if block.iter().all(Vec::is_empty) {
                static EMPTY: OnceLock<Arc<Cells>> = OnceLock::new();
                blocks.push(
                    EMPTY
                        .get_or_init(|| Arc::new(vec![Vec::new(); BLOCK]))
                        .clone(),
                );
                cells.nth(BLOCK - 1);
            } else {
                blocks.push(Arc::new(cells.by_ref().take(BLOCK).collect()));
            }
        }
        Self(blocks)
    }
    fn iter(&self) -> impl Iterator<Item = &Vec<u8>> + Clone {
        self.0.iter().flat_map(|chunk| chunk.iter())
    }
}
impl std::ops::Index<usize> for Blocks {
    type Output = Vec<u8>;
    fn index(&self, i: usize) -> &Self::Output {
        &self.0[i / BLOCK][i % BLOCK]
    }
}
impl std::ops::IndexMut<usize> for Blocks {
    fn index_mut(&mut self, i: usize) -> &mut Self::Output {
        &mut Arc::make_mut(&mut self.0[i / BLOCK])[i % BLOCK]
    }
}
#[derive(Clone, Debug)]
struct Stored {
    parts: Arc<Blocks>,
    flat: Arc<OnceLock<Arc<Cells>>>,
    occurrences: usize,
    bytes: usize,
    charge: u64,
}

#[derive(Clone, Debug)]
pub(super) struct Index {
    pub execution: Execution,
    pub descriptor: Descriptor,
    pub entries: RedBlackTreeMapSync<Coordinate, Entry>,
    pub payload: Option<Cid>,
    nodes: HashTrieMapSync<NodeRef, Stored>,
    bytes: usize,
    vectors: u64,
    bindings: u64,
}

impl Stored {
    fn cells(&self) -> &Arc<Cells> {
        self.flat
            .get_or_init(|| Arc::new(self.parts.iter().cloned().collect()))
    }
}
impl Lookup for Index {
    fn get_node(&self, key: &NodeRef) -> Result<Arc<Cells>> {
        self.nodes
            .get(key)
            .map(|n| n.cells().clone())
            .ok_or("missing writer node")
    }
}
impl Updater for Index {
    fn put_node(&mut self, key: NodeRef, cells: Arc<Cells>) -> Result<()> {
        require(cells.len() == key.profile.slots(), "invalid vector width")?;
        self.put_blocks(key, Blocks::new(Arc::unwrap_or_clone(cells)))
    }
}
impl Index {
    fn put_blocks(&mut self, key: NodeRef, cells: Blocks) -> Result<()> {
        let content = cells.iter().map(Vec::len).sum::<usize>();
        let bytes = 24 * key.profile.slots() + content;
        let charge =
            256 + 32 * key.profile.slots() as u64 + 2 * (key.profile.width() + content) as u64;
        self.bytes += bytes;
        self.vectors += charge;
        if let Some(node) = self.nodes.get_mut(&key) {
            require(*node.parts == cells, "conflicting materialization")?;
            node.occurrences += 1;
        } else {
            self.nodes.insert_mut(
                key,
                Stored {
                    parts: Arc::new(cells),
                    flat: Arc::default(),
                    occurrences: 1,
                    bytes,
                    charge,
                },
            );
        }
        Ok(())
    }
}

fn binding_cost(e: &Entry) -> u64 {
    256 + 2 * (e.label.len() + e.target.bytes().len()) as u64
}
impl Index {
    pub fn build(execution: &Execution, state: State) -> Result<(Self, Cid)> {
        let mut index = Self {
            execution: execution.clone(),
            descriptor: state.descriptor,
            entries: RedBlackTreeMapSync::new_sync(),
            payload: state.payload_cid.clone(),
            nodes: HashTrieMapSync::new_sync(),
            bytes: 0,
            vectors: 0,
            bindings: 0,
        };
        let mut items = state.coordinates()?;
        let keys: Vec<_> = items.iter().map(|(k, _)| *k).collect();
        State::sort_entries(&mut items)?;
        let root = state.build_ordered(execution, &items, &mut index)?;
        for (k, e) in keys.into_iter().zip(state.entries) {
            index.set(k, Some(e));
        }
        Ok((index, root))
    }
    pub fn set(&mut self, k: Coordinate, new: Option<Entry>) {
        if let Some(old) = self.entries.get(&k) {
            self.bindings -= binding_cost(old);
        }
        if let Some(e) = new {
            self.bindings += binding_cost(&e);
            self.entries.insert_mut(k, e);
        } else {
            self.entries.remove_mut(&k);
        }
    }
    pub fn state(&self) -> State {
        State {
            descriptor: self.descriptor,
            entries: self.entries.iter().map(|(_, e)| e.clone()).collect(),
            payload_cid: self.payload.clone(),
            null_entries: false,
        }
    }
    pub fn charge(&self) -> u64 {
        self.bindings
            + self.vectors
            + 256 * self.entries.size().saturating_sub(1) as u64
            + self
                .payload
                .as_ref()
                .map_or(0, |cid| cid.bytes().len() as u64)
    }
    pub fn count(&self) -> u64 {
        match self.entries.last() {
            Some((Coordinate::Index(i), _)) => i + 1,
            _ => 0,
        }
    }
    pub fn vectors(&self) -> impl Iterator<Item = (&NodeRef, impl Iterator<Item = &Vec<u8>>)> {
        self.nodes.iter().map(|(r, n)| (r, n.parts.iter()))
    }
    pub fn nodes(&self) -> impl Iterator<Item = (&NodeRef, &Arc<Cells>)> {
        self.nodes.iter().map(|(r, n)| (r, n.cells()))
    }
    pub fn node_count(&self) -> usize {
        self.nodes.size()
    }

    fn release(&mut self, r: &NodeRef) -> Result<Cells> {
        Ok(self.take(r)?.iter().cloned().collect())
    }
    fn take(&mut self, r: &NodeRef) -> Result<Arc<Blocks>> {
        let node = self.nodes.get_mut(r).ok_or("missing previous vector")?;
        self.bytes -= node.bytes;
        self.vectors -= node.charge;
        let cells = node.parts.clone();
        node.occurrences -= 1;
        if node.occurrences == 0 {
            self.nodes.remove_mut(r);
        }
        Ok(cells)
    }

    pub fn finish(mut self, base: &Writer, mut changed: Vec<Coordinate>) -> Result<Writer> {
        require(self.entries.size() <= 1 << 20, "too many entries")?;
        let d = self.descriptor;
        let h = height(self.count(), d.vc_profile);
        if changed.is_empty() && self.payload == base.index.payload {
            return Ok(base.clone());
        }
        let before = height(base.index.count(), d.vc_profile);
        changed.sort_unstable();
        let mut root = base.root.checked()?.1;
        // Grow before editing so every old and new position is addressable.
        // Demote the old root to a normal vector by removing metadata.
        if h > before {
            let mut cells = self.release(&root)?;
            cells[0].clear();
            cells.rotate_left(1);
            for level in before..h {
                let mut parent = vec![vec![]; d.vc_profile.slots()];
                if cells.iter().any(|c| !c.is_empty()) {
                    let slot = usize::from(level + 1 == h);
                    parent[slot] = self.store(&root, cells)?;
                }
                cells = parent;
            }
            // Temporary root is private and consumed by patch below.
            cells[0] = Metadata::default().cell();
            root = root.child(&self.store(&root, cells)?)?;
        }
        // During contraction the discarded levels contain only a link each.
        // Charge the final, reachable set separately below.
        let mut budget = MAX_BYTES
            + before.saturating_sub(h) * (24 * d.vc_profile.slots() + 1 + d.vc_profile.width());
        let mut cell = self.patch(Some(root.clone()), &changed, 0, h.max(before), &mut budget)?;
        if h < before {
            let top = self.release(&root.child(&cell)?)?;
            let mut child = top[1].clone();
            let mut cells = vec![vec![]; d.vc_profile.slots()];
            for _ in h..before {
                if child.is_empty() {
                    break;
                }
                cells = self.release(&root.child(&child)?)?;
                child = cells[0].clone();
            }
            require(cells.last().unwrap().is_empty(), "List root overflow")?;
            cells.rotate_right(1);
            cells[0] = top[0].clone();
            cell = self.store(&root, cells)?;
        }
        require(self.bytes <= MAX_BYTES, "node budget")?;
        let root = d.root(&cell[1..])?;
        Ok(Writer::from_index(self, root, Some(base)))
    }

    // Return the parent's new cell. Only cells on touched routes are copied.
    // The changed keys are sorted, unique, and include removals.
    fn patch(
        &mut self,
        old: Option<NodeRef>,
        mut keys: &[Coordinate],
        depth: usize,
        h: usize,
        budget: &mut usize,
    ) -> Result<Vec<u8>> {
        let d = self.descriptor;
        let p = d.vc_profile;
        let list = d.layout == Layout::List;
        let prior = old.as_ref().map(|r| self.take(r)).transpose()?;
        let mut cells = match &prior {
            Some(parts) => parts.as_ref().clone(),
            None => Blocks::new(vec![vec![]; p.slots()]),
        };
        if list && depth == 0 {
            cells[0] = Metadata {
                count: self.count(),
                payload_cid: self.payload.clone(),
            }
            .cell();
        }
        let r = NodeRef {
            profile: p,
            layout: d.layout,
            commitment: vec![],
        };
        while !keys.is_empty() {
            let i = slot(keys[0], p, depth, h)?;
            let n = 1 + keys[1..]
                .iter()
                .take_while(|&&k| slot(k, p, depth, h) == Ok(i))
                .count();
            let (group, rest) = keys.split_at(n);
            keys = rest;
            let old = &cells[i];
            cells[i] = if old.first() == Some(&2) {
                self.patch(Some(r.child(old)?), group, depth + 1, h, budget)?
            } else if list && depth < h {
                self.patch(None, group, depth + 1, h, budget)?
            } else {
                // Splitting a compressed Map leaf must retain its old key if
                // it was not explicitly edited in this group.
                let mut live: Vec<_> = group
                    .iter()
                    .copied()
                    .filter(|k| self.entries.contains_key(k))
                    .collect();
                if !list && !old.is_empty() {
                    let k = d.coordinate(parse_map(old)?.0)?;
                    if let Err(at) = live.binary_search(&k) {
                        if self.entries.contains_key(&k) {
                            live.insert(at, k)
                        }
                    }
                }
                match live.as_slice() {
                    [] => vec![],
                    [k] => {
                        let e = self.entries.get(k).ok_or("missing binding")?;
                        leaf(d.layout, &e.label, &e.target)
                    }
                    _ => self.patch(None, &live, depth + 1, h, budget)?,
                }
            };
        }
        if depth != 0 {
            let mut live = cells.iter().filter(|c| !c.is_empty());
            let Some(one) = live.next() else {
                return Ok(vec![]);
            };
            if !list && one[0] == 1 && live.next().is_none() {
                return Ok(one.clone());
            }
        }
        check_vector(&r, cells.iter(), budget)?;
        let commitment = match (old, prior) {
            (Some(r), Some(before)) => {
                self.execution
                    .recommit(p, &r.commitment, before.iter(), cells.iter())?
            }
            _ => self.execution.commit_iter(p, cells.iter())?,
        };
        let key = NodeRef { commitment, ..r };
        let mut cell = vec![2];
        cell.extend_from_slice(&key.commitment);
        self.put_blocks(key, cells)?;
        Ok(cell)
    }
    fn store(&mut self, template: &NodeRef, cells: Cells) -> Result<Vec<u8>> {
        let r = NodeRef {
            commitment: self.execution.commit(template.profile, &cells)?,
            ..*template
        };
        let mut cell = vec![2];
        cell.extend_from_slice(&r.commitment);
        self.put_node(r, Arc::new(cells))?;
        Ok(cell)
    }
}
