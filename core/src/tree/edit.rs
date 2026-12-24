//! Path-local edits over immutable vectors. The caller keeps the base store
//! available for unchanged links and decides how to publish a candidate Root.
use super::*;
use crate::writer::{Change, Delta};

type Changes<'a> = &'a [(Coordinate, &'a Change)];

/// Apply the same delta as a retained Writer, reading only affected paths.
/// Removing the List tail can also require the rightmost surviving path.
/// All input checks precede output. A failed Updater may leave unreachable nodes.
pub fn apply(root: &Cid, delta: &Delta, source: &dyn Lookup, out: &mut dyn Updater) -> Result<Cid> {
    Execution::default().apply(root, delta, source, out)
}

/// Append a nonempty contiguous suffix and return the candidate Root and first index.
pub fn append(
    root: &Cid,
    targets: &[Cid],
    source: &dyn Lookup,
    out: &mut dyn Updater,
) -> Result<(Cid, u64)> {
    Execution::default().append(root, targets, source, out)
}

/// Remove every binding at or above count without reading discarded subtrees.
pub fn truncate(root: &Cid, count: u64, source: &dyn Lookup, out: &mut dyn Updater) -> Result<Cid> {
    Execution::default().truncate(root, count, source, out)
}

/// Replace or clear the opaque List payload. Only the root vector is needed.
pub fn set_payload(
    root: &Cid,
    payload: Option<&Cid>,
    source: &dyn Lookup,
    out: &mut dyn Updater,
) -> Result<Cid> {
    Execution::default().set_payload(root, payload, source, out)
}

impl Execution {
    pub fn apply(
        &self,
        root: &Cid,
        delta: &Delta,
        source: &dyn Lookup,
        out: &mut dyn Updater,
    ) -> Result<Cid> {
        let mut edit = Edit::new(self, root, source)?;
        let changes = delta.ordered(edit.d)?;
        if changes.is_empty() && delta.payload_cid.is_none() && delta.count.is_none() {
            return Ok(root.clone());
        }
        let cells = match edit.d.layout {
            Layout::Map => edit.map(&edit.root.clone(), 0, &changes)?,
            Layout::List => edit.list(delta, &changes)?,
        };
        edit.finish(cells, out)
    }
    pub fn append(
        &self,
        root: &Cid,
        targets: &[Cid],
        source: &dyn Lookup,
        out: &mut dyn Updater,
    ) -> Result<(Cid, u64)> {
        require(
            !targets.is_empty() && targets.len() <= 1 << 20,
            "invalid append batch",
        )?;
        let mut edit = Edit::new(self, root, source)?;
        let (meta, cells) = edit.sequence()?;
        let first = meta.count;
        let end = first
            .checked_add(targets.len() as u64)
            .ok_or("List overflow")?;
        let delta = Delta {
            changes: (first..end)
                .zip(targets)
                .map(|(i, c)| Change {
                    label: i.to_be_bytes().to_vec(),
                    before: None,
                    after: Some(c.to_string()),
                })
                .collect(),
            ..Delta::default()
        };
        let next = edit.update_list(meta, cells, &delta, &delta.ordered(edit.d)?)?;
        Ok((edit.finish(next, out)?, first))
    }
    pub fn truncate(
        &self,
        root: &Cid,
        count: u64,
        source: &dyn Lookup,
        out: &mut dyn Updater,
    ) -> Result<Cid> {
        self.apply(
            root,
            &Delta {
                count: Some(count),
                ..Delta::default()
            },
            source,
            out,
        )
    }
    pub fn set_payload(
        &self,
        root: &Cid,
        payload: Option<&Cid>,
        source: &dyn Lookup,
        out: &mut dyn Updater,
    ) -> Result<Cid> {
        self.apply(
            root,
            &Delta {
                payload_cid: Some(payload.map(ToString::to_string).unwrap_or_default()),
                ..Delta::default()
            },
            source,
            out,
        )
    }
}
struct Edit<'a> {
    execution: &'a Execution,
    d: Descriptor,
    root: NodeRef,
    source: &'a dyn Lookup,
    loaded: Nodes,
    pending: Nodes,
    reads: usize,
    writes: usize,
}

impl<'a> Edit<'a> {
    fn new(execution: &'a Execution, root: &Cid, source: &'a dyn Lookup) -> Result<Self> {
        let (d, root) = root.checked()?;
        Ok(Self {
            execution,
            d,
            root,
            source,
            loaded: Nodes::default(),
            pending: Nodes::default(),
            reads: MAX_BYTES,
            writes: MAX_BYTES,
        })
    }

    // Validate the commitment once. Charge repeated logical pages separately
    // and give each edit its own copy even when two positions share a NodeRef.
    fn load(&mut self, r: &NodeRef) -> Result<Arc<Cells>> {
        if let Some(c) = self.pending.0.get(r).or_else(|| self.loaded.0.get(r)) {
            check_cells(r, c, &mut self.reads)?;
            return Ok(c.clone());
        }
        let cells = self.source.get_node(r)?;
        check_cells(r, &cells, &mut self.reads)?;
        require(
            self.execution.commit(r.profile, &cells)? == r.commitment,
            "incorrect vector commitment",
        )?;
        self.loaded.put_node(r.clone(), cells.clone())?;
        Ok(cells)
    }

    fn stage(&mut self, cells: Cells, previous: Option<&NodeRef>) -> Result<NodeRef> {
        check_cells(&self.root, &cells, &mut self.writes)?;
        let r = NodeRef {
            commitment: match previous.and_then(|r| {
                self.loaded
                    .0
                    .get(r)
                    .or_else(|| self.pending.0.get(r))
                    .map(|v| (r, v))
            }) {
                Some((r, prior)) => {
                    self.execution
                        .recommit(r.profile, &r.commitment, prior.iter(), cells.iter())?
                }
                None => self.execution.commit(self.d.vc_profile, &cells)?,
            },
            ..self.root
        };
        self.pending.put_node(r.clone(), Arc::new(cells))?;
        Ok(r)
    }

    fn link(&mut self, cells: Cells, previous: Option<&NodeRef>) -> Result<Vec<u8>> {
        let mut live = cells.iter().filter(|v| !v.is_empty());
        let Some(one) = live.next() else {
            return Ok(vec![]);
        };
        if self.d.layout == Layout::Map && one[0] == 1 && live.next().is_none() {
            return Ok(one.clone());
        }
        let mut cell = vec![2];
        cell.extend(self.stage(cells, previous)?.commitment);
        Ok(cell)
    }

    fn finish(mut self, cells: Cells, out: &mut dyn Updater) -> Result<Cid> {
        let r = self.stage(cells, Some(&self.root.clone()))?;
        let next = self.d.root(&r.commitment)?;
        self.flush(&r, out)?;
        Ok(next)
    }

    // Emit reachable children first. List height changes can leave temporary
    // vectors in pending that are not part of the result.
    fn flush(&mut self, r: &NodeRef, out: &mut dyn Updater) -> Result<()> {
        let Some(cells) = self.pending.0.remove(r) else {
            return Ok(());
        };
        if self.loaded.0.contains_key(r) {
            return Ok(());
        }
        for cell in cells.iter().filter(|v| v.first() == Some(&2)) {
            self.flush(&r.child(cell)?, out)?;
        }
        out.put_node(r.clone(), cells)
    }

    fn map(&mut self, r: &NodeRef, depth: usize, mut changes: Changes<'_>) -> Result<Cells> {
        let p = self.d.vc_profile;
        require(depth < 256usize.div_ceil(p.bits()), "Map depth exceeded")?;
        let mut cells = self.load(r)?.as_ref().clone();
        while let Some(&(key, _)) = changes.first() {
            let i = slot(key, p, depth, 0)?;
            let n = 1 + changes[1..]
                .iter()
                .take_while(|&&(k, _)| slot(k, p, depth, 0) == Ok(i))
                .count();
            let (group, rest) = changes.split_at(n);
            changes = rest;
            let old = &cells[i];
            cells[i] = if old.first() == Some(&2) {
                let prior = r.child(old)?;
                let child = self.map(&prior, depth + 1, group)?;
                self.link(child, Some(&prior))?
            } else {
                self.map_leaf(old, depth, group)?
            };
        }
        Ok(cells)
    }

    fn map_leaf(&mut self, old: &[u8], depth: usize, group: Changes<'_>) -> Result<Vec<u8>> {
        let d = self.d;
        let mut prior = None;
        if !old.is_empty() {
            let (label, target) = parse_map(old)?;
            let key = d.coordinate(label)?;
            for level in 0..=depth {
                require(
                    slot(key, d.vc_profile, level, 0)? == slot(group[0].0, d.vc_profile, level, 0)?,
                    "incorrect Map prefix",
                )?;
            }
            prior = Some((
                key,
                Entry {
                    label: label.to_vec(),
                    target,
                },
            ));
        }
        let mut live = Vec::with_capacity(group.len() + 1);
        for &(k, c) in group {
            let actual = prior.take_if(|(key, _)| *key == k);
            require(
                actual.as_ref().is_none_or(|(_, e)| e.label == c.label),
                "coordinate collision",
            )?;
            if let Some(target) = c.replacement(actual.as_ref().map(|(_, e)| &e.target))? {
                live.push((
                    k,
                    Entry {
                        label: c.label.clone(),
                        target,
                    },
                ));
            }
        }
        if let Some((k, e)) = prior {
            live.insert(live.partition_point(|(key, _)| *key < k), (k, e));
        }
        match live.as_slice() {
            [] => Ok(vec![]),
            [(_, e)] => Ok(leaf(Layout::Map, &e.label, &e.target)),
            _ => {
                let entries: Vec<_> = live.iter().map(|(k, e)| (*k, e)).collect();
                let budget = AtomicUsize::new(self.writes);
                let mut builder = Builder {
                    execution: self.execution,
                    d,
                    out: &mut self.pending,
                    meta: Metadata::default(),
                    h: 0,
                    budget: &budget,
                };
                let mut cell = vec![2];
                cell.extend(builder.build(&entries, depth + 1)?);
                self.writes = budget.into_inner();
                Ok(cell)
            }
        }
    }

    // Treat the root as a normal zero-based page during the edit, so growing
    // or promoting it never shifts a surviving List index.
    fn sequence(&mut self) -> Result<(Metadata, Cells)> {
        require(self.d.layout == Layout::List, "expected List")?;
        let mut cells = self.load(&self.root.clone())?.as_ref().clone();
        let meta = Metadata::parse(&cells[0])?;
        cells[0].clear();
        cells.rotate_left(1);
        Page::root(meta.count, self.d.vc_profile).check(&cells, meta.count, true)?;
        Ok((meta, cells))
    }

    fn list(&mut self, delta: &Delta, changes: Changes<'_>) -> Result<Cells> {
        let (meta, cells) = self.sequence()?;
        self.update_list(meta, cells, delta, changes)
    }

    fn update_list(
        &mut self,
        mut meta: Metadata,
        mut cells: Cells,
        delta: &Delta,
        changes: Changes<'_>,
    ) -> Result<Cells> {
        let old = meta.count;
        meta.payload_cid = delta.payload(meta.payload_cid.as_ref())?;
        let limit = delta.count.unwrap_or(old);
        // A surviving or newly written tail fixes the exact length. A cut
        // through a gap or a tail deletion leaves only an upper bound.
        let mut count = limit.min(old);
        let mut recount = limit < old;
        for &(key, c) in changes {
            let Coordinate::Index(i) = key else {
                return Err("expected List index");
            };
            if c.after.is_some() && i + 1 >= count {
                count = i + 1;
                recount = false;
            } else if c.after.is_none() && i + 1 == count {
                recount = true;
            }
        }
        require(limit <= old || count == limit, "missing extended List tail")?;
        let p = self.d.vc_profile;
        let mut page = Page::root(old, p);
        let target = Page::root(count, p);
        while page.shift < target.shift {
            let mut parent = vec![vec![]; p.slots()];
            parent[0] = self.link(cells, None)?;
            cells = parent;
            page.shift += p.bits();
        }
        self.patch_list(page, &mut cells, old, count, changes)?;
        if recount {
            count = self.length(page, &cells, count)?;
        }
        if count == 0 {
            cells.fill(Vec::new());
        } else {
            while page.shift > height(count, p) * p.bits() {
                page = page.child(0, p);
                cells = self.page(&cells[0], page, count, true)?.as_ref().clone();
            }
        }
        require(cells.last().unwrap().is_empty(), "List root overflow")?;
        cells.rotate_right(1);
        meta.count = count;
        cells[0] = meta.cell();
        Ok(cells)
    }

    fn page(&mut self, cell: &[u8], page: Page, count: u64, tail: bool) -> Result<Arc<Cells>> {
        let r = self.root.child(cell)?;
        let cells = self.load(&r)?;
        page.check(&cells, count, tail)?;
        require(cells.iter().any(|c| !c.is_empty()), "empty List subtree")?;
        Ok(cells)
    }

    fn patch_list(
        &mut self,
        page: Page,
        cells: &mut Cells,
        old: u64,
        count: u64,
        mut changes: Changes<'_>,
    ) -> Result<()> {
        let p = self.d.vc_profile;
        for (i, cell) in cells.iter_mut().enumerate() {
            let start = page.start(i);
            if start >= count as u128 {
                cell.clear();
                continue;
            }
            let end = page.start(i + 1);
            let n = changes.partition_point(
                |&(k, _)| matches!(k, Coordinate::Index(idx) if (idx as u128) < end),
            );
            let (group, rest) = changes.split_at(n);
            changes = rest;
            // A truncation only descends into the partly retained interval.
            let cut = count < old && end > count as u128 && !cell.is_empty();
            if group.is_empty() && !cut {
                continue;
            }
            if page.shift == 0 {
                let [(_, c)] = group else {
                    return Err("invalid List leaf edit");
                };
                let actual = if cell.is_empty() {
                    None
                } else {
                    Some(Cid::from_bytes(&cell[1..])?)
                };
                *cell = c
                    .replacement(actual.as_ref())?
                    .map_or_else(Vec::new, |cid| leaf(Layout::List, &[], &cid));
            } else {
                let pos = page.child(i, p);
                let mut child = if cell.is_empty() {
                    vec![vec![]; p.slots()]
                } else {
                    self.page(cell, pos, old, true)?.as_ref().clone()
                };
                self.patch_list(pos, &mut child, old, count, group)?;
                let prior = if cell.is_empty() {
                    None
                } else {
                    Some(self.root.child(cell)?)
                };
                *cell = self.link(child, prior.as_ref())?;
            }
        }
        require(changes.is_empty(), "change outside List extent")
    }

    fn length(&mut self, page: Page, cells: &Cells, limit: u64) -> Result<u64> {
        let Some(i) = cells.iter().rposition(|c| !c.is_empty()) else {
            return Ok(0);
        };
        if page.shift == 0 {
            return u64::try_from(page.start(i) + 1).map_err(|_| "List overflow");
        }
        let pos = page.child(i, self.d.vc_profile);
        let child = self.page(&cells[i], pos, limit, false)?;
        self.length(pos, &child, limit)
    }
}

// Use u128 for exclusive interval ends, including the IPA root with a 2^64 span.
#[derive(Clone, Copy)]
struct Page {
    offset: u128,
    shift: usize,
}
impl Page {
    fn root(count: u64, p: Profile) -> Self {
        Self {
            offset: 0,
            shift: height(count, p) * p.bits(),
        }
    }
    fn start(self, i: usize) -> u128 {
        self.offset + ((i as u128) << self.shift)
    }
    fn child(self, i: usize, p: Profile) -> Self {
        Self {
            offset: self.start(i),
            shift: self.shift - p.bits(),
        }
    }
    fn check(self, cells: &Cells, count: u64, tail: bool) -> Result<()> {
        let tag = if self.shift == 0 { 3 } else { 2 };
        for (i, c) in cells.iter().enumerate() {
            if !c.is_empty() {
                require(
                    self.start(i) < count as u128 && c[0] == tag,
                    "invalid List page",
                )?;
            } else if tail && self.start(i) < count as u128 && self.start(i + 1) >= count as u128 {
                return Err("empty List tail");
            }
        }
        Ok(())
    }
}
