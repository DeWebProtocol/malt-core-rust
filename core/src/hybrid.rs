//! Negotiated List range projection. Both endpoints enforce their own policy.
use crate::{
    commitment::Cells,
    query::{Budget, Request, MAX_RANGE},
    tree::*,
    wire::{Answer, Reader},
    *,
};
use std::{io::Read, ops::Range, sync::Arc};

pub const MEDIA_TYPE: &str = "application/vnd.malt.hybrid-range.v1";
const HEADER: &[u8] = b"MHR\x01";
#[derive(Clone, Copy, Default)]
pub struct Policy {
    pub can_commit: bool,
    pub max_extra_positions: u64,
    pub commit_at: u64,
    pub whole_list: bool,
    pub reuse_page: bool,
}
/// Opaque, local only. Created after a page is authenticated under a full Root.
#[derive(Clone, Debug)]
pub struct Anchor {
    root: Cid,
    meta: Arc<Metadata>,
    base: u64,
    leaf: NodeRef,
}
impl Anchor {
    pub fn start(&self) -> u64 {
        self.base
    }
}
#[derive(Default, Debug)]
pub struct Verified {
    pub answer: Answer,
    pub anchors: Vec<Anchor>,
    pub committed_pages: usize,
    pub opened_positions: usize,
    pub whole_list: bool,
}

enum Channel<'a> {
    Write {
        execution: &'a Execution,
        src: &'a dyn Lookup,
        out: Vec<u8>,
        remaining: usize,
        budget: Budget,
    },
    Read(Reader<&'a mut dyn Read>),
}
impl Channel<'_> {
    fn reserve(&mut self, n: usize, size: usize) -> Result<()> {
        match self {
            Self::Write { budget, out, .. } => {
                require(out.len() <= MAX_BYTES, "oversized hybrid range")?;
                budget.reserve(n, size)
            }
            Self::Read(r) => r.budget.reserve(n, size),
        }
    }
    fn get(&mut self, r: &NodeRef) -> Result<Option<Arc<Cells>>> {
        match self {
            Self::Write { src, remaining, .. } => {
                let cells = src.get_node(r)?;
                check_cells(r, &cells, remaining)?;
                Ok(Some(cells))
            }
            Self::Read(_) => Ok(None),
        }
    }
    fn tag(&mut self, value: u64) -> Result<u64> {
        match self {
            Self::Write { out, .. } => {
                uint(out, value);
                Ok(value)
            }
            Self::Read(r) => r.number(),
        }
    }
    fn opening(&mut self, r: &NodeRef, cells: Option<&Cells>, i: usize, cell: &[u8]) -> Result<()> {
        let p = r.profile;
        self.reserve(
            1,
            p.proof_size()
                + if cell.first() == Some(&4) {
                    0
                } else {
                    cell.len()
                },
        )?;
        match self {
            Self::Write { execution, out, .. } => {
                let cells = cells.ok_or("missing vector")?;
                require(cells[i] == cell, "inconsistent vector")?;
                out.extend(p.witness(i, cell, &execution.open(p, &r.commitment, cells, i)?)?);
                Ok(())
            }
            Self::Read(reader) => {
                let proof = p.expand(i, cell, &reader.fixed(p.witness_size())?)?;
                p.verify(&r.commitment, i, cell, &proof)
            }
        }
    }
    fn target(&mut self, cell: &[u8]) -> Result<Option<Cid>> {
        match self {
            Self::Write { out, .. } => {
                if cell.is_empty() {
                    out.push(0);
                    Ok(None)
                } else {
                    require(cell[0] == 3, "invalid List cell")?;
                    out.extend(&cell[1..]);
                    Cid::from_bytes(&cell[1..]).map(Some)
                }
            }
            Self::Read(r) => r.cid(true),
        }
    }
}
struct Transfer<'a> {
    io: Channel<'a>,
    root: Cid,
    meta: Arc<Metadata>,
    policy: Policy,
    query: Range<u64>,
    result: Verified,
    extra: u64,
    prefer_last: bool,
    edges: std::collections::HashMap<NodeRef, Arc<Cells>>,
}
#[derive(Clone, Copy)]
struct Page {
    base: u64,
    end: u64,
    h: usize,
    root: bool,
}
impl Page {
    fn children(self, p: Profile, range: Range<u64>) -> impl Iterator<Item = (usize, Page)> {
        let span = 1u128 << (self.h * p.bits());
        let start = ((range.start.max(self.base) - self.base) as u128 / span) as usize;
        let stop = ((range.end.min(self.end) - self.base) as u128).div_ceil(span) as usize;
        (start..stop).map(move |i| {
            let lo = self.base as u128 + span * i as u128;
            (
                i + self.root as usize,
                Page {
                    base: lo as u64,
                    end: (lo + span).min(self.end as u128) as u64,
                    h: self.h.saturating_sub(1),
                    root: false,
                },
            )
        })
    }
}
impl Transfer<'_> {
    fn allow(&mut self, extra: u64) -> Result<()> {
        require(
            self.policy.can_commit && extra <= self.policy.max_extra_positions - self.extra,
            "hybrid disclosure limit",
        )?;
        self.extra += extra;
        Ok(())
    }
    fn target(&mut self, cells: Option<&Cells>, slot: usize, index: u64) -> Result<Vec<u8>> {
        let cid = self.io.target(cells.map_or(&[], |c| c[slot].as_slice()))?;
        require(
            cid.is_some() || index + 1 != self.meta.count,
            "missing List tail",
        )?;
        let cell = cid
            .as_ref()
            .map_or_else(Vec::new, |c| leaf(Layout::List, &[], c));
        if self.query.contains(&index) {
            self.result.answer.segments.push(cid)
        }
        Ok(cell)
    }
    fn whole(&mut self, p: Profile, cells: Option<&Cells>, page: Page) -> Result<Vec<u8>> {
        self.io.reserve(1, p.slots() * 24)?;
        let mut vector = vec![vec![]; p.slots()];
        if page.root {
            vector[0] = self.meta.cell()
        }
        for (i, child) in page.children(p, page.base..page.end) {
            if page.h == 0 {
                let cell = self.target(cells, i, child.base)?;
                self.io.reserve(0, cell.len())?;
                vector[i] = cell
            } else {
                let mut next = None;
                if let Some(data) = cells.filter(|data| !data[i].is_empty()) {
                    require(data[i][0] == 2, "expected child vector")?;
                    next = self.io.get(&NodeRef {
                        layout: Layout::List,
                        profile: p,
                        commitment: data[i][1..].to_vec(),
                    })?;
                }
                let c = self.whole(p, next.as_deref(), child)?;
                if !c.is_empty() {
                    vector[i] = vec![2];
                    vector[i].extend(c)
                }
            }
        }
        if !page.root && vector.iter().all(Vec::is_empty) {
            return Ok(vec![]);
        }
        if page.h == 0 {
            self.result.committed_pages += 1
        }
        match &self.io {
            Channel::Write { execution, .. } => execution.commit(p, &vector),
            Channel::Read(_) => p.commit(&vector),
        }
    }
    fn benefit(&self, p: Profile, page: Page, v: &Cells) -> (u64, i64) {
        let n = page.end.min(self.query.end) - page.base.max(self.query.start);
        let priority = if self.policy.commit_at > 0 && n >= self.policy.commit_at {
            n
        } else {
            0
        };
        let extra: usize = page
            .children(p, page.base..page.end)
            .filter(|(_, child)| !self.query.contains(&child.base))
            .map(|(i, _)| v[i].len().saturating_sub(1).max(1))
            .sum();
        (
            priority,
            (n as usize * p.witness_size()) as i64 - extra as i64,
        )
    }
    fn edge(
        &mut self,
        mut r: NodeRef,
        mut v: Arc<Cells>,
        mut page: Page,
        pos: u64,
    ) -> Result<(u64, i64)> {
        while page.h > 0 {
            let (i, child) = page
                .children(r.profile, pos..pos + 1)
                .next()
                .ok_or("invalid edge")?;
            if v[i].is_empty() {
                return Ok((0, -1));
            }
            r = r.child(&v[i])?;
            v = if let Some(data) = self.edges.get(&r) {
                data.clone()
            } else {
                let data = self.io.get(&r)?.ok_or("missing edge vector")?;
                self.edges.insert(r.clone(), data.clone());
                data
            };
            page = child;
        }
        Ok(self.benefit(r.profile, page, &v))
    }
    // When only one partial page fits, reserve the extra positions for the
    // larger saving, using the requested commit threshold as the first key.
    fn plan_edges(&mut self, r: &NodeRef, data: &Arc<Cells>, page: Page) -> Result<()> {
        let width = r.profile.slots() as u64;
        let left = self.query.start % width;
        let right = ((width - self.query.end % width) % width).min(page.end - self.query.end);
        let limit = self.policy.max_extra_positions;
        if self.query.start / width != (self.query.end - 1) / width
            && left <= limit
            && right <= limit
            && left + right > limit
        {
            let first = self.edge(r.clone(), data.clone(), page, self.query.start)?;
            let last = self.edge(r.clone(), data.clone(), page, self.query.end - 1)?;
            self.prefer_last = last > first;
        }
        Ok(())
    }
    fn walk(&mut self, r: NodeRef, cells: Option<Arc<Cells>>, page: Page) -> Result<()> {
        let p = r.profile;
        if page.h == 0 {
            let first = self.query.start.max(page.base);
            let stop = self.query.end.min(page.end);
            let n = stop - first;
            let extra = page.end - page.base - n;
            let use_vector = self.policy.can_commit
                && extra <= self.policy.max_extra_positions - self.extra
                && !(first > page.base && self.prefer_last)
                && cells
                    .as_ref()
                    .is_some_and(|v| self.benefit(p, page, v) >= (0, 0));
            match self.io.tag(use_vector as u64)? {
                0 => {
                    for (i, pos) in page.children(p, self.query.clone()) {
                        let cell = self.target(cells.as_deref(), i, pos.base)?;
                        self.io.opening(&r, cells.as_deref(), i, &cell)?;
                        self.result.opened_positions += 1
                    }
                }
                1 => {
                    self.allow(extra)?;
                    let got = self.whole(p, cells.as_deref(), page)?;
                    require(got == r.commitment, "leaf commitment mismatch")?
                }
                _ => return Err("unknown leaf mode"),
            }
            self.result.anchors.push(Anchor {
                root: self.root.clone(),
                meta: self.meta.clone(),
                base: page.base,
                leaf: r,
            });
            return Ok(());
        }
        for (i, child) in page.children(p, self.query.clone()) {
            let mut c = cells.as_ref().map(|v| v[i].clone()).unwrap_or_default();
            match self.io.tag((!c.is_empty()) as u64)? {
                0 => require(child.end != self.meta.count, "missing List tail")?,
                1 => match &mut self.io {
                    Channel::Write { out, .. } => out.extend(r.child(&c)?.commitment),
                    Channel::Read(reader) => {
                        c.push(2);
                        c.extend(reader.fixed(p.width())?)
                    }
                },
                _ => return Err("unknown child mode"),
            }
            self.io.opening(&r, cells.as_deref(), i, &c)?;
            if c.is_empty() {
                let len = child.end.min(self.query.end) - child.base.max(self.query.start);
                let v = &mut self.result.answer.segments;
                v.resize(v.len() + len as usize, None);
            } else {
                let next = r.child(&c)?;
                let data = match self.edges.get(&next) {
                    Some(v) => Some(v.clone()),
                    None => self.io.get(&next)?,
                };
                self.walk(next, data, child)?
            }
        }
        Ok(())
    }
}
fn transfer<'a>(
    mut io: Channel<'a>,
    q: &Request,
    root: Cid,
    policy: Policy,
    anchor: Option<&Anchor>,
) -> Result<(Channel<'a>, Verified)> {
    let (d, mut r) = root.checked()?;
    let p = d.vc_profile;
    require(
        d.layout == Layout::List && !(policy.reuse_page && policy.whole_list),
        "invalid hybrid policy or root",
    )?;
    let mut cells = io.get(&r)?;
    let mut meta = if let Some(data) = &cells {
        Metadata::parse(&data[0])?
    } else {
        Metadata::default()
    };
    let all = policy.whole_list
        || policy.can_commit
            && q.start == Some(0)
            && q.end.unwrap_or(meta.count) == meta.count
            && meta.count > 0;
    let mode = io.tag(if policy.reuse_page { 2 } else { all as u64 })?;
    require(
        mode <= 2 && (mode == 2) == policy.reuse_page && (!policy.whole_list || mode == 1),
        "unnegotiated hybrid mode",
    )?;
    if mode == 2 {
        if cells.is_none() {
            let a = anchor.ok_or("missing page anchor")?;
            require(a.root == root, "unrelated anchor")?;
            meta = (*a.meta).clone();
        }
    } else {
        let raw = match &mut io {
            Channel::Write { out, budget, .. } => {
                let raw = meta.cell();
                budget.reserve(0, raw.len())?;
                wire::blob(out, &raw);
                raw
            }
            Channel::Read(reader) => reader.blob()?,
        };
        if mode == 0 {
            io.opening(&r, cells.as_deref(), 0, &raw)?
        }
        meta = Metadata::parse(&raw)?;
    }
    let range = q.bounds(meta.count)?;
    let n = range.end - range.start;
    io.reserve(0, 24 * n as usize)?;
    let mut page = Page {
        base: 0,
        end: meta.count,
        h: height(meta.count, p),
        root: true,
    };
    let mut t = Transfer {
        io,
        root: root.clone(),
        meta: Arc::new(meta),
        policy,
        query: range.clone(),
        extra: 0,
        prefer_last: false,
        edges: Default::default(),
        result: Verified::default(),
    };
    if mode == 1 {
        require(
            page.end <= MAX_RANGE && (n == page.end || policy.whole_list),
            "whole List exceeds policy",
        )?;
        t.allow(page.end - n)?;
        require(
            t.whole(p, cells.as_deref(), page)? == r.commitment,
            "whole List mismatch",
        )?;
        t.result.whole_list = true
    } else {
        if mode == 2 {
            require(n > 0, "empty anchored range")?;
            while page.h > 0 {
                let (i, child) = page
                    .children(p, range.clone())
                    .next()
                    .ok_or("invalid anchored range")?;
                if let Some(data) = cells {
                    r = r.child(&data[i])?;
                    cells = t.io.get(&r)?
                }
                page = child;
            }
            require(range.end <= page.end, "anchored range crosses pages")?;
            if cells.is_none() {
                let a = anchor.ok_or("missing anchor")?;
                require(a.base == page.base, "wrong anchor position")?;
                r = a.leaf.clone()
            }
        }
        if n > 0 {
            if mode == 0 && policy.can_commit && page.h > 0 {
                if let Some(data) = &cells {
                    t.plan_edges(&r, data, page)?
                }
            }
            t.walk(r, cells, page)?
        }
    }
    require(
        t.result.answer.segments.len() == n as usize,
        "incomplete range",
    )?;
    t.result.answer.resolved = Some(root);
    t.result.answer.metadata = Some((*t.meta).clone());
    Ok((t.io, t.result))
}
pub fn prove(q: &Request, src: &dyn Lookup, policy: Policy) -> Result<Vec<u8>> {
    Execution::default().prove_hybrid(q, src, policy)
}
impl Execution {
    pub fn prove_hybrid(&self, q: &Request, src: &dyn Lookup, policy: Policy) -> Result<Vec<u8>> {
        q.validate()?;
        require(q.start.is_some(), "range required")?;
        let path = Request {
            operation: "resolve".into(),
            start: None,
            end: None,
            ..q.clone()
        };
        let prefix = self.execute(&path, src)?;
        let mut out = HEADER.to_vec();
        out.extend(wire::encode(&path, &prefix)?);
        require(out.len() <= MAX_BYTES, "oversized hybrid path")?;
        if prefix.absent_step.is_some() {
            return Ok(out);
        }
        let mut budget = Budget::default();
        for b in &prefix.traversal.results {
            budget.charge(b)?
        }
        let io = Channel::Write {
            execution: self,
            src,
            out,
            remaining: MAX_BYTES,
            budget,
        };
        let (Channel::Write { out, .. }, _) =
            transfer(io, q, prefix.resolved.parse()?, policy, None)?
        else {
            unreachable!()
        };
        require(out.len() <= MAX_BYTES, "oversized hybrid proof")?;
        Ok(out)
    }
}
pub fn verify(
    q: &Request,
    mut source: impl Read,
    policy: Policy,
    anchor: Option<&Anchor>,
) -> Result<Verified> {
    require(q.start.is_some(), "range required")?;
    let mut reader = Reader::new(&mut source as &mut dyn Read);
    require(reader.fixed(4)? == HEADER, "invalid hybrid header")?;
    let (_, answer) = reader.path(q, true)?;
    let Some(root) = answer.resolved else {
        reader.finish()?;
        return Ok(Verified {
            answer,
            ..Default::default()
        });
    };
    let (Channel::Read(reader), result) = transfer(Channel::Read(reader), q, root, policy, anchor)?
    else {
        unreachable!()
    };
    reader.finish()?;
    Ok(result)
}
