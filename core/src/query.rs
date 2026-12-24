//! Caller-selected requests and authentication paths.
use crate::{
    json::{binary, nullable_vec, optional_decimal, some, Bytes},
    tree::*,
    *,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
pub const PATH_PROFILE: &str = "malt.authentication/5";
pub const BINDING_FORMAT: &str = "malt.binding/1";
pub const MAX_RANGE: u64 = 65536;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub profile: String,
    pub root: String,
    #[serde(default, deserialize_with = "nullable_vec")]
    pub steps: Vec<Bytes>,
    pub operation: String,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub label: Option<Bytes>,
    #[serde(
        default,
        with = "optional_decimal",
        skip_serializing_if = "Option::is_none"
    )]
    pub start: Option<u64>,
    #[serde(
        default,
        with = "optional_decimal",
        skip_serializing_if = "Option::is_none"
    )]
    pub end: Option<u64>,
}
impl Request {
    pub fn resolve(root: &Cid) -> Self {
        Self {
            profile: PATH_PROFILE.into(),
            root: root.to_string(),
            steps: vec![],
            operation: "resolve".into(),
            label: None,
            start: None,
            end: None,
        }
    }
    pub fn binding(root: &Cid, label: impl Into<Vec<u8>>) -> Self {
        Self {
            operation: "binding".into(),
            label: Some(Bytes(label.into())),
            ..Self::resolve(root)
        }
    }
    pub fn range(root: &Cid, start: u64, end: Option<u64>) -> Self {
        Self {
            operation: "range".into(),
            start: Some(start),
            end,
            ..Self::resolve(root)
        }
    }
    pub fn validate(&self) -> Result<Cid> {
        require(
            self.profile == PATH_PROFILE
                && self.steps.len() <= 256
                && self.steps.iter().all(|s| !s.0.is_empty()),
            "invalid path",
        )?;
        let root: Cid = self.root.parse()?;
        root.checked()?;
        match (self.operation.as_str(), &self.label, self.start, self.end) {
            ("resolve", None, None, None) => (),
            ("binding", Some(v), None, None) if !v.0.is_empty() => (),
            ("range", None, Some(s), end) if end.is_none_or(|e| e >= s && e - s <= MAX_RANGE) => (),
            _ => return Err("invalid operation"),
        }
        Ok(root)
    }
    pub(crate) fn bounds(&self, count: u64) -> Result<std::ops::Range<u64>> {
        let s = self.start.ok_or("range start required")?;
        let e = self.end.unwrap_or(count);
        require(
            s <= e && e <= count && e - s <= MAX_RANGE,
            "invalid range bounds",
        )?;
        Ok(s..e)
    }
}
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    #[serde(default, with = "binary", skip_serializing_if = "Vec::is_empty")]
    pub cell: Vec<u8>,
    #[serde(default, with = "binary", skip_serializing_if = "Vec::is_empty")]
    pub proof: Vec<u8>,
    #[serde(default, with = "binary", skip_serializing_if = "Vec::is_empty")]
    pub metadata: Vec<u8>,
    #[serde(default, with = "binary", skip_serializing_if = "Vec::is_empty")]
    pub metadata_proof: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub format: String,
    pub nodes: Vec<Opening>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub present: bool,
    pub target: Option<Cid>,
    pub proof: Proof,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeResult {
    pub metadata: Metadata,
    pub metadata_evidence: Binding,
    pub segments: Vec<Binding>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traversal {
    pub results: Vec<Binding>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    #[serde(
        default,
        with = "optional_decimal",
        skip_serializing_if = "Option::is_none"
    )]
    pub absent_step: Option<u64>,
    pub profile: String,
    pub resolved: String,
    pub traversal: Traversal,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding: Option<Binding>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub range: Option<RangeResult>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub request: Request,
    pub result: Response,
}

#[derive(Default)]
pub(crate) struct Budget {
    nodes: usize,
    bytes: usize,
}
impl Budget {
    pub(crate) fn reserve(&mut self, n: usize, size: usize) -> Result<()> {
        require(
            n <= 131073 - self.nodes
                && size <= MAX_BYTES - self.bytes
                && n * 128 <= MAX_BYTES - self.bytes - size,
            "expanded proof limit",
        )?;
        self.nodes += n;
        self.bytes += size + n * 128;
        Ok(())
    }
    pub(crate) fn charge(&mut self, b: &Binding) -> Result<()> {
        self.reserve(b.proof.nodes.len(), 128)?;
        for o in &b.proof.nodes {
            self.reserve(
                0,
                o.cell.len() + o.proof.len() + o.metadata.len() + o.metadata_proof.len(),
            )?
        }
        Ok(())
    }
}
/// Shared routing checks for generation and verification. A foreign leaf
/// proves absence only if the complete visited prefix matches.
pub(crate) fn terminal(
    d: Descriptor,
    label: &[u8],
    key: Coordinate,
    depth: usize,
    h: usize,
    count: u64,
    cell: &[u8],
) -> Result<Option<Cid>> {
    let p = d.vc_profile;
    if cell.is_empty() {
        if let Coordinate::Index(i) = key {
            let shift = (h - depth) * p.bits();
            require(
                (i as u128 >> shift) != ((count - 1) as u128 >> shift),
                "empty List tail",
            )?;
        }
        return Ok(None);
    }
    match key {
        Coordinate::Key(_) => {
            let (other, target) = parse_map(cell)?;
            let coord = d.coordinate(other)?;
            for k in 0..=depth {
                require(
                    slot(coord, p, k, h)? == slot(key, p, k, h)?,
                    "incorrect Map prefix",
                )?
            }
            require(coord != key || label == other, "coordinate collision")?;
            Ok((label == other).then_some(target))
        }
        Coordinate::Index(_) => {
            require(depth == h && cell[0] == 3, "invalid List terminal")?;
            Ok(Some(Cid::from_bytes(&cell[1..])?))
        }
    }
}
pub(crate) fn list_context(d: Descriptor, metadata: &[u8]) -> Result<(u64, usize)> {
    if d.layout == Layout::List {
        let count = Metadata::parse(metadata)?.count;
        Ok((count, height(count, d.vc_profile)))
    } else {
        Ok((0, 0))
    }
}

type Slot = (NodeRef, usize);
struct Job {
    slot: Slot,
    depth: usize,
    metadata: bool,
}
impl Job {
    fn assign(self, binding: &mut Binding, bytes: Vec<u8>) {
        let node = &mut binding.proof.nodes[self.depth];
        if self.metadata {
            node.metadata_proof = bytes;
        } else {
            node.proof = bytes;
        }
    }
}

struct Work<'a> {
    execution: &'a Execution,
    bytes: usize,
    prepared: HashMap<NodeRef, commitment::Prepared>,
    proofs: HashMap<Slot, Vec<u8>>,
}
impl<'a> Work<'a> {
    fn new(execution: &'a Execution) -> Self {
        Self {
            execution,
            bytes: 0,
            prepared: HashMap::new(),
            proofs: HashMap::new(),
        }
    }
    fn load(&mut self, src: &dyn Lookup, r: &NodeRef) -> Result<Arc<commitment::Cells>> {
        if let Some(prepared) = self.prepared.get(r) {
            return Ok(prepared.cells.clone());
        }
        let cells = src.get_node(r)?;
        let mut left = MAX_BYTES - self.bytes;
        check_cells(r, &cells, &mut left)?;
        self.bytes = MAX_BYTES - left;
        self.prepared.insert(
            r.clone(),
            self.execution
                .prepare(r.profile, &r.commitment, cells.clone())?,
        );
        Ok(cells)
    }
    fn plan(&mut self, root: &Cid, label: &[u8], src: &dyn Lookup) -> Result<(Binding, Vec<Job>)> {
        let (d, mut r) = root.checked()?;
        let key = d.coordinate(label)?;
        let p = d.vc_profile;
        let mut proof = Proof {
            format: BINDING_FORMAT.into(),
            nodes: vec![],
        };
        let (mut count, mut h) = (0, 0);
        // Lookups stay on the caller thread. Only immutable prepared vectors
        // are shared across independent openings along this path.
        let mut jobs = Vec::new();
        let target = loop {
            let depth = proof.nodes.len();
            let cells = self.load(src, &r)?;
            let mut o = Opening::default();
            if depth == 0 && d.layout == Layout::List {
                o.metadata = cells[0].clone();
                (count, h) = list_context(d, &o.metadata)?;
                jobs.push(Job {
                    slot: (r.clone(), 0),
                    depth,
                    metadata: true,
                });
                if matches!(key,Coordinate::Index(i) if i>=count) {
                    proof.nodes.push(o);
                    break None;
                }
            }
            let i = slot(key, p, depth, h)?;
            let c = &cells[i];
            o.cell = c.clone();
            jobs.push(Job {
                slot: (r.clone(), i),
                depth,
                metadata: false,
            });
            proof.nodes.push(o);
            if c.first() == Some(&2) {
                r = r.child(c)?;
                continue;
            }
            break terminal(d, label, key, depth, h, count, c)?;
        };
        Ok((
            Binding {
                present: target.is_some(),
                target,
                proof,
            },
            jobs,
        ))
    }

    // Route bounded groups on the caller thread, including every lookup.
    // Only immutable prepared vectors enter Rayon. Charge each occurrence
    // before scheduling, including duplicates and cached metadata.
    fn batch(
        &mut self,
        root: &Cid,
        labels: impl Iterator<Item = impl AsRef<[u8]>>,
        src: &dyn Lookup,
        budget: &mut Budget,
    ) -> Result<Vec<Binding>> {
        let mut labels = labels.peekable();
        let mut bindings = Vec::new();
        while labels.peek().is_some() {
            let mut pending = Vec::new();
            let mut unique = Vec::new();

            for label in labels.by_ref().take(32) {
                let (binding, jobs) = self.plan(root, label.as_ref(), src)?;
                budget.charge(&binding)?;
                for job in jobs {
                    budget.reserve(0, job.slot.0.profile.proof_size())?;
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        self.proofs.entry(job.slot.clone())
                    {
                        e.insert(Vec::new());
                        unique.push(job.slot.clone());
                    }
                    pending.push((bindings.len(), job));
                }
                bindings.push(binding);
            }
            let concurrent = parallel::workers().min(unique.len());
            let opened = parallel::map(unique.len(), |j| {
                let (node, i) = &unique[j];
                self.prepared[node].open_concurrent(*i, concurrent)
            });
            for (slot, proof) in unique.into_iter().zip(opened) {
                self.proofs.insert(slot, proof?);
            }
            for (at, job) in pending {
                let bytes = self.proofs[&job.slot].clone();
                job.assign(&mut bindings[at], bytes);
            }
        }
        Ok(bindings)
    }
}
pub fn prove(root: &Cid, label: &[u8], src: &dyn Lookup) -> Result<Binding> {
    Execution::default().prove(root, label, src)
}

/// Prove an ordered batch of labels against one root and storage snapshot.
/// Results include duplicates and absences. Each binding can be verified
/// independently. Prepared nodes and openings are dropped after this call.
///
/// The batch shares the materialization and expanded proof limits used by
/// range queries. Invalid labels or unavailable nodes fail the whole batch.
pub fn prove_many(
    root: &Cid,
    labels: &[impl AsRef<[u8]>],
    src: &dyn Lookup,
) -> Result<Vec<Binding>> {
    Execution::default().prove_many(root, labels, src)
}

/// Verify the ordered output of prove_many. Every label is routed and
/// checked independently, even when the authenticated path is shared.
pub fn verify_many(root: &Cid, labels: &[impl AsRef<[u8]>], bindings: &[Binding]) -> Result<()> {
    require(
        !labels.is_empty() && labels.len() == bindings.len() && labels.len() <= MAX_RANGE as usize,
        "invalid binding count",
    )?;
    let verified = Verified::default();
    let mut budget = Budget::default();
    for (label, b) in labels.iter().zip(bindings) {
        budget.charge(b)?;
        b.check_cached(root, label.as_ref(), None, true, Some(&verified))?;
    }
    Ok(())
}

// Keep only exact, successfully verified openings, local to one batch.
// Limit both count and cell size so streaming verification stays bounded.
type Evidence = HashMap<(NodeRef, usize), (Vec<u8>, Vec<u8>)>;
#[derive(Default)]
pub(crate) struct Verified(std::sync::Mutex<Evidence>);
impl Verified {
    fn verify(&self, node: &NodeRef, i: usize, cell: &[u8], proof: &[u8]) -> Result<()> {
        if cell.len() > 1024 {
            return node.profile.verify(&node.commitment, i, cell, proof);
        }
        let key = (node.clone(), i);
        if self
            .0
            .lock()
            .unwrap()
            .get(&key)
            .is_some_and(|(c, p)| c == cell && p == proof)
        {
            return Ok(());
        }
        // Do not hold a lock while running the parallel backend.
        node.profile.verify(&node.commitment, i, cell, proof)?;
        let mut cache = self.0.lock().unwrap();
        if cache.len() >= 256 {
            cache.clear();
        }
        cache.insert(key, (cell.to_vec(), proof.to_vec()));
        Ok(())
    }
}

impl Binding {
    pub fn verify(&self, root: &Cid, label: &[u8]) -> Result<()> {
        self.check(root, label, None, true)
    }
    pub(crate) fn check(
        &self,
        root: &Cid,
        label: &[u8],
        shared: Option<&Opening>,
        authenticate: bool,
    ) -> Result<()> {
        self.check_cached(root, label, shared, authenticate, None)
    }
    pub(crate) fn check_cached(
        &self,
        root: &Cid,
        label: &[u8],
        shared: Option<&Opening>,
        authenticate: bool,
        verified: Option<&Verified>,
    ) -> Result<()> {
        let (d, mut r) = root.checked()?;
        let key = d.coordinate(label)?;
        let p = d.vc_profile;
        let nodes = &self.proof.nodes;
        require(
            self.present == self.target.is_some()
                && self.proof.format == BINDING_FORMAT
                && !nodes.is_empty()
                && nodes.len() <= 256,
            "invalid binding shape",
        )?;
        let (count, h) = list_context(d, &nodes[0].metadata)?;
        let mut checks = Vec::new();
        for (depth, o) in nodes.iter().enumerate() {
            let last = depth + 1 == nodes.len();
            if d.layout == Layout::List && depth == 0 {
                let same = shared.is_some_and(|s| {
                    s.metadata == o.metadata && s.metadata_proof == o.metadata_proof
                });
                if authenticate && !same {
                    checks.push((r.clone(), 0, &o.metadata, &o.metadata_proof));
                }
                if matches!(key,Coordinate::Index(i) if i>=count) {
                    require(
                        last && !self.present && o.cell.is_empty() && o.proof.is_empty(),
                        "invalid bounds proof",
                    )?;
                    break;
                }
            } else {
                require(
                    o.metadata.is_empty() && o.metadata_proof.is_empty(),
                    "unexpected metadata",
                )?
            }
            let i = slot(key, p, depth, h)?;
            if authenticate {
                checks.push((r.clone(), i, &o.cell, &o.proof));
            }
            if last {
                require(
                    terminal(d, label, key, depth, h, count, &o.cell)? == self.target,
                    "incorrect binding target",
                )?;
                break;
            }
            r = r.child(&o.cell)?;
        }
        // Both terminal and out-of-bounds paths must authenticate every
        // collected opening, including the List length.
        parallel::check(checks.len(), |j| {
            let (root, i, cell, proof) = &checks[j];
            match verified {
                Some(cache) => cache.verify(root, *i, cell, proof),
                None => p.verify(&root.commitment, *i, cell, proof),
            }
        })
    }
    pub fn metadata(&self) -> Result<Metadata> {
        Metadata::parse(&self.proof.nodes.first().ok_or("missing metadata")?.metadata)
    }
}
pub fn execute(q: &Request, src: &dyn Lookup) -> Result<Response> {
    Execution::default().execute(q, src)
}
pub fn execute_with_roots<'a>(
    q: &Request,
    lookup: impl Fn(&Cid) -> Result<&'a dyn Lookup>,
) -> Result<Response> {
    Execution::default().execute_with_roots(q, lookup)
}
pub fn verify(q: &Request, r: &Response) -> Result<()> {
    check(q, r, true)
}
pub(crate) fn check(q: &Request, r: &Response, auth: bool) -> Result<()> {
    let mut current = q.validate()?;
    let mut budget = Budget::default();
    require(
        r.profile == q.profile && r.traversal.results.len() <= q.steps.len(),
        "wrong response profile or steps",
    )?;
    for (at, (b, label)) in r.traversal.results.iter().zip(&q.steps).enumerate() {
        budget.charge(b)?;
        b.check(&current, &label.0, None, auth)?;
        if let Some(next) = &b.target {
            current = next.clone()
        } else {
            return require(
                r.absent_step == Some(at as u64)
                    && at + 1 == r.traversal.results.len()
                    && r.resolved.is_empty()
                    && r.binding.is_none()
                    && r.range.is_none(),
                "invalid absent traversal",
            );
        }
    }
    require(
        r.traversal.results.len() == q.steps.len()
            && r.absent_step.is_none()
            && r.resolved.parse::<Cid>()? == current,
        "wrong resolved target",
    )?;
    match (&q.label, q.start, &r.binding, &r.range) {
        (None, None, None, None) => Ok(()),
        (Some(label), None, Some(b), None) => {
            budget.charge(b)?;
            b.check(&current, &label.0, None, auth)
        }
        (None, Some(_), None, Some(range)) => {
            require(
                current.checked()?.0.layout == Layout::List,
                "range requires List",
            )?;
            let b = &range.metadata_evidence;
            budget.charge(b)?;
            b.check(&current, &u64::MAX.to_be_bytes(), None, auth)?;
            require(b.metadata()? == range.metadata, "wrong range metadata")?;
            let bounds = q.bounds(range.metadata.count)?;
            require(
                bounds.clone().count() == range.segments.len(),
                "wrong segment count",
            )?;
            let verified = Verified::default();
            for (i, item) in bounds.zip(&range.segments) {
                budget.charge(item)?;
                item.check_cached(
                    &current,
                    &i.to_be_bytes(),
                    Some(&b.proof.nodes[0]),
                    auth,
                    Some(&verified),
                )?
            }
            Ok(())
        }
        _ => Err("wrong result shape"),
    }
}

/// Obtain and verify extent and payload using the permanently out-of-range selector.
pub fn read_metadata(root: &Cid, src: &dyn Lookup) -> Result<(Metadata, Binding)> {
    Execution::default().read_metadata(root, src)
}

/// Verifies individual segments under one previously authenticated List count.
/// The caller still checks ordering and coverage of the requested range.
pub struct RangeVerifier<'a> {
    root: &'a Cid,
    meta: Metadata,
    shared: &'a Opening,
    verified: Verified,
}
impl<'a> RangeVerifier<'a> {
    pub fn new(root: &'a Cid, evidence: &'a Binding) -> Result<Self> {
        require(root.checked()?.0.layout == Layout::List, "expected List")?;
        evidence.verify(root, &u64::MAX.to_be_bytes())?;
        Ok(Self {
            root,
            meta: evidence.metadata()?,
            shared: &evidence.proof.nodes[0],
            verified: Verified::default(),
        })
    }
    pub fn metadata(&self) -> &Metadata {
        &self.meta
    }
    pub fn segment(&self, i: u64, b: &Binding) -> Result<()> {
        require(i < self.meta.count, "index outside authenticated extent")?;
        b.check_cached(
            self.root,
            &i.to_be_bytes(),
            Some(self.shared),
            true,
            Some(&self.verified),
        )
    }
}

impl Execution {
    pub fn prove(&self, root: &Cid, label: &[u8], src: &dyn Lookup) -> Result<Binding> {
        let mut work = Work::new(self);
        let (mut binding, jobs) = work.plan(root, label, src)?;
        let paired = jobs.len() >= 2 && jobs[0].metadata && jobs[1].depth == 0;
        let opened = parallel::map(jobs.len(), |j| {
            let (node, i) = &jobs[j].slot;
            work.prepared[node].open_concurrent(*i, if paired && j < 2 { 2 } else { 1 })
        });
        for (job, bytes) in jobs.into_iter().zip(opened) {
            job.assign(&mut binding, bytes?);
        }
        Ok(binding)
    }
    pub fn prove_many(
        &self,
        root: &Cid,
        labels: &[impl AsRef<[u8]>],
        src: &dyn Lookup,
    ) -> Result<Vec<Binding>> {
        require(
            !labels.is_empty() && labels.len() <= MAX_RANGE as usize,
            "invalid binding count",
        )?;
        Work::new(self).batch(root, labels.iter(), src, &mut Budget::default())
    }
    pub fn execute(&self, q: &Request, src: &dyn Lookup) -> Result<Response> {
        self.execute_with_roots(q, |_| Ok(src))
    }
    pub fn execute_with_roots<'a>(
        &self,
        q: &Request,
        lookup: impl Fn(&Cid) -> Result<&'a dyn Lookup>,
    ) -> Result<Response> {
        let mut current = q.validate()?;
        let mut out = Response {
            profile: q.profile.clone(),
            ..Default::default()
        };
        let mut budget = Budget::default();
        for (at, label) in q.steps.iter().enumerate() {
            let b = self.prove(&current, &label.0, lookup(&current)?)?;
            budget.charge(&b)?;
            let target = b.target.clone();
            out.traversal.results.push(b);
            if let Some(cid) = target {
                current = cid
            } else {
                out.absent_step = Some(at as u64);
                return Ok(out);
            }
        }
        out.resolved = current.to_string();
        if let Some(label) = &q.label {
            let b = self.prove(&current, &label.0, lookup(&current)?)?;
            budget.charge(&b)?;
            out.binding = Some(b)
        }
        if q.start.is_some() {
            require(
                current.checked()?.0.layout == Layout::List,
                "range requires List",
            )?;
            let src = lookup(&current)?;
            let mut work = Work::new(self);
            let b = work
                .batch(
                    &current,
                    std::iter::once(u64::MAX.to_be_bytes()),
                    src,
                    &mut budget,
                )?
                .pop()
                .ok_or("missing List metadata")?;
            let meta = b.metadata()?;
            let segments = work.batch(
                &current,
                q.bounds(meta.count)?.map(u64::to_be_bytes),
                src,
                &mut budget,
            )?;
            out.range = Some(RangeResult {
                metadata: meta,
                metadata_evidence: b,
                segments,
            })
        }
        Ok(out)
    }
    pub fn read_metadata(&self, root: &Cid, src: &dyn Lookup) -> Result<(Metadata, Binding)> {
        let label = u64::MAX.to_be_bytes();
        require(root.checked()?.0.layout == Layout::List, "expected List")?;
        let b = self.prove(root, &label, src)?;
        b.verify(root, &label)?;
        Ok((b.metadata()?, b))
    }
}
