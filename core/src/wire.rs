//! ProofList v1. Decoding is structural. Only verification authenticates claims.
use crate::{query::*, tree::*, *};
use std::io::Read;
pub const MEDIA_TYPE: &str = "application/vnd.malt.prooflist.v1";
pub(crate) fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    uint(out, bytes.len() as u64);
    out.extend(bytes)
}
fn put(
    out: &mut Vec<u8>,
    root: &Cid,
    label: &[u8],
    b: &Binding,
    shared: Option<&Opening>,
    include_target: bool,
) -> Result<()> {
    let d = root.checked()?.0;
    let p = d.vc_profile;
    let coord = d.coordinate(label)?;
    if let Some(target) = b.target.as_ref().filter(|_| include_target) {
        out.extend(target.bytes())
    }
    uint(out, b.proof.nodes.len() as u64);
    let (count, h) = list_context(d, &b.proof.nodes[0].metadata)?;
    for (depth, o) in b.proof.nodes.iter().enumerate() {
        if depth == 0 && d.layout == Layout::List {
            if let Some(s) = shared {
                require(
                    o.metadata == s.metadata && o.metadata_proof == s.metadata_proof,
                    "inconsistent shared metadata",
                )?
            } else {
                blob(out, &o.metadata);
                out.extend(p.witness(0, &o.metadata, &o.metadata_proof)?)
            }
            if matches!(coord,Coordinate::Index(i) if i>=count) {
                break;
            }
        }
        if depth + 1 < b.proof.nodes.len() {
            out.extend(&o.cell[1..])
        } else if !b.present && d.layout == Layout::Map {
            blob(out, &o.cell)
        }
        out.extend(p.witness(slot(coord, p, depth, h)?, &o.cell, &o.proof)?)
    }
    require(out.len() <= MAX_BYTES, "oversized ProofList")
}
pub fn encode_binding(root: &Cid, label: &[u8], b: &Binding) -> Result<Vec<u8>> {
    b.check(root, label, None, false)?;
    let mut out = vec![];
    put(&mut out, root, label, b, None, false)?;
    Ok(out)
}
pub fn encode(q: &Request, r: &Response) -> Result<Vec<u8>> {
    query::check(q, r, false)?;
    let mut root = q.validate()?;
    let mut out = vec![r.absent_step.is_some() as u8];
    if let Some(at) = r.absent_step {
        uint(&mut out, at)
    }
    for (label, b) in q.steps.iter().zip(&r.traversal.results) {
        put(&mut out, &root, &label.0, b, None, true)?;
        if let Some(next) = &b.target {
            root = next.clone()
        } else {
            return Ok(out);
        }
    }
    if let Some(b) = &r.binding {
        out.push(b.present as u8);
        put(&mut out, &root, &q.label.as_ref().unwrap().0, b, None, true)?
    }
    if let Some(range) = &r.range {
        let m = &range.metadata_evidence;
        put(&mut out, &root, &u64::MAX.to_be_bytes(), m, None, true)?;
        for (i, b) in q.bounds(range.metadata.count)?.zip(&range.segments) {
            out.push(b.present as u8);
            put(
                &mut out,
                &root,
                &i.to_be_bytes(),
                b,
                Some(&m.proof.nodes[0]),
                true,
            )?
        }
    }
    Ok(out)
}

pub(crate) struct Reader<R> {
    src: R,
    left: usize,
    pub(crate) budget: Budget,
    verified: Verified,
}
impl<R: Read> Reader<R> {
    pub(crate) fn new(src: R) -> Self {
        Self {
            src,
            left: MAX_BYTES,
            budget: Budget::default(),
            verified: Verified::default(),
        }
    }
    pub(crate) fn finish(mut self) -> Result<()> {
        require(
            self.src.read(&mut [0]).map_err(|_| "read error")? == 0,
            "trailing proof bytes",
        )
    }
    pub(crate) fn fixed(&mut self, n: usize) -> Result<Vec<u8>> {
        self.left = self.left.checked_sub(n).ok_or("proof exceeds size limit")?;
        let mut data = Vec::with_capacity(n.min(4096));
        self.src
            .by_ref()
            .take(n as u64)
            .read_to_end(&mut data)
            .map_err(|_| "read error")?;
        require(data.len() == n, "truncated proof")?;
        Ok(data)
    }
    pub(crate) fn number(&mut self) -> Result<u64> {
        let mut v = 0;
        for i in 0..10 {
            self.left = self.left.checked_sub(1).ok_or("proof size")?;
            let mut b = [0];
            self.src
                .read_exact(&mut b)
                .map_err(|_| "truncated integer")?;
            let b = b[0];
            require(i < 9 || b <= 1, "integer overflow")?;
            v |= ((b & 127) as u64) << (7 * i);
            if b < 128 {
                require(i == 0 || b != 0, "nonminimal integer")?;
                return Ok(v);
            }
        }
        Err("invalid integer")
    }
    pub(crate) fn flag(&mut self) -> Result<bool> {
        match self.number()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("invalid tag"),
        }
    }
    pub(crate) fn blob(&mut self) -> Result<Vec<u8>> {
        let n = usize::try_from(self.number()?).map_err(|_| "oversized blob")?;
        self.budget.reserve(0, n)?;
        self.fixed(n)
    }
    pub(crate) fn cid(&mut self, optional: bool) -> Result<Option<Cid>> {
        let v = self.number()?;
        if optional && v == 0 {
            return Ok(None);
        }
        let mut raw = vec![];
        uint(&mut raw, v);
        let n = match v {
            18 => 33,
            1 => {
                for _ in 0..2 {
                    uint(&mut raw, self.number()?)
                }
                let n = self.number()?;
                uint(&mut raw, n);
                usize::try_from(n).map_err(|_| "CID length")?
            }
            _ => return Err("invalid CID version"),
        };
        require(n <= self.left, "oversized CID")?;
        raw.extend(self.fixed(n)?);
        Cid::from_bytes(&raw).map(Some)
    }
    pub(crate) fn binding(
        &mut self,
        root: &Cid,
        label: &[u8],
        present: bool,
        shared: Option<&Opening>,
        verify: bool,
    ) -> Result<Binding> {
        let (d, _) = root.checked()?;
        let p = d.vc_profile;
        let coord = d.coordinate(label)?;
        let target = if present { self.cid(false)? } else { None };
        let size = self.number()?;
        let max = match d.layout {
            Layout::Map => 256usize.div_ceil(p.bits()),
            Layout::List => 1 + 64usize.div_ceil(p.bits()),
        };
        require(size > 0 && size <= max as u64, "bad proof height")?;
        self.budget.reserve(size as usize, 128)?;
        let mut nodes = vec![];
        let mut h = 0;
        for depth in 0..size as usize {
            let mut o = Opening::default();
            if depth == 0 && d.layout == Layout::List {
                if let Some(s) = shared {
                    self.budget
                        .reserve(0, s.metadata.len() + s.metadata_proof.len())?;
                    o.metadata = s.metadata.clone();
                    o.metadata_proof = s.metadata_proof.clone()
                } else {
                    o.metadata = self.blob()?;
                    self.budget.reserve(0, p.proof_size())?;
                    o.metadata_proof = p.expand(0, &o.metadata, &self.fixed(p.witness_size())?)?
                }
                let count = Metadata::parse(&o.metadata)?.count;
                h = height(count, p);
                if matches!(coord,Coordinate::Index(i) if i>=count) {
                    require(size == 1 && !present, "incorrect bounds proof")?;
                    nodes.push(o);
                    break;
                }
            }
            let i = slot(coord, p, depth, h)?;
            o.cell = if depth + 1 < size as usize {
                self.budget.reserve(0, 1 + p.width())?;
                let mut c = vec![2];
                c.extend(self.fixed(p.width())?);
                c
            } else if let Some(cid) = &target {
                let c = leaf(d.layout, label, cid);
                self.budget.reserve(0, c.len())?;
                c
            } else if d.layout == Layout::Map {
                self.blob()?
            } else {
                vec![]
            };
            self.budget.reserve(0, p.proof_size())?;
            o.proof = p.expand(i, &o.cell, &self.fixed(p.witness_size())?)?;
            nodes.push(o);
        }
        let b = Binding {
            target,
            present,
            proof: Proof {
                format: BINDING_FORMAT.into(),
                nodes,
            },
        };
        b.check_cached(root, label, shared, verify, shared.map(|_| &self.verified))?;
        Ok(b)
    }
    pub(crate) fn path(&mut self, q: &Request, auth: bool) -> Result<(Response, Answer)> {
        let mut root = q.validate()?;
        let mut out = Response {
            profile: q.profile.clone(),
            ..Default::default()
        };
        let mut answer = Answer::default();
        if self.flag()? {
            let at = self.number()?;
            require(at < q.steps.len() as u64, "invalid absent step")?;
            out.absent_step = Some(at);
            answer.absent_step = Some(at)
        }
        for (i, label) in q.steps.iter().enumerate() {
            let present = out.absent_step != Some(i as u64);
            let b = self.binding(&root, &label.0, present, None, auth)?;
            if let Some(next) = &b.target {
                root = next.clone()
            }
            if !auth {
                out.traversal.results.push(b)
            }
            if !present {
                return Ok((out, answer));
            }
        }
        out.resolved = root.to_string();
        answer.resolved = Some(root.clone());
        Ok((out, answer))
    }
    fn transfer(mut self, q: &Request, auth: bool) -> Result<(Response, Answer)> {
        let (mut out, mut answer) = self.path(q, auth)?;
        let Some(root) = answer.resolved.clone() else {
            self.finish()?;
            return Ok((out, answer));
        };
        if let Some(label) = &q.label {
            let present = self.flag()?;
            let b = self.binding(&root, &label.0, present, None, auth)?;
            if auth {
                answer.binding = b.target
            } else {
                out.binding = Some(b)
            }
        }
        if q.start.is_some() {
            require(
                root.checked()?.0.layout == Layout::List,
                "range requires List",
            )?;
            let b = self.binding(&root, &u64::MAX.to_be_bytes(), false, None, auth)?;
            let metadata = b.metadata()?;
            let mut segments = vec![];
            for i in q.bounds(metadata.count)? {
                let present = self.flag()?;
                let item = self.binding(
                    &root,
                    &i.to_be_bytes(),
                    present,
                    Some(&b.proof.nodes[0]),
                    auth,
                )?;
                if auth {
                    answer.segments.push(item.target)
                } else {
                    segments.push(item)
                }
            }
            if auth {
                answer.metadata = Some(metadata)
            } else {
                out.range = Some(RangeResult {
                    metadata,
                    metadata_evidence: b,
                    segments,
                })
            }
        }
        self.finish()?;
        Ok((out, answer))
    }
}
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Answer {
    pub resolved: Option<Cid>,
    pub absent_step: Option<u64>,
    pub binding: Option<Cid>,
    pub metadata: Option<Metadata>,
    pub segments: Vec<Option<Cid>>,
}
pub fn decode(q: &Request, data: &[u8]) -> Result<Response> {
    Reader::new(data).transfer(q, false).map(|v| v.0)
}
/// Read exactly one EOF-delimited response, retaining only verified answers.
pub fn verify(q: &Request, source: impl Read) -> Result<Answer> {
    Reader::new(source).transfer(q, true).map(|v| v.1)
}
