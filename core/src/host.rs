//! Transport-independent byte operations for native and WASM callers.
use crate::{
    json::{decode, encode},
    query::{self, Request, Response},
    tree::{Lookup, State},
    writer::*,
    *,
};
use serde::Serialize;
struct Work(u64);
impl Work {
    fn inputs(data: &[&[u8]]) -> Result<Self> {
        let mut work = Self(256 << 20);
        for v in data {
            work.take(2 * v.len() as u64)?
        }
        Ok(work)
    }
    fn take(&mut self, n: u64) -> Result<()> {
        self.0 = self.0.checked_sub(n).ok_or("host work limit")?;
        Ok(())
    }
    fn state(&mut self, s: &State) -> Result<()> {
        if let Some(cid) = &s.payload_cid {
            self.take(3 * cid.bytes().len() as u64)?
        }
        for e in &s.entries {
            self.take(640 + 4 * (e.label.len() + e.target.bytes().len()) as u64)?
        }
        Ok(())
    }
    fn candidate(&mut self, c: &Candidate) -> Result<()> {
        self.state(&c.state)?;
        for n in &c.nodes {
            self.take(4 * (64 + n.reference.len() + 24 * n.cells.len()) as u64)?;
            for cell in n.cells.iter().flatten() {
                self.take(4 * cell.0.len() as u64)?
            }
        }
        Ok(())
    }
    fn batch(&mut self, data: &[u8]) -> Result<Batch> {
        let b: Batch = decode(data)?;
        for c in &b.candidates {
            self.candidate(c)?
        }
        Ok(b)
    }
}
pub fn execute(request: &[u8], src: &dyn Lookup) -> Result<Vec<u8>> {
    encode(&query::execute(&decode(request)?, src)?)
}
pub fn verify(request: &[u8], response: &[u8]) -> Result<()> {
    let q: Request = decode(request)?;
    q.validate()?;
    let r: Response = decode(response)?;
    query::verify(&q, &r)
}
pub fn prepare(data: &[u8]) -> Result<Vec<u8>> {
    let state = decode(data)?;
    Work::inputs(&[data])?.state(&state)?;
    encode(&Writer::build(state)?.export())
}
pub fn update(base: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut work = Work::inputs(&[base, data])?;
    let c: Candidate = decode(base)?;
    work.candidate(&c)?;
    let state = decode(data)?;
    work.state(&state)?;
    encode(&c.import()?.update(state)?.export())
}
pub fn validate_batch(data: &[u8]) -> Result<String> {
    Work::inputs(&[data])?.batch(data)?.validate()
}
pub fn validate_receipt(data: &[u8], receipt: &[u8]) -> Result<String> {
    let mut work = Work::inputs(&[data, receipt])?;
    let receipt: Receipt = decode(receipt)?;
    Ok(receipt.validate(&work.batch(data)?)?.to_string())
}
#[derive(Default)]
pub struct Computer(pub Session);
impl Computer {
    pub fn create(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let state = decode(data)?;
        Work::inputs(&[data])?.state(&state)?;
        encode(&self.0.retain(Writer::build(state)?)?)
    }
    pub fn import(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let c: Candidate = decode(data)?;
        Work::inputs(&[data])?.candidate(&c)?;
        encode(&self.0.retain(c.import()?)?)
    }
    pub fn apply(&mut self, handle: &str, data: &[u8]) -> Result<Vec<u8>> {
        let delta: Delta = decode(data)?;
        let mut work = Work::inputs(&[data])?;
        for c in &delta.changes {
            work.take(128 + 3 * c.label.len() as u64)?;
            for v in c.before.iter().chain(c.after.iter()) {
                work.take(2 * v.len() as u64)?
            }
        }
        if let Some(v) = &delta.payload_cid {
            work.take(2 * v.len() as u64)?
        }
        encode(&self.0.apply(handle, &delta)?)
    }
    pub fn export(&self, handle: &str) -> Result<Vec<u8>> {
        encode(&self.0.get(handle)?.export())
    }
    pub fn discard(&mut self, handle: &str) -> Result<()> {
        self.0.discard(handle)
    }
    pub fn clear(&mut self) {
        self.0.clear()
    }
}
#[derive(Serialize)]
pub struct Verdict {
    pub profile: &'static str,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
}
pub fn verdict(request: &[u8], response: &[u8]) -> Verdict {
    let result = verify(request, response);
    Verdict {
        profile: query::PATH_PROFILE,
        valid: result.is_ok(),
        error: result.err(),
    }
}
