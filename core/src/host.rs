//! Transport-independent byte operations for native and WASM callers.
use crate::{
    json::{decode, encode},
    query::{self, Request, Response},
    tree::{Lookup, State},
    writer::*,
    *,
};
use serde::Serialize;
struct Work(u64, Option<Profile>);
impl Work {
    fn inputs(profile: Option<Profile>, data: &[&[u8]]) -> Result<Self> {
        let mut work = Self(256 << 20, profile);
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
        require(
            self.1.is_none_or(|p| p == s.descriptor.vc_profile),
            "unexpected writer backend",
        )?;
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
    Computer::default().prepare(data)
}
pub fn update(base: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Computer::default().update(base, data)
}
pub fn validate_batch(data: &[u8]) -> Result<String> {
    Computer::default().validate_batch(data)
}
pub fn validate_receipt(data: &[u8], receipt: &[u8]) -> Result<String> {
    Computer::default().validate_receipt(data, receipt)
}
#[derive(Default)]
pub struct Computer(pub Session, Option<Profile>);
impl Computer {
    /// Constrain all incoming states and candidates to one Worker backend.
    pub fn for_profile(profile: Profile) -> Self {
        Self(Session::default(), Some(profile))
    }
    pub fn prepare(&self, data: &[u8]) -> Result<Vec<u8>> {
        let state = decode(data)?;
        Work::inputs(self.1, &[data])?.state(&state)?;
        Writer::build(state)?.export().encode()
    }
    pub fn update(&self, base: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let mut work = Work::inputs(self.1, &[base, data])?;
        let c: Candidate = decode(base)?;
        work.candidate(&c)?;
        let state = decode(data)?;
        work.state(&state)?;
        c.import()?.update(state)?.export().encode()
    }
    pub fn validate_batch(&self, data: &[u8]) -> Result<String> {
        Work::inputs(self.1, &[data])?.batch(data)?.validate()
    }
    pub fn validate_receipt(&self, data: &[u8], receipt: &[u8]) -> Result<String> {
        let mut work = Work::inputs(self.1, &[data, receipt])?;
        let receipt: Receipt = decode(receipt)?;
        Ok(receipt.validate(&work.batch(data)?)?.to_string())
    }

    pub fn create(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let state = decode(data)?;
        Work::inputs(self.1, &[data])?.state(&state)?;
        encode(&self.0.retain(Writer::build(state)?)?)
    }
    pub fn import(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let c: Candidate = decode(data)?;
        Work::inputs(self.1, &[data])?.candidate(&c)?;
        encode(&self.0.retain(c.import()?)?)
    }
    pub fn apply(&mut self, handle: &str, data: &[u8]) -> Result<Vec<u8>> {
        let delta: Delta = decode(data)?;
        let mut work = Work::inputs(self.1, &[data])?;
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
        self.0.get(handle)?.export().encode()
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
