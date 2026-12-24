//! Transport-independent byte operations for native and WASM callers.
use crate::{
    json::{decode, encode},
    query::{self, Request, Response},
    tree::{Lookup, State},
    writer::*,
    *,
};
use serde::Serialize;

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
    // A receipt binds a normalized batch, independent of the active writer.
    // Deserializing Profile still rejects any unsupported VC identifier.
    let receipt: Receipt = decode(receipt)?;
    Ok(receipt.check(&decode::<InputBatch>(data)?)?.to_string())
}
#[derive(Default)]
pub struct Computer(pub Session, Option<Profile>, Execution);
impl Computer {
    /// Constrain writer computations to one Worker backend.
    pub fn for_profile(profile: Profile) -> Self {
        Self::with_execution(profile, Execution::default())
    }
    /// Share the selected execution tables across all operations on this host.
    pub fn with_execution(profile: Profile, execution: Execution) -> Self {
        Self(Session::default(), Some(profile), execution)
    }
    fn check_backend(&self, state: &State) -> Result<()> {
        require(
            self.1.is_none_or(|p| p == state.descriptor.vc_profile),
            "unexpected writer backend",
        )
    }
    pub fn prepare(&self, data: &[u8]) -> Result<Vec<u8>> {
        let state = decode(data)?;
        self.check_backend(&state)?;
        self.2.writer(state)?.encode()
    }
    pub fn update(&self, base: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let candidate: InputCandidate = decode(base)?;
        self.check_backend(&candidate.state)?;
        let state = decode(data)?;
        self.check_backend(&state)?;
        let writer = candidate.import_with(&self.2)?;
        drop(candidate);
        writer.update(state)?.encode()
    }
    pub fn validate_batch(&self, data: &[u8]) -> Result<String> {
        let batch: InputBatch = decode(data)?;
        for c in &batch.candidates {
            self.check_backend(&c.state)?;
        }
        batch.validate_with(&self.2)
    }
    /// Receipt checks are independent of the selected computation backend.
    pub fn validate_receipt(&self, data: &[u8], receipt: &[u8]) -> Result<String> {
        validate_receipt(data, receipt)
    }
    pub fn create(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let state = decode(data)?;
        self.check_backend(&state)?;
        encode(&self.0.retain(self.2.writer(state)?)?)
    }
    pub fn import(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let c: InputCandidate = decode(data)?;
        self.check_backend(&c.state)?;
        encode(&self.0.retain(c.import_with(&self.2)?)?)
    }
    pub fn apply(&mut self, handle: &str, data: &[u8]) -> Result<Vec<u8>> {
        let delta: Delta = decode(data)?;
        encode(&self.0.apply(handle, &delta)?)
    }
    pub fn export(&self, handle: &str) -> Result<Vec<u8>> {
        self.0.get(handle)?.encode()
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
