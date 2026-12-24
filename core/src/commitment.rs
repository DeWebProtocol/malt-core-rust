//! Primitive commitments and ordered openings over opaque cell bytes.
use crate::{ipa, kzg, require, Execution, Profile, Result};
use Profile::*;
pub type Cells = Vec<Vec<u8>>;

impl Profile {
    pub fn commit(self, cells: &[Vec<u8>]) -> Result<Vec<u8>> {
        Execution::default().commit(self, cells)
    }
    pub fn replace(
        self,
        cells: &[Vec<u8>],
        slot: usize,
        old: &[u8],
        new: Vec<u8>,
    ) -> Result<Vec<u8>> {
        Execution::default().replace(self, cells, slot, old, new)
    }
    pub fn expand(self, i: usize, cell: &[u8], witness: &[u8]) -> Result<Vec<u8>> {
        require(
            i < self.slots() && witness.len() == self.witness_size(),
            "invalid witness",
        )?;
        let mut proof = Vec::with_capacity(self.proof_size());
        if self == Ipa256 {
            proof.extend(8u32.to_be_bytes())
        }
        proof.extend(witness);
        if self == Kzg4096 {
            proof.extend(kzg::claim(kzg::scalar(cell)))
        }
        proof.extend((i as u32).to_be_bytes());
        Ok(proof)
    }
    pub fn witness<'a>(self, i: usize, cell: &[u8], proof: &'a [u8]) -> Result<&'a [u8]> {
        self.unpack(i, cell, proof).map(|(w, _)| w)
    }
    fn unpack<'a>(
        self,
        i: usize,
        cell: &[u8],
        proof: &'a [u8],
    ) -> Result<(&'a [u8], ark_bls12_381::Fr)> {
        require(proof.len() == self.proof_size(), "invalid proof size")?;
        require(i < self.slots(), "invalid witness")?;
        let (body, slot) = proof.split_at(proof.len() - 4);
        require(slot == (i as u32).to_be_bytes(), "incorrect claim or index")?;
        match self {
            Ipa256 => body
                .strip_prefix(&8u32.to_be_bytes())
                .map(|w| (w, Default::default()))
                .ok_or("incorrect claim or index"),
            Kzg4096 => {
                let (raw, claim) = body.split_at(self.witness_size());
                let value = kzg::scalar(cell);
                require(claim == kzg::claim(value), "incorrect claim or index")?;
                Ok((raw, value))
            }
        }
    }
    pub fn verify(self, root: &[u8], i: usize, cell: &[u8], proof: &[u8]) -> Result<()> {
        require(root.len() == self.width(), "invalid root width")?;
        let (w, value) = self.unpack(i, cell, proof)?;
        match self {
            Kzg4096 => kzg::verify(root, i, value, w),
            Ipa256 => ipa::verify(root, i, cell, w),
        }
    }
    pub fn prepare(self, root: &[u8], cells: std::sync::Arc<Cells>) -> Result<Prepared> {
        Execution::default().prepare(self, root, cells)
    }
    pub fn verify_proof(self, root: &[u8], cell: &[u8], proof: &[u8]) -> Result<()> {
        require(proof.len() == self.proof_size(), "invalid proof size")?;
        let i = u32::from_be_bytes(proof[proof.len() - 4..].try_into().unwrap());
        self.verify(root, i as usize, cell, proof)
    }
    pub fn prove(self, root: &[u8], cells: &[Vec<u8>], i: usize) -> Result<Vec<u8>> {
        Execution::default().prove_cell(self, root, cells, i)
    }
    pub fn batch_prove(
        self,
        root: &[u8],
        cells: &[Vec<u8>],
        indices: &[usize],
    ) -> Result<(Cells, Vec<u8>)> {
        Execution::default().batch_prove(self, root, cells, indices)
    }
    pub fn batch_verify(
        self,
        root: &[u8],
        indices: &[usize],
        values: &[Vec<u8>],
        proof: &[u8],
    ) -> Result<()> {
        let n = indices.len();
        require(
            n > 0
                && n <= self.slots()
                && n == values.len()
                && indices.iter().all(|&i| i < self.slots()),
            "invalid batch",
        )?;
        match self {
            Kzg4096 => {
                require(
                    proof.len() == 4 + n * 84 && proof[..4] == (n as u32).to_be_bytes(),
                    "invalid KZG batch framing",
                )?;
                for ((&i, cell), p) in indices.iter().zip(values).zip(proof[4..].chunks_exact(84)) {
                    self.verify(root, i, cell, p)?
                }
                Ok(())
            }
            Ipa256 => ipa::batch_verify(root, indices, values, proof),
        }
    }
}

impl Execution {
    pub fn commit(&self, profile: Profile, cells: &[Vec<u8>]) -> Result<Vec<u8>> {
        require(cells.len() <= profile.slots(), "too many cells")?;
        self.commit_iter(profile, cells.iter())
    }
    pub(crate) fn commit_iter<'a>(
        &self,
        profile: Profile,
        cells: impl Iterator<Item = &'a Vec<u8>> + Clone,
    ) -> Result<Vec<u8>> {
        match profile {
            Kzg4096 => kzg::commit(self.kzg_profile(), cells),
            Ipa256 => ipa::commit(self, cells),
        }
    }
    /// Both vectors come from the same validated node. Never accept an
    /// unchecked caller-supplied base commitment on this path.
    pub(crate) fn recommit<'a>(
        &self,
        profile: Profile,
        root: &[u8],
        previous: impl Iterator<Item = &'a Vec<u8>>,
        next: impl Iterator<Item = &'a Vec<u8>> + Clone,
    ) -> Result<Vec<u8>> {
        // Appending eight values can also change the List length. Allow
        // larger edits on populated nodes, but bound temporary storage
        // and avoid processing many differences for a nearly empty node.
        const MAX_CHANGES: usize = 32;
        let mut changes = Vec::new();
        let mut populated = 0;
        for (i, (before, after)) in previous.zip(next.clone()).enumerate() {
            populated += usize::from(!after.is_empty());
            if before != after {
                if changes.len() == MAX_CHANGES {
                    return self.commit_iter(profile, next);
                }
                changes.push((i, before.as_slice(), after.as_slice()));
            }
        }
        if changes.is_empty() {
            return Ok(root.to_vec());
        }
        if changes.len() > 8 && 4 * changes.len() > populated {
            return self.commit_iter(profile, next);
        }
        match profile {
            Ipa256 => ipa::update(self, root, &changes),
            Kzg4096 => kzg::update(root, &changes),
        }
    }
    pub fn replace(
        &self,
        profile: Profile,
        cells: &[Vec<u8>],
        slot: usize,
        old: &[u8],
        new: Vec<u8>,
    ) -> Result<Vec<u8>> {
        require(
            cells.get(slot).map(Vec::as_slice) == Some(old),
            "unexpected old cell",
        )?;
        require(cells.len() <= profile.slots(), "too many cells")?;
        self.commit_iter(
            profile,
            cells
                .iter()
                .enumerate()
                .map(|(i, c)| if i == slot { &new } else { c }),
        )
    }
    pub fn prepare(
        &self,
        profile: Profile,
        root: &[u8],
        cells: std::sync::Arc<Cells>,
    ) -> Result<Prepared> {
        require(
            root.len() == profile.width() && cells.len() <= profile.slots(),
            "invalid opening",
        )?;
        Ok(Prepared {
            execution: self.clone(),
            root: root.to_vec(),
            evaluations: Evaluations::new(profile, &cells),
            cells,
        })
    }
    pub(crate) fn open(
        &self,
        profile: Profile,
        root: &[u8],
        cells: &[Vec<u8>],
        i: usize,
    ) -> Result<Vec<u8>> {
        require(
            root.len() == profile.width() && cells.len() <= profile.slots() && i < cells.len(),
            "invalid opening",
        )?;
        Evaluations::new(profile, cells).open(self, root, &cells[i], i, 1)
    }
    pub fn prove_cell(
        &self,
        profile: Profile,
        root: &[u8],
        cells: &[Vec<u8>],
        i: usize,
    ) -> Result<Vec<u8>> {
        let proof = self.open(profile, root, cells, i)?;
        profile.verify(root, i, &cells[i], &proof)?;
        Ok(proof)
    }
    pub fn batch_prove(
        &self,
        profile: Profile,
        root: &[u8],
        cells: &[Vec<u8>],
        indices: &[usize],
    ) -> Result<(Cells, Vec<u8>)> {
        require(
            !indices.is_empty()
                && indices.len() <= profile.slots()
                && cells.len() <= profile.slots()
                && indices.iter().all(|&i| i < cells.len()),
            "invalid batch",
        )?;
        let values: Cells = indices.iter().map(|&i| cells[i].clone()).collect();
        let proof = match profile {
            Kzg4096 => {
                let mut data = (indices.len() as u32).to_be_bytes().to_vec();
                let prepared = Evaluations::new(profile, cells);
                for &i in indices {
                    data.extend(prepared.open(self, root, &cells[i], i, 1)?)
                }
                data
            }
            Ipa256 => ipa::batch_open(self, root, cells, indices)?,
        };
        profile.batch_verify(root, indices, &values, &proof)?;
        Ok((values, proof))
    }
}
enum Evaluations {
    Kzg(kzg::Vector),
    Ipa(Vec<ark_ed_on_bls12_381_bandersnatch::Fr>),
}
impl Evaluations {
    fn new(profile: Profile, cells: &[Vec<u8>]) -> Self {
        match profile {
            Kzg4096 => Self::Kzg(kzg::Vector::new(cells)),
            Ipa256 => Self::Ipa(ipa::vector(cells)),
        }
    }
    fn open(
        &self,
        exec: &Execution,
        root: &[u8],
        cell: &[u8],
        i: usize,
        concurrent: usize,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Kzg(values) => Kzg4096.expand(
                i,
                cell,
                &kzg::open(exec.kzg_profile(), values, i, concurrent)?,
            ),
            Self::Ipa(values) => Ipa256.expand(i, cell, &ipa::open(exec, root, values, i)?),
        }
    }
}
/// Reusable witness material. Like Go's prepared Open, this produces untrusted
/// evidence. Verify each result against the caller's root before using it.
pub struct Prepared {
    execution: Execution,
    root: Vec<u8>,
    pub(crate) cells: std::sync::Arc<Cells>,
    evaluations: Evaluations,
}
impl Prepared {
    pub fn root(&self) -> &[u8] {
        &self.root
    }
    pub fn cell(&self, i: usize) -> Result<&[u8]> {
        self.cells.get(i).map(Vec::as_slice).ok_or("opening index")
    }
    pub fn open(&self, i: usize) -> Result<Vec<u8>> {
        self.open_concurrent(i, 1)
    }
    pub(crate) fn open_concurrent(&self, i: usize, concurrent: usize) -> Result<Vec<u8>> {
        self.evaluations
            .open(&self.execution, &self.root, self.cell(i)?, i, concurrent)
    }
    /// Offload just the KZG quotient commitment, then check the returned opening locally.
    pub fn prove_with(&self, computer: &dyn OpeningComputer, i: usize) -> Result<Vec<u8>> {
        use ark_ff::{BigInteger, PrimeField};
        let cell = self.cell(i)?;
        let Evaluations::Kzg(values) = &self.evaluations else {
            return Err("expected KZG");
        };
        let mut input: Vec<[u8; 32]> = values
            .values
            .iter()
            .map(|x| x.into_bigint().to_bytes_be().try_into().unwrap())
            .collect();
        input.resize(4096, [0; 32]);
        let proof = Kzg4096.expand(i, cell, &computer.open(&input, i)?)?;
        Kzg4096.verify(&self.root, i, cell, &proof)?;
        Ok(proof)
    }
}
pub trait OpeningComputer: Sync {
    /// Input has 4096 canonical big-endian scalars in bit-reversed Lagrange order.
    fn open(&self, evaluations: &[[u8; 32]], index: usize) -> Result<[u8; 48]>;
}
pub fn opening_parameters() -> Result<&'static [u8]> {
    kzg::parameters()
}
