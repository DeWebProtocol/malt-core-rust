//! Primitive commitments and ordered openings over opaque cell bytes.
use crate::{ipa, kzg, require, Profile, Result};
use Profile::*;
pub type Cells = Vec<Vec<u8>>;

impl Profile {
    pub fn commit(self, cells: &[Vec<u8>]) -> Result<Vec<u8>> {
        require(cells.len() <= self.slots(), "too many cells")?;
        match self {
            Kzg4096 => kzg::commit(cells),
            Ipa256 => ipa::commit(cells),
        }
    }
    pub fn replace(
        self,
        cells: &[Vec<u8>],
        slot: usize,
        old: &[u8],
        new: Vec<u8>,
    ) -> Result<Vec<u8>> {
        require(
            cells.get(slot).map(Vec::as_slice) == Some(old),
            "unexpected old cell",
        )?;
        let mut cells = cells.to_vec();
        cells[slot] = new;
        self.commit(&cells)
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
            proof.extend(kzg::claim(cell))
        }
        proof.extend((i as u32).to_be_bytes());
        Ok(proof)
    }
    pub fn witness<'a>(self, i: usize, cell: &[u8], proof: &'a [u8]) -> Result<&'a [u8]> {
        require(proof.len() == self.proof_size(), "invalid proof size")?;
        let start = if self == Ipa256 { 4 } else { 0 };
        let raw = &proof[start..start + self.witness_size()];
        require(
            self.expand(i, cell, raw)? == proof,
            "incorrect claim or index",
        )?;
        Ok(raw)
    }
    pub fn verify(self, root: &[u8], i: usize, cell: &[u8], proof: &[u8]) -> Result<()> {
        require(root.len() == self.width(), "invalid root width")?;
        let w = self.witness(i, cell, proof)?;
        match self {
            Kzg4096 => kzg::verify(root, i, cell, w),
            Ipa256 => ipa::verify(root, i, cell, w),
        }
    }
    pub fn prepare(self, root: &[u8], cells: std::sync::Arc<Cells>) -> Result<Prepared> {
        require(
            root.len() == self.width() && cells.len() <= self.slots(),
            "invalid opening",
        )?;
        Ok(Prepared {
            root: root.to_vec(),
            evaluations: Evaluations::new(self, &cells),
            cells,
        })
    }
    pub fn verify_proof(self, root: &[u8], cell: &[u8], proof: &[u8]) -> Result<()> {
        require(proof.len() == self.proof_size(), "invalid proof size")?;
        let i = u32::from_be_bytes(proof[proof.len() - 4..].try_into().unwrap());
        self.verify(root, i as usize, cell, proof)
    }
    pub(crate) fn open(self, root: &[u8], cells: &[Vec<u8>], i: usize) -> Result<Vec<u8>> {
        require(
            root.len() == self.width() && cells.len() <= self.slots() && i < cells.len(),
            "invalid opening",
        )?;
        Evaluations::new(self, cells).open(root, &cells[i], i, 1)
    }
    pub fn prove(self, root: &[u8], cells: &[Vec<u8>], i: usize) -> Result<Vec<u8>> {
        let proof = self.open(root, cells, i)?;
        self.verify(root, i, &cells[i], &proof)?;
        Ok(proof)
    }
    pub fn batch_prove(
        self,
        root: &[u8],
        cells: &[Vec<u8>],
        indices: &[usize],
    ) -> Result<(Cells, Vec<u8>)> {
        require(
            !indices.is_empty()
                && indices.len() <= self.slots()
                && cells.len() <= self.slots()
                && indices.iter().all(|&i| i < cells.len()),
            "invalid batch",
        )?;
        let values: Cells = indices.iter().map(|&i| cells[i].clone()).collect();
        let proof = match self {
            Kzg4096 => {
                let mut data = (indices.len() as u32).to_be_bytes().to_vec();
                let prepared = Evaluations::new(self, cells);
                for &i in indices {
                    data.extend(prepared.open(root, &cells[i], i, 1)?)
                }
                data
            }
            Ipa256 => ipa::batch_open(root, cells, indices)?,
        };
        self.batch_verify(root, indices, &values, &proof)?;
        Ok((values, proof))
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

enum Evaluations {
    Kzg(Vec<ark_bls12_381::Fr>),
    Ipa(Vec<ark_ed_on_bls12_381_bandersnatch::Fr>),
}
impl Evaluations {
    fn new(profile: Profile, cells: &[Vec<u8>]) -> Self {
        match profile {
            Kzg4096 => Self::Kzg(cells.iter().map(|c| kzg::scalar(c)).collect()),
            Ipa256 => Self::Ipa(ipa::vector(cells)),
        }
    }
    fn open(&self, root: &[u8], cell: &[u8], i: usize, concurrent: usize) -> Result<Vec<u8>> {
        match self {
            Self::Kzg(values) => Kzg4096.expand(i, cell, &kzg::open(values, i, concurrent)?),
            Self::Ipa(values) => Ipa256.expand(i, cell, &ipa::open(root, values, i)?),
        }
    }
}
/// Reusable witness material. Like Go's prepared Open, this produces untrusted
/// evidence. Verify each result against the caller's root before using it.
pub struct Prepared {
    root: Vec<u8>,
    cells: std::sync::Arc<Cells>,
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
            .open(&self.root, self.cell(i)?, i, concurrent)
    }
    /// Offload just the KZG quotient commitment, then check the returned opening locally.
    pub fn prove_with(&self, computer: &dyn OpeningComputer, i: usize) -> Result<Vec<u8>> {
        use ark_ff::{BigInteger, PrimeField};
        let cell = self.cell(i)?;
        let Evaluations::Kzg(values) = &self.evaluations else {
            return Err("expected KZG");
        };
        let mut input: Vec<[u8; 32]> = values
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
