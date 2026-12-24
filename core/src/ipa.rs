//! IPA256 compatible with the Go Core fork of go-ipa (see LICENSE-goipa).
use crate::{parallel, require, Profile, Result};
use ark_ec::{twisted_edwards::TECurveConfig, CurveGroup, VariableBaseMSM};
use ark_ed_on_bls12_381_bandersnatch::{
    EdwardsAffine as Point, EdwardsConfig as Config, EdwardsProjective as Group, Fq, Fr,
};
use ark_ff::{batch_inversion, BigInteger, Field, MontFp, PrimeField, Zero};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn q() -> Point {
    Point::new_unchecked(
        MontFp!("18886178867200960497001835917649091219057080094937609519140440539760939937304"),
        MontFp!("19188667384257783945677642223292697773471335439753913231509108946878080696678"),
    )
}
// Banderwagon encodes the equivalence class {(x,y),(-x,-y)} by signed x.
fn encode(p: Point) -> Vec<u8> {
    (if p.y > -p.y { p.x } else { -p.x })
        .into_bigint()
        .to_bytes_be()
}
fn from_x(x: Fq) -> Option<Point> {
    let num = Fq::ONE - Config::COEFF_A * x.square();
    if !num.legendre().is_qr() {
        return None;
    }
    let y = (num * (Fq::ONE - Config::COEFF_D * x.square()).inverse()?).sqrt()?;
    Some(Point::new_unchecked(x, y.max(-y)))
}
fn decode(raw: &[u8]) -> Result<Point> {
    require(raw.len() == 32, "invalid IPA point size")?;
    let x = Fq::from_be_bytes_mod_order(raw);
    require(
        x.into_bigint().to_bytes_be() == raw,
        "noncanonical IPA point",
    )?;
    from_x(x).ok_or("invalid Banderwagon point")
}
fn bases() -> Result<&'static [Point]> {
    static SRS: OnceLock<Result<Vec<Point>>> = OnceLock::new();
    SRS.get_or_init(|| {
        let points: Vec<_> = (0..u64::MAX)
            .filter_map(|i| {
                let h = Sha256::new()
                    .chain_update(b"eth_verkle_oct_2021")
                    .chain_update(i.to_be_bytes())
                    .finalize();
                from_x(Fq::from_be_bytes_mod_order(&h))
            })
            .take(256)
            .collect();
        let mut digest = Sha256::new().chain_update(b"malt.ipa-parameters/v1\0");
        for p in points.iter().chain([&q()]) {
            digest.update(encode(*p))
        }
        require(
            hex::encode(digest.finalize()) == Profile::Ipa256.parameters_sha256(),
            "incorrect IPA parameters",
        )?;
        Ok(points)
    })
    .as_deref()
    .map_err(|e| *e)
}
fn scalar(c: &[u8]) -> Fr {
    if c.is_empty() {
        Fr::zero()
    } else {
        Fr::from_be_bytes_mod_order(&Sha256::digest(c))
    }
}
pub(crate) fn vector(cells: &[Vec<u8>]) -> Vec<Fr> {
    let mut a: Vec<_> = cells.iter().map(|c| scalar(c)).collect();
    a.resize(256, Fr::zero());
    a
}
fn msm(g: &[Point], a: &[Fr]) -> Group {
    Group::msm_unchecked(g, a)
}
fn dot(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b).map(|(x, y)| *x * y).sum()
}
pub(crate) fn commit(cells: &[Vec<u8>]) -> Result<Vec<u8>> {
    let bases = bases()?;
    // Lazy fixed-base tables are opt-in for repeated sparse writer workloads.
    // Keep the dense variable-base MSM and all verifier paths independent.
    #[cfg(feature = "ipa-precompute")]
    if cells.iter().filter(|c| !c.is_empty()).take(9).count() <= 8 {
        use ark_ec::scalar_mul::BatchMulPreprocessing;
        static TABLES: [OnceLock<BatchMulPreprocessing<Group>>; 256] =
            [const { OnceLock::new() }; 256];
        let mut sum = Group::zero();
        for (i, c) in cells.iter().enumerate().filter(|(_, c)| !c.is_empty()) {
            // Never wait on a OnceLock while its initializer schedules Rayon work.
            let table = if let Some(table) = TABLES[i].get() {
                table
            } else {
                let table = BatchMulPreprocessing::new(bases[i].into(), 1);
                TABLES[i].get_or_init(|| table)
            };
            sum += table.batch_mul(&[scalar(c)])[0];
        }
        return Ok(encode(sum.into_affine()));
    }
    let (points, scalars): (Vec<_>, Vec<_>) = cells
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.is_empty())
        .map(|(i, c)| (bases[i], scalar(c)))
        .unzip();
    Ok(encode(msm(&points, &scalars).into_affine()))
}

struct Transcript(Sha256);
impl Transcript {
    fn new(label: &[u8]) -> Self {
        Self(Sha256::new().chain_update(label))
    }
    fn append(&mut self, label: &[u8], value: &[u8]) {
        self.0.update(label);
        self.0.update(value)
    }
    fn scalar(&mut self, label: &[u8], n: Fr) {
        self.append(label, &n.into_bigint().to_bytes_le())
    }
    fn challenge(&mut self, label: &[u8]) -> Fr {
        self.0.update(label);
        let x = Fr::from_le_bytes_mod_order(&self.0.finalize_reset());
        self.scalar(label, x);
        x
    }
    fn start(&mut self, c: Point, t: Fr, y: Fr) -> Group {
        self.append(b"ipaC", &encode(c));
        self.scalar(b"input point", t);
        self.scalar(b"output point", y);
        q() * self.challenge(b"w")
    }
    fn round(&mut self, l: &[u8], r: &[u8]) -> Result<(Fr, Fr)> {
        self.append(b"L", l);
        self.append(b"R", r);
        let x = self.challenge(b"x");
        Ok((x, x.inverse().ok_or("zero IPA challenge")?))
    }
}
fn index(i: usize) -> Fr {
    Fr::from(i as u64)
}
fn weights() -> Vec<Fr> {
    let mut factorial = vec![Fr::ONE; 256];
    for i in 1..256 {
        factorial[i] = factorial[i - 1] * index(i)
    }
    (0..256)
        .map(|i| factorial[i] * factorial[255 - i] * if i % 2 == 0 { -Fr::ONE } else { Fr::ONE })
        .collect()
}
fn coefficients(t: Fr) -> Vec<Fr> {
    let mut b: Vec<_> = (0..256).map(|i| t - index(i)).collect();
    if let Some(i) = b.iter().position(Zero::is_zero) {
        b.fill(Fr::zero());
        b[i] = Fr::ONE;
        return b;
    }
    let total: Fr = b.iter().product();
    for (v, w) in b.iter_mut().zip(weights()) {
        *v *= w
    }
    batch_inversion(&mut b);
    for v in &mut b {
        *v *= total
    }
    b
}
fn prove_ipa(mut tr: Transcript, c: Point, t: Fr, mut a: Vec<Fr>) -> Result<Vec<u8>> {
    let mut b = coefficients(t);
    let q = tr.start(c, t, dot(&a, &b));
    let mut g = bases()?.to_vec();
    let mut left = Vec::new();
    let mut right = Vec::new();
    while a.len() > 1 {
        let n = a.len() / 2;
        let (al, ar) = a.split_at(n);
        let (bl, br) = b.split_at(n);
        let (gl, gr) = g.split_at(n);
        let (l, r) = parallel::join(
            || encode((msm(gl, ar) + q * dot(ar, bl)).into_affine()),
            || encode((msm(gr, al) + q * dot(al, br)).into_affine()),
        );
        let (x, inv) = tr.round(&l, &r)?;
        left.extend(l);
        right.extend(r);
        let folded = parallel::map(n, |i| gl[i] + gr[i] * inv);
        g = Group::normalize_batch(&folded);
        a = (0..n).map(|i| al[i] + ar[i] * x).collect();
        b = (0..n).map(|i| bl[i] + br[i] * inv).collect();
    }
    left.extend(right);
    left.extend(a[0].into_bigint().to_bytes_le());
    Ok(left)
}
fn check_ipa(mut tr: Transcript, c: Point, t: Fr, y: Fr, w: &[u8]) -> Result<()> {
    require(w.len() == 544, "invalid IPA witness")?;
    let a = Fr::from_le_bytes_mod_order(&w[512..]);
    require(
        a.into_bigint().to_bytes_le() == w[512..],
        "noncanonical IPA scalar",
    )?;
    let q = tr.start(c, t, y);
    let mut rounds = Vec::with_capacity(8);
    let mut fold = vec![Fr::ONE];
    for i in 0..8 {
        let l = &w[i * 32..i * 32 + 32];
        let r = &w[256 + i * 32..288 + i * 32];
        let (x, inv) = tr.round(l, r)?;
        rounds.push((l, r, x, inv));
        fold = fold.into_iter().flat_map(|s| [s, s * inv]).collect();
    }
    let bases = bases()?;
    let (got, terms) = parallel::join(
        || msm(bases, &fold) * a + q * (a * dot(&fold, &coefficients(t))),
        || {
            parallel::map(rounds.len(), |i| -> Result<Group> {
                let (l, r, x, inv) = rounds[i];
                Ok(decode(l)? * x + decode(r)? * inv)
            })
        },
    );
    let mut expected = c + q * y;
    for term in terms {
        expected += term?;
    }
    require(
        encode(got.into_affine()) == encode(expected.into_affine()),
        "invalid IPA proof",
    )
}
pub(crate) fn open(root: &[u8], values: &[Fr], i: usize) -> Result<Vec<u8>> {
    prove_ipa(
        Transcript::new(b"malt-ipa"),
        decode(root)?,
        index(i),
        values.to_vec(),
    )
}
pub(crate) fn verify(root: &[u8], i: usize, cell: &[u8], w: &[u8]) -> Result<()> {
    check_ipa(
        Transcript::new(b"malt-ipa"),
        decode(root)?,
        index(i),
        scalar(cell),
        w,
    )
}
fn batch(root: &[u8], indices: &[usize], values: &[Fr]) -> (Transcript, Vec<Fr>) {
    let mut tr = Transcript::new(b"malt-ipa-batchmultiproof");
    for (&i, &y) in indices.iter().zip(values) {
        tr.append(b"C", root);
        tr.scalar(b"z", index(i));
        tr.scalar(b"y", y)
    }
    let r = tr.challenge(b"r");
    let powers = std::iter::successors(Some(Fr::ONE), |s| Some(*s * r))
        .take(indices.len())
        .collect();
    (tr, powers)
}
fn aggregate(
    tr: &mut Transcript,
    c: Point,
    d: Point,
    indices: &[usize],
    mut powers: Vec<Fr>,
) -> Result<(Fr, Vec<Fr>, Point)> {
    tr.append(b"D", &encode(d));
    let t = tr.challenge(b"t");
    for (v, &i) in powers.iter_mut().zip(indices) {
        *v *= (t - index(i))
            .inverse()
            .ok_or("undefined batch evaluation")?
    }
    let e = c * powers.iter().sum::<Fr>();
    tr.append(b"E", &encode(e.into_affine()));
    Ok((t, powers, (e - d).into_affine()))
}
pub(crate) fn batch_open(root: &[u8], cells: &[Vec<u8>], indices: &[usize]) -> Result<Vec<u8>> {
    let c = decode(root)?;
    let f = vector(cells);
    let y: Vec<_> = indices.iter().map(|&i| f[i]).collect();
    let (mut tr, powers) = batch(root, indices, &y);
    let mut g = vec![Fr::zero(); 256];
    let weights = weights();
    let mut inv = weights.clone();
    batch_inversion(&mut inv);
    for (&i, &power) in indices.iter().zip(&powers) {
        let mut den: Vec<_> = (0..256).map(|j| index(j) - index(i)).collect();
        batch_inversion(&mut den);
        for j in 0..256 {
            if j == i {
                continue;
            }
            let v = (f[j] - f[i]) * den[j] * power;
            g[j] += v;
            g[i] -= v * weights[i] * inv[j];
        }
    }
    let d = msm(bases()?, &g).into_affine();
    let (t, coeff, point) = aggregate(&mut tr, c, d, indices, powers)?;
    let scale: Fr = coeff.iter().sum();
    let a = f.into_iter().zip(g).map(|(v, q)| v * scale - q).collect();
    let mut proof = encode(d);
    proof.extend(prove_ipa(tr, point, t, a)?);
    Ok(proof)
}
pub(crate) fn batch_verify(
    root: &[u8],
    indices: &[usize],
    values: &[Vec<u8>],
    proof: &[u8],
) -> Result<()> {
    require(proof.len() == 576, "invalid IPA batch length")?;
    let c = decode(root)?;
    let d = decode(&proof[..32])?;
    let y: Vec<_> = values.iter().map(|v| scalar(v)).collect();
    let (mut tr, powers) = batch(root, indices, &y);
    let (t, coeff, point) = aggregate(&mut tr, c, d, indices, powers)?;
    check_ipa(tr, point, t, dot(&coeff, &y), &proof[32..])
}
