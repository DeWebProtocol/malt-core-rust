//! Optional KZG4096 CUDA opening computer. No device calls occur on import.
//! The device returns untrusted evidence. Use Prepared::prove_with to verify it.
mod source;
use ark_bls12_381::{Fq, Fr, G1Affine};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_serialize::CanonicalSerialize;
use cudarc::driver::{
    CudaContext, CudaModule, CudaSlice, CudaStream, DriverError, LaunchConfig, PushKernelArg,
};
use malt_core::{
    commitment::{opening_parameters, OpeningComputer},
    Result,
};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

const N: usize = 4096;
const POINT: usize = 144;
const BUCKETS: usize = 16 * 64 * 15;

fn domain() -> (Vec<u8>, Vec<u8>) {
    let root = "10238227357739495823651030575849232062558860180284477541189508159991286009131"
        .parse::<Fr>()
        .unwrap()
        .pow([1u64 << 20]);
    let mut x = Fr::ONE;
    let mut roots = Vec::with_capacity(N * 32);
    let mut differences = Vec::with_capacity(N * 32);
    for _ in 0..N {
        roots.extend(x.into_bigint().to_bytes_le());
        differences.extend(
            (x - Fr::ONE)
                .inverse()
                .unwrap_or_default()
                .into_bigint()
                .to_bytes_le(),
        );
        x *= root;
    }
    (roots, differences)
}
fn point(raw: &[u8]) -> Result<[u8; 48]> {
    if raw.len() != 96 {
        return Err("CUDA point length");
    }
    if raw.iter().all(|&b| b == 0) {
        let mut out = [0; 48];
        out[0] = 0xc0;
        return Ok(out);
    }
    let read = |b: &[u8]| {
        let f = Fq::from_le_bytes_mod_order(b);
        (f.into_bigint().to_bytes_le() == b)
            .then_some(f)
            .ok_or("noncanonical CUDA coordinate")
    };
    let p = G1Affine::new_unchecked(read(&raw[..48])?, read(&raw[48..])?);
    if !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("invalid CUDA point");
    }
    let mut out = [0; 48];
    p.serialize_compressed(&mut out[..])
        .map_err(|_| "CUDA point encoding")?;
    Ok(out)
}
fn grid(count: usize, threads: u32) -> LaunchConfig {
    LaunchConfig {
        grid_dim: ((count as u32).div_ceil(threads), 1, 1),
        block_dim: (threads, 1, 1),
        shared_mem_bytes: 0,
    }
}
struct Device {
    stream: Arc<CudaStream>,
    module: Arc<CudaModule>,
    table: CudaSlice<u8>,
    roots: CudaSlice<u8>,
    differences: CudaSlice<u8>,
}
impl Device {
    fn init(
        ctx: Arc<CudaContext>,
        module: Arc<CudaModule>,
        mut bases: Vec<u8>,
    ) -> std::result::Result<Self, DriverError> {
        let stream = ctx.new_stream()?;
        for field in bases.chunks_exact_mut(48) {
            field.reverse()
        }
        let uploaded = stream.clone_htod(&bases)?;
        let mut table = stream.alloc_zeros::<u8>(64 * N * POINT)?;
        let f = module.load_function("kzg_precompute")?;
        // SAFETY: the pinned kernel reads N affine points and writes exactly
        // 64*N projective points. Device allocations are CUDA aligned.
        unsafe {
            stream
                .launch_builder(&f)
                .arg(&uploaded)
                .arg(&mut table)
                .arg(&4096i32)
                .arg(&4i32)
                .arg(&64i32)
                .launch(grid(N, 128))?;
        }
        let (roots, differences) = domain();
        let roots = stream.clone_htod(&roots)?;
        let differences = stream.clone_htod(&differences)?;
        stream.synchronize()?;
        Ok(Self {
            stream,
            module,
            table,
            roots,
            differences,
        })
    }

    fn run(&self, values: &[u8], index: i32) -> std::result::Result<Vec<u8>, DriverError> {
        let s = &self.stream;
        let vector = s.clone_htod(values)?;
        let indices = s.clone_htod(&[index])?;
        let mut q = s.alloc_zeros::<u8>(N * 32)?;
        let mut contributions = s.alloc_zeros::<u8>(N * 32)?;
        let mut partial = s.alloc_zeros::<u8>(BUCKETS * POINT)?;
        let mut out = s.alloc_zeros::<u8>(96)?;
        // SAFETY: fixed single-job shapes and i32 arguments mirror worker/kzg.cu.
        // Index and vector size are checked in open. Launches use one stream.
        unsafe {
            let f = self.module.load_function("kzg_quotient")?;
            s.launch_builder(&f)
                .arg(&vector)
                .arg(&self.roots)
                .arg(&self.differences)
                .arg(&indices)
                .arg(&mut q)
                .arg(&mut contributions)
                .arg(&1i32)
                .launch(grid(N, 128))?;
            let f = self.module.load_function("kzg_quotient_diagonal")?;
            s.launch_builder(&f)
                .arg(&mut q)
                .arg(&contributions)
                .arg(&indices)
                .launch(grid(256, 256))?;
            let f = self.module.load_function("kzg_buckets")?;
            s.launch_builder(&f)
                .arg(&self.table)
                .arg(&q)
                .arg(&mut partial)
                .arg(&4096i32)
                .arg(&256i32)
                .arg(&4i32)
                .arg(&64i32)
                .arg(&1i32)
                .launch(grid(BUCKETS, 128))?;
            let f = self.module.load_function("kzg_reduce")?;
            let mut n = BUCKETS;
            while n > 1 {
                let mut reduced = s.alloc_zeros::<u8>(n.div_ceil(128) * POINT)?;
                s.launch_builder(&f)
                    .arg(&partial)
                    .arg(&mut reduced)
                    .arg(&(n as i32))
                    .launch(grid(n, 128))?;
                partial = reduced;
                n = n.div_ceil(128);
            }
            let f = self.module.load_function("kzg_normalize")?;
            s.launch_builder(&f)
                .arg(&partial)
                .arg(&mut out)
                .arg(&1i32)
                .launch(grid(1, 128))?;
        }
        let result = s.clone_dtoh(&out)?;
        s.synchronize()?;
        Ok(result)
    }
}

/// One private stream with a reusable SRS table. Requests serialize per computer.
pub struct Computer(Mutex<Device>);
impl Computer {
    pub fn new(include: &Path, ordinal: usize) -> std::result::Result<Self, String> {
        // Operator-supplied NVIDIA driver on the system loader path.
        if !unsafe { cudarc::driver::sys::is_culib_present() } {
            return Err("CUDA driver unavailable".into());
        }
        let ctx = CudaContext::new(ordinal).map_err(|e| e.to_string())?;
        let cap = ctx.compute_capability().map_err(|e| e.to_string())?;
        let module = ctx
            .load_module(source::compile(include, cap)?)
            .map_err(|e| e.to_string())?;
        let bases = opening_parameters()?;
        if bases.len() != N * 96 {
            return Err("invalid setup size".into());
        }
        Ok(Self(Mutex::new(
            Device::init(ctx, module, bases.to_vec()).map_err(|e| e.to_string())?,
        )))
    }
}
impl OpeningComputer for Computer {
    fn open(&self, evaluations: &[[u8; 32]], index: usize) -> Result<[u8; 48]> {
        if evaluations.len() != N || index >= N {
            return Err("invalid CUDA opening dimensions");
        }
        let modulus = Fr::MODULUS.to_bytes_be();
        let mut data = Vec::with_capacity(N * 32);
        for scalar in evaluations {
            if scalar.as_slice() >= modulus.as_slice() {
                return Err("invalid field element");
            }
            data.extend(scalar.iter().rev());
        }
        let device = self.0.lock().map_err(|_| "CUDA stream unavailable")?;
        let output = device
            .run(&data, index as i32)
            .map_err(|_| "CUDA opening failed")?;
        point(&output)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use malt_core::Profile;
    #[test]
    fn encoding() {
        let (roots, differences) = domain();
        assert_eq!(roots.len(), N * 32);
        assert_eq!(Fr::from_le_bytes_mod_order(&roots[..32]), Fr::ONE);
        for i in 1..N {
            let a = Fr::from_le_bytes_mod_order(&roots[i * 32..i * 32 + 32]);
            let b = Fr::from_le_bytes_mod_order(&differences[i * 32..i * 32 + 32]);
            assert_eq!((a - Fr::ONE) * b, Fr::ONE);
        }
        assert_eq!(point(&[0; 96]).unwrap()[0], 0xc0);
        assert!(point(&[255; 96]).is_err());
        let mut raw = opening_parameters().unwrap()[..96].to_vec();
        for v in raw.chunks_exact_mut(48) {
            v.reverse()
        }
        let mut canonical = opening_parameters().unwrap()[..48].to_vec();
        canonical[0] |= 0x80;
        let mut encoded = point(&raw).unwrap();
        encoded[0] &= !0x20;
        assert_eq!(&encoded[..], canonical);
    }
    #[test]
    #[ignore = "requires pinned ICICLE, NVIDIA GPU, driver and NVRTC"]
    fn device_smoke() {
        let include = std::env::var("MALT_CUDA_ICICLE_INCLUDE").unwrap();
        let cuda = Computer::new(Path::new(&include), 0).unwrap();
        let p = Profile::Kzg4096;
        for used in [0, 1, 127, 4096] {
            let mut cells = vec![vec![]; N];
            for (i, c) in cells.iter_mut().enumerate().take(used) {
                *c = i.to_be_bytes().to_vec()
            }
            let root = p.commit(&cells).unwrap();
            let prepared = p.prepare(&root, Arc::new(cells)).unwrap();
            for i in [0, 1, 127, 4095] {
                assert_eq!(
                    prepared.prove_with(&cuda, i).unwrap(),
                    prepared.open(i).unwrap()
                )
            }
        }
    }
}
