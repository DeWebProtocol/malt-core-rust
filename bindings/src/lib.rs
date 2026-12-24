//! C and wasm32 byte interface. A caller exclusively owns each context.
//! See include/malt.h for the pointer lifetime and operation contracts.
#![deny(unsafe_op_in_unsafe_fn)]
use malt_core::{
    host::{Computer, Verdict},
    json::{self, Bytes},
    query::{self, Verification},
    wire, Coordinate, Descriptor, Profile, Result,
};
use std::ptr;

#[derive(Default)]
pub struct Context {
    computer: Computer,
    args: [Option<Vec<u8>>; 2],
    output: Vec<u8>,
}
fn handle(raw: &[u8]) -> Result<&str> {
    if raw.is_empty() || raw.len() > 20 {
        return Err("invalid handle");
    }
    std::str::from_utf8(raw).map_err(|_| "invalid handle")
}

fn verify(input: &[u8]) -> Result<Vec<u8>> {
    let result =
        json::decode::<Verification>(input).and_then(|v| query::verify(&v.request, &v.result));
    json::encode(&Verdict {
        profile: query::PATH_PROFILE,
        valid: result.is_ok(),
        error: result.err(),
    })
}
fn derive(profile: &[u8], label: &[u8]) -> Result<Vec<u8>> {
    let p = Profile::Ipa256; // VC selection does not enter label derivation.
    let d = match profile {
        [1] if label.len() == 8 => Descriptor::list(p),
        [1] => Descriptor::direct_map(p),
        [2] => Descriptor::map(p),
        _ => return Err("invalid derivation profile"),
    };
    let value = match d.coordinate(label)? {
        Coordinate::Key(k) => serde_json::json!({"kind":"key","key":Bytes(k.to_vec())}),
        Coordinate::Index(i) => serde_json::json!({"kind":"index","index":i.to_string()}),
    };
    json::encode(&value)
}
fn run(computer: &mut Computer, op: u32, args: &[Option<Vec<u8>>; 2]) -> Result<Vec<u8>> {
    let a = args[0].as_deref();
    let b = args[1].as_deref();
    match (op, a, b) {
        (1, Some(state), None) => computer.prepare(state),
        (2, Some(base), Some(state)) => computer.update(base, state),
        (3, Some(state), None) => computer.create(state),
        (4, Some(candidate), None) => computer.import(candidate),
        (5, Some(id), Some(delta)) => computer.apply(handle(id)?, delta),
        (6, Some(id), None) => computer.export(handle(id)?),
        (7, Some(id), None) => {
            computer.discard(handle(id)?)?;
            Ok(vec![])
        }
        (8, None, None) => {
            computer.clear();
            Ok(vec![])
        }
        (9, Some(batch), None) => Ok(computer.validate_batch(batch)?.into_bytes()),
        (10, Some(batch), Some(receipt)) => {
            Ok(computer.validate_receipt(batch, receipt)?.into_bytes())
        }
        (11, Some(data), None) => verify(data),
        (12, Some(profile), Some(label)) => derive(profile, label),
        (13 | 14, Some(id), Some(data)) => {
            let writer = computer.0.get(handle(id)?)?;
            let req: query::Request = json::decode(data)?;
            if req.validate()? != *writer.root() {
                return Err("request root differs from handle");
            }
            let response = writer.execution().execute(&req, writer.nodes())?;
            if op == 13 {
                json::encode(&response)
            } else {
                wire::encode(&req, &response)
            }
        }
        (15, Some(data), Some(proof)) => {
            let req = json::decode(data)?;
            wire::verify(&req, proof)?;
            Ok(vec![])
        }
        #[cfg(all(target_family = "wasm", feature = "wasm-kzg-precompute"))]
        (16, None, None) => json::encode(&serde_json::json!({
            "format": "malt.kzg4096.shifted-12",
            "length": malt_core::wasm_kzg::TABLE_BYTES,
            "sha256": malt_core::wasm_kzg::TABLE_SHA256,
            "installed": malt_core::wasm_kzg::installed(),
        })),
        _ => Err("unknown operation or wrong arguments"),
    }
}

#[no_mangle]
pub extern "C" fn malt_abi() -> u32 {
    1
}
#[no_mangle]
pub extern "C" fn malt_new() -> *mut Context {
    Box::into_raw(Box::default())
}

#[cfg(all(target_family = "wasm", feature = "wasm-kzg-precompute"))]
#[no_mangle]
pub extern "C" fn malt_new_kzg() -> *mut Context {
    Box::into_raw(Box::new(Context {
        computer: Computer::for_profile(Profile::Kzg4096),
        ..Context::default()
    }))
}

/// Select the IPA execution policy once for the lifetime of the Worker.
#[cfg(target_family = "wasm")]
#[no_mangle]
pub extern "C" fn malt_new_ipa(profile: u32) -> *mut Context {
    use malt_core::{Execution, IpaProfile, KzgProfile};
    let ipa = match profile {
        0 => IpaProfile::Direct,
        1 => IpaProfile::Compact,
        2 => IpaProfile::Fast,
        _ => return ptr::null_mut(),
    };
    let Ok(execution) = Execution::new(ipa, KzgProfile::Direct) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(Context {
        computer: Computer::with_execution(Profile::Ipa256, execution),
        ..Context::default()
    }))
}

/// # Safety
/// Pass null or a live context from a constructor with no other outstanding accesses.
/// Write exactly len bytes before calling malt_call. Do not free the buffer.
#[no_mangle]
pub unsafe extern "C" fn malt_input(ctx: *mut Context, slot: u32, len: u32) -> *mut u8 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return ptr::null_mut();
    };
    ctx.output = Vec::new();
    let len = len as usize;
    if slot >= 2 || ctx.args[slot as usize].is_some() {
        ctx.args = Default::default();
        return ptr::null_mut();
    }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len.max(1)).is_err() {
        ctx.args = Default::default();
        return ptr::null_mut();
    }
    bytes.resize(len, 0);
    ctx.args[slot as usize].insert(bytes).as_mut_ptr()
}

/// # Safety
/// Pass null or an exclusively held live context. All input buffers expire here.
#[no_mangle]
pub unsafe extern "C" fn malt_call(ctx: *mut Context, op: u32) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return -1;
    };
    let args = std::mem::take(&mut ctx.args);
    #[cfg(all(target_family = "wasm", feature = "wasm-kzg-precompute"))]
    let result = match (op, args) {
        (17, [Some(bytes), None]) => malt_core::wasm_kzg::install(bytes).map(|()| Vec::new()),
        (_, args) => run(&mut ctx.computer, op, &args),
    };
    #[cfg(not(all(target_family = "wasm", feature = "wasm-kzg-precompute")))]
    let result = run(&mut ctx.computer, op, &args);
    // Native Vec sizes can exceed the length field in ABI 1.
    match result.and_then(|value| {
        u32::try_from(value.len()).map_err(|_| "output exceeds ABI length")?;
        Ok(value)
    }) {
        Ok(value) => {
            ctx.output = value;
            0
        }
        Err(msg) => {
            ctx.output = msg.as_bytes().to_vec();
            1
        }
    }
}
/// # Safety
/// Pass null or a live context. Returned data expires on the next mutation or free.
#[no_mangle]
pub unsafe extern "C" fn malt_output(ctx: *const Context) -> *const u8 {
    unsafe { ctx.as_ref() }.map_or(ptr::null(), |c| c.output.as_ptr())
}
/// # Safety
/// Pass null or a live context without concurrent access.
#[no_mangle]
pub unsafe extern "C" fn malt_size(ctx: *const Context) -> u32 {
    unsafe { ctx.as_ref() }.map_or(0, |c| c.output.len() as u32)
}
/// # Safety
/// Pass null or the unique, live pointer from malt_new exactly once.
#[no_mangle]
pub unsafe extern "C" fn malt_free(ctx: *mut Context) {
    if !ctx.is_null() {
        drop(unsafe { Box::from_raw(ctx) })
    }
}
