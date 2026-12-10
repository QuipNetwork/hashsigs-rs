//! Public-fixture SHA-256/Keccak-256 and capacity-N stateful-root workloads.
//! Mirrors both 256s UXMSS profiles; never reads wallet secrets or NVM.
use crate::AppSW;
use alloc::vec;
#[cfg(target_os = "apex_p")]
use ledger_device_sdk::hash::{sha2::Sha2_256, sha3::Keccak256 as LedgerKeccak256, HashInit};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

pub const MAX_HASHES: u16 = 4096;
pub const MAX_LEAVES: u16 = 16;

#[cfg(target_os = "apex_p")]
#[inline(always)]
fn sdk_hash<H: HashInit>(
    parts: &[&[u8]],
    packed: Option<&[u8]>,
    output: &mut [u8; 32],
) -> Result<(), AppSW> {
    let mut hasher = H::new();
    if let Some(input) = packed {
        hasher
            .hash(input, output)
            .map_err(|_| AppSW::InternalError)?;
    } else {
        for part in parts {
            hasher.update(part).map_err(|_| AppSW::InternalError)?;
        }
        hasher.finalize(output).map_err(|_| AppSW::InternalError)?;
    }
    Ok(())
}

// Monomorphize the backend choice outside the measured loop. Packed modes
// concatenate short preimages in 128 stack bytes; the 2097-byte leaf public
// compression streams its parts, avoiding an extra large temporary buffer.
#[inline(never)]
fn hash<const MODE: u8>(parts: &[&[u8]]) -> Result<[u8; 32], AppSW> {
    let mut output = [0; 32];
    let mut packed = [0; 128];
    let size: usize = parts.iter().map(|p| p.len()).sum();
    let use_packed = matches!(MODE, 2 | 3 | 6 | 7) && size <= packed.len();
    if use_packed {
        let mut offset = 0;
        for part in parts {
            packed[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
    }
    if MODE == 0 || MODE == 3 {
        let mut hasher = Sha256::new();
        if use_packed {
            hasher.update(&packed[..size]);
        } else {
            for part in parts {
                hasher.update(part);
            }
        }
        output.copy_from_slice(&hasher.finalize());
    } else if MODE == 4 || MODE == 7 {
        let mut hasher = Keccak256::new();
        if use_packed {
            hasher.update(&packed[..size]);
        } else {
            for part in parts {
                hasher.update(part);
            }
        }
        output.copy_from_slice(&hasher.finalize());
    } else {
        #[cfg(not(target_os = "apex_p"))]
        return Err(AppSW::UnsupportedInstruction);
        #[cfg(target_os = "apex_p")]
        {
            let input = if use_packed {
                Some(&packed[..size])
            } else {
                None
            };
            if MODE == 5 || MODE == 6 {
                sdk_hash::<LedgerKeccak256>(parts, input, &mut output)?;
            } else {
                sdk_hash::<Sha2_256>(parts, input, &mut output)?;
            }
        }
    }
    Ok(output)
}

#[inline(never)]
fn leaf<const MODE: u8>(sk: &[u8; 32], pk: &[u8; 32], index: u32) -> Result<[u8; 32], AppSW> {
    let mut endpoints = vec![[0u8; 32]; 64];
    for (chain, endpoint) in endpoints.iter_mut().enumerate() {
        let chain = chain as u32;
        let mut value = hash::<MODE>(&[
            b"uxmss-wots-chain-secret",
            sk,
            pk,
            &index.to_be_bytes(),
            &chain.to_be_bytes(),
        ])?;
        for step in 0..15u32 {
            let mut address = [0; 32];
            address[20..24].copy_from_slice(&index.to_be_bytes());
            address[24..28].copy_from_slice(&chain.to_be_bytes());
            address[28..32].copy_from_slice(&step.to_be_bytes());
            value = hash::<MODE>(&[b"uxmss-wots-chain", pk, &address, &value])?;
        }
        *endpoint = value;
    }
    hash::<MODE>(&[
        b"uxmss-wots-pk",
        pk,
        &index.to_be_bytes(),
        endpoints.as_flattened(),
    ])
}

#[inline(never)]
pub fn run<const MODE: u8>(
    kind: u8,
    count: u16,
    seed: &[u8; 32],
    mut poll: impl FnMut(),
) -> Result<([u8; 32], u32, u32), AppSW> {
    if count == 0 {
        return Ok((*seed, 0, 0));
    }
    if kind == 0 {
        let mut value = *seed;
        let mut polls = 0;
        for iteration in 0..u32::from(count) {
            let mut address = [0; 32];
            address[20..24].copy_from_slice(&1u32.to_be_bytes());
            address[28..32].copy_from_slice(&iteration.to_be_bytes());
            value = hash::<MODE>(&[b"uxmss-wots-chain", seed, &address, &value])?;
            if (iteration + 1) % 128 == 0 {
                polls += 1;
                poll();
            }
        }
        Ok((value, u32::from(count), polls))
    } else {
        let sk = hash::<MODE>(&[b"shrincs-stateful-sk-seed", seed, b""])?;
        let pk = hash::<MODE>(&[b"shrincs-stateful-pk-seed", seed, b""])?;
        let mut right = hash::<MODE>(&[b"uxmss-empty-tail", &pk, &u32::from(count).to_be_bytes()])?;
        for index in (1..=u32::from(count)).rev() {
            let left = leaf::<MODE>(&sk, &pk, index)?;
            right = hash::<MODE>(&[b"uxmss-node", &pk, &index.to_be_bytes(), &left, &right])?;
            poll();
        }
        Ok((right, 3 + 1026 * u32::from(count), u32::from(count)))
    }
}
