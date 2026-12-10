// SPDX-License-Identifier: AGPL-3.0-or-later
//! Public-input performance experiment. No derivation, signing, or app NVM.
#![no_std]
#![no_main]
extern crate alloc;

#[path = "../../app/src/metrics.rs"]
mod metrics;
#[path = "../../app/src/review.rs"]
#[allow(dead_code)]
mod review;
mod workload;

use ledger_device_sdk::{
    include_gif,
    io::{self, init_comm, ApduHeader, Command, Reply},
    nbgl::{NbglGlyph, NbglHomeAndSettings},
};

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);
ledger_device_sdk::define_comm!(COMM);
const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("../app/glyphs/crab_48x48.png", NBGL));

#[cfg(feature = "hardware-tests")]
compile_error!("speed-bench has no hardware wallet test interface");

#[repr(u16)]
#[derive(Clone, Copy)]
enum AppSW {
    Ok = 0x9000,
    BadState = 0x6986,
    BadData = 0x6a80,
    WrongP1P2 = 0x6a86,
    UnsupportedInstruction = 0x6d00,
    InternalError = 0x6f00,
}
impl From<AppSW> for Reply {
    fn from(value: AppSW) -> Self {
        Self(value as u16)
    }
}
impl From<io::CommError> for AppSW {
    fn from(_: io::CommError) -> Self {
        Self::InternalError
    }
}
enum Instruction {
    Version,
    Name,
    Info,
    Metrics,
    Run,
}
impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;
    fn try_from(h: ApduHeader) -> Result<Self, AppSW> {
        if h.p1 != 0 || h.p2 != 0 {
            return Err(AppSW::WrongP1P2);
        }
        match h.ins {
            3 => Ok(Self::Version),
            4 => Ok(Self::Name),
            6 => Ok(Self::Info),
            0xf0 => Ok(Self::Metrics),
            0x10 => Ok(Self::Run),
            _ => Err(AppSW::UnsupportedInstruction),
        }
    }
}

#[inline(never)]
fn handle<'a>(
    command: Command<'a>,
    instruction: Instruction,
) -> Result<io::CommandResponse<'a>, AppSW> {
    if matches!(instruction, Instruction::Run) {
        let data = command.get_data();
        if data.len() != 36 || data[0] > 7 || data[1] > 1 {
            return Err(AppSW::BadData);
        }
        let mode = data[0];
        let kind = data[1];
        let count = u16::from_be_bytes([data[2], data[3]]);
        if count
            > if kind == 0 {
                workload::MAX_HASHES
            } else {
                workload::MAX_LEAVES
            }
        {
            return Err(AppSW::BadData);
        }
        let mut seed = [0; 32];
        seed.copy_from_slice(&data[4..]);
        let comm = command.into_comm();
        let poll = || review::busy_event(comm);
        let (digest, hashes, polls) = match mode {
            0 => workload::run::<0>(kind, count, &seed, poll),
            1 => workload::run::<1>(kind, count, &seed, poll),
            2 => workload::run::<2>(kind, count, &seed, poll),
            3 => workload::run::<3>(kind, count, &seed, poll),
            4 => workload::run::<4>(kind, count, &seed, poll),
            5 => workload::run::<5>(kind, count, &seed, poll),
            6 => workload::run::<6>(kind, count, &seed, poll),
            7 => workload::run::<7>(kind, count, &seed, poll),
            _ => unreachable!(),
        }?;
        let mut response = comm.begin_response();
        response.append(&[mode, kind])?;
        response.append(&count.to_be_bytes())?;
        response.append(&digest)?;
        response.append(&hashes.to_be_bytes())?;
        response.append(&polls.to_be_bytes())?;
        Ok(response)
    } else {
        if !command.get_data().is_empty() {
            return Err(AppSW::BadData);
        }
        let mut response = command.into_response();
        match instruction {
            Instruction::Version => {
                response.append(&[0, 3, 0])?;
            }
            Instruction::Name => {
                response.append(env!("CARGO_PKG_NAME").as_bytes())?;
            }
            Instruction::Info => {
                response.append(&[3, env!("SPEED_OPT").as_bytes()[0]])?;
                response.append(&workload::MAX_HASHES.to_be_bytes())?;
                response.append(&workload::MAX_LEAVES.to_be_bytes())?;
                response.append(&[0xff])?; // Eight explicit backend IDs, including SDK Keccak.
                response.append(env!("SPEED_SOURCE_ID").as_bytes())?;
            }
            Instruction::Metrics => {
                response.append(&metrics::report())?;
            }
            _ => unreachable!(),
        }
        Ok(response)
    }
}

#[no_mangle]
extern "C" fn sample_main(_arg0: u32) {
    metrics::init();
    let comm = init_comm(&COMM);
    comm.set_expected_cla(0xe5);
    let mut home = NbglHomeAndSettings::new()
        .glyph(&ICON)
        .tagline("Public SHA-256 / Keccak benchmarks. No wallet keys or storage.")
        .infos(
            "SHRINCS Speed",
            concat!("0.3.0 / opt ", env!("SPEED_OPT")),
            env!("CARGO_PKG_AUTHORS"),
        );
    home.show_and_return();
    loop {
        let command = comm.next_command();
        let instruction = match command.decode::<Instruction>() {
            Ok(value) => value,
            Err(error) => {
                let _ = comm.send(&[], error);
                continue;
            }
        };
        match handle(command, instruction) {
            Ok(response) => {
                let _ = response.send(AppSW::Ok);
            }
            Err(error) => {
                let _ = comm.send(&[], error);
            }
        }
    }
}
