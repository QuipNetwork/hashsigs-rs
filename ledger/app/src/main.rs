// Adapted from LedgerHQ/app-boilerplate-rust, copyright 2023 Ledger SAS.
// Modifications copyright 2026 quip.network.
// SPDX-License-Identifier: AGPL-3.0-or-later

#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "hardware-tests")]
mod hardware;
#[cfg(feature = "memory-metrics")]
mod metrics;
mod review;
mod session;
#[cfg(feature = "emulator-signing")]
mod signing;
mod wallet;

use alloc::format;
use hashsigs_ledger_common as common;
use ledger_device_sdk::hash::{sha2::Sha2_256, HashInit};
use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::{self, init_comm, ApduHeader, Command, Reply};
use ledger_device_sdk::nbgl::{NbglGlyph, NbglHomeAndSettings, NbglSpinner};

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);
ledger_device_sdk::define_comm!(COMM);

#[cfg(not(any(feature = "hardware-tests", feature = "emulator-signing")))]
const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/crab_48x48.png", NBGL));
#[cfg(any(feature = "hardware-tests", feature = "emulator-signing"))]
const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("../app/glyphs/crab_48x48.png", NBGL));

#[repr(u16)]
#[derive(Clone, Copy)]
enum AppSW {
    Ok = 0x9000,
    Denied = 0x6985,
    BadState = 0x6986,
    BadData = 0x6A80,
    Locked = 0x6984,
    UnsupportedMode = 0x6A81,
    UnknownKey = 0x6A88,
    StorageFailure = 0x6581,
    WrongP1P2 = 0x6A86,
    UnsupportedInstruction = 0x6D00,
    InternalError = 0x6F00,
    #[cfg(feature = "emulator-signing")]
    Exhausted = 0x6A84,
}

impl From<AppSW> for Reply {
    fn from(sw: AppSW) -> Self {
        Reply(sw as u16)
    }
}

impl From<io::CommError> for AppSW {
    fn from(_: io::CommError) -> Self {
        Self::InternalError
    }
}

enum Instruction {
    #[cfg(feature = "emulator-signing")]
    SignBegin,
    #[cfg(feature = "emulator-signing")]
    SignFinalize,
    #[cfg(feature = "emulator-signing")]
    ReadSignature,
    #[cfg(feature = "signing-faults")]
    StopAfterReservation,
    #[cfg(feature = "signing-faults")]
    DeferReservation,
    #[cfg(feature = "signing-faults")]
    CommitDeferred,
    #[cfg(feature = "signing-faults")]
    ArmStorageFault,
    #[cfg(feature = "hardware-tests")]
    Hardware(hardware::Instruction),
    #[cfg(feature = "memory-metrics")]
    GetMetrics,
    GetVersion,
    GetAppName,
    GetProfile,
    GetInfo,
    CreateKey,
    GetPublicKey,
    GetState,
    Sha256 {
        confirm: bool,
    },
    BeginVerify,
    WriteVerify {
        offset: u16,
    },
    FinishVerify,
    Cancel,
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    fn try_from(header: ApduHeader) -> Result<Self, Self::Error> {
        match (header.ins, header.p1, header.p2) {
            #[cfg(feature = "emulator-signing")]
            (0x40, 0, 0) => Ok(Self::SignBegin),
            #[cfg(feature = "emulator-signing")]
            (0x42, 0, 0) => Ok(Self::SignFinalize),
            #[cfg(feature = "emulator-signing")]
            (0x43, 0, 0) => Ok(Self::ReadSignature),
            #[cfg(feature = "emulator-signing")]
            (0x40 | 0x42 | 0x43, _, _) => Err(AppSW::WrongP1P2),
            #[cfg(feature = "signing-faults")]
            (0xf6, 0, 0) => Ok(Self::StopAfterReservation),
            #[cfg(feature = "signing-faults")]
            (0xf7, 0, 0) => Ok(Self::DeferReservation),
            #[cfg(feature = "signing-faults")]
            (0xf8, 0, 0) => Ok(Self::CommitDeferred),
            #[cfg(feature = "signing-faults")]
            (0xf9, 0, 0) => Ok(Self::ArmStorageFault),
            #[cfg(feature = "signing-faults")]
            (0xf9, _, _) => Err(AppSW::WrongP1P2),
            #[cfg(feature = "hardware-tests")]
            (0xf1..=0xf5, _, _) => hardware::Instruction::try_from(header).map(Self::Hardware),
            #[cfg(feature = "memory-metrics")]
            (0xf0, 0, 0) => Ok(Self::GetMetrics),
            (0x03, 0, 0) => Ok(Self::GetVersion),
            (0x04, 0, 0) => Ok(Self::GetAppName),
            (0x05, 0, 0) => Ok(Self::GetProfile),
            (0x06, 0, 0) => Ok(Self::GetInfo),
            (0x30, 0, 0) => Ok(Self::CreateKey),
            (0x31, 0, 0) => Ok(Self::GetPublicKey),
            (0x32, 0, 0) => Ok(Self::GetState),
            (0x10, 0 | 1, 0) => Ok(Self::Sha256 {
                confirm: header.p1 == 1,
            }),
            (0x20, 0, 0) => Ok(Self::BeginVerify),
            (0x21, p1, p2) => Ok(Self::WriteVerify {
                offset: u16::from_be_bytes([p1, p2]),
            }),
            (0x22, 0, 0) => Ok(Self::FinishVerify),
            (0x23, 0, 0) => Ok(Self::Cancel),
            (0x03 | 0x04 | 0x05 | 0x06 | 0x10 | 0x20 | 0x22 | 0x23 | 0x30 | 0x31 | 0x32, _, _) => {
                Err(AppSW::WrongP1P2)
            }
            _ => Err(AppSW::UnsupportedInstruction),
        }
    }
}

#[no_mangle]
extern "C" fn sample_main(_arg0: u32) {
    #[cfg(feature = "memory-metrics")]
    metrics::init();
    let comm = init_comm(&COMM);
    #[cfg(not(feature = "hardware-tests"))]
    comm.set_expected_cla(0xE0);
    #[cfg(feature = "hardware-tests")]
    comm.set_expected_cla(0xE2);
    let mut home = NbglHomeAndSettings::new().glyph(&ICON).infos(
        if cfg!(feature = "hardware-tests") {
            "SHRINCS HW Check"
        } else if cfg!(feature = "emulator-signing") {
            "SHRINCS Sign Lab"
        } else {
            "SHRINCS Lab"
        },
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_AUTHORS"),
    );
    home.show_and_return();
    let mut verification = session::VerificationSession::new();
    let mut wallet = wallet::DeviceWallet::new();
    // NBGL borrows the spinner text; retain it until another screen replaces it.
    let mut spinner = NbglSpinner::new();

    loop {
        let command = comm.next_command();
        let instruction = match command.decode::<Instruction>() {
            Ok(instruction) => instruction,
            Err(error) => {
                let _ = comm.send(&[], error);
                continue;
            }
        };
        let reviewed = matches!(
            instruction,
            Instruction::Sha256 { confirm: true } | Instruction::CreateKey
        );
        #[cfg(feature = "hardware-tests")]
        let reviewed = reviewed || matches!(instruction, Instruction::Hardware(_));
        #[cfg(feature = "emulator-signing")]
        let reviewed = reviewed || matches!(instruction, Instruction::SignFinalize);
        // A measured-creation approval authorizes only the immediate matching
        // execute command; any other decoded command cancels that token.
        #[cfg(feature = "hardware-tests")]
        if !matches!(
            instruction,
            Instruction::Hardware(hardware::Instruction::Execute)
        ) {
            wallet.measurement_token = None;
        }
        match handle_command(
            command,
            instruction,
            &mut verification,
            &mut wallet,
            &mut spinner,
        ) {
            Ok(response) => {
                let _ = response.send(AppSW::Ok);
            }
            Err(error) => {
                let _ = comm.send(&[], error);
            }
        }
        if reviewed {
            home.show_and_return();
        }
    }
}

fn handle_command<'a>(
    command: Command<'a>,
    instruction: Instruction,
    verification: &mut session::VerificationSession,
    wallet: &mut wallet::DeviceWallet,
    spinner: &mut NbglSpinner,
) -> Result<io::CommandResponse<'a>, AppSW> {
    #[cfg(feature = "emulator-signing")]
    if wallet.signing.is_active()
        && matches!(
            instruction,
            Instruction::CreateKey | Instruction::BeginVerify | Instruction::Sha256 { .. }
        )
    {
        return Err(AppSW::BadState);
    }
    match instruction {
        #[cfg(feature = "emulator-signing")]
        Instruction::SignBegin => {
            if verification.is_active() {
                return Err(AppSW::BadState);
            }
            let token =
                wallet
                    .signing
                    .begin(command.get_data(), &wallet.wallet, &wallet.boot_nonce)?;
            let mut response = command.into_response();
            response.append(&token)?;
            Ok(response)
        }
        #[cfg(feature = "emulator-signing")]
        Instruction::SignFinalize => {
            if let Some(metadata) = wallet.signing.metadata(command.get_data())? {
                let mut response = command.into_response();
                response.append(&metadata)?;
                return Ok(response);
            }
            // Consume pending request before review: every failure clears it.
            let request = wallet.signing.take_pending(command.get_data())?;
            let leaf = signing::SigningSession::check_key(&wallet.wallet, &request.commitment)?;
            let detail = format!(
                "shrincs-256s-sha2\nKey {}\nOpaque digest, 32 bytes\n{}\nLeaf {} / 4",
                hex::encode(request.commitment),
                hex::encode(request.digest),
                leaf
            );
            let comm = command.into_comm();
            if !review::show(comm, "Sign SHRINCS digest?", &detail, "Sign", "Reject") {
                return Err(AppSW::Denied);
            }
            let (leaf, envelope) = wallet.sign(&request, comm, spinner)?;
            let token = request.token;
            wallet.signing.complete(request, leaf, envelope);
            let metadata = wallet
                .signing
                .metadata(&token)?
                .ok_or(AppSW::InternalError)?;
            let mut response = comm.begin_response();
            response.append(&metadata)?;
            Ok(response)
        }
        #[cfg(feature = "emulator-signing")]
        Instruction::ReadSignature => {
            let (prefix, chunk) = wallet.signing.read(command.get_data())?;
            let mut response = command.into_response();
            response.append(&prefix)?;
            response.append(chunk)?;
            Ok(response)
        }
        #[cfg(feature = "signing-faults")]
        Instruction::StopAfterReservation => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            if verification.is_active()
                || wallet.signing.is_active()
                || wallet.storage_fault.is_some()
            {
                return Err(AppSW::BadState);
            }
            wallet.stop_after_reservation = true;
            Ok(command.into_response())
        }
        #[cfg(feature = "signing-faults")]
        Instruction::DeferReservation => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            if verification.is_active()
                || wallet.signing.is_active()
                || wallet.storage_fault.is_some()
            {
                return Err(AppSW::BadState);
            }
            wallet.defer_reservation = true;
            Ok(command.into_response())
        }
        #[cfg(feature = "signing-faults")]
        Instruction::CommitDeferred => {
            // A ready signature and its token are required. The experimental
            // host sends this only after retaining the exported signature.
            if wallet.signing.metadata(command.get_data())?.is_none() {
                return Err(AppSW::BadState);
            }
            wallet.commit_deferred()?;
            Ok(command.into_response())
        }
        #[cfg(feature = "signing-faults")]
        Instruction::ArmStorageFault => {
            if verification.is_active() || wallet.signing.is_active() {
                return Err(AppSW::BadState);
            }
            wallet.arm_storage_fault(command.get_data())?;
            Ok(command.into_response())
        }
        #[cfg(feature = "hardware-tests")]
        Instruction::Hardware(instruction) => {
            hardware::handle(command, instruction, verification, wallet, spinner)
        }
        #[cfg(feature = "memory-metrics")]
        Instruction::GetMetrics => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            let mut response = command.into_response();
            response.append(&metrics::report())?;
            Ok(response)
        }
        Instruction::GetAppName | Instruction::GetVersion => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            let mut response = command.into_response();
            match instruction {
                Instruction::GetAppName => {
                    response.append(env!("CARGO_PKG_NAME").as_bytes())?;
                    #[cfg(feature = "memory-metrics")]
                    response.append(b"-metrics")?;
                }
                _ => {
                    let mut version = [0u8; 3];
                    for (slot, part) in version.iter_mut().zip(env!("CARGO_PKG_VERSION").split('.'))
                    {
                        *slot = part.parse().map_err(|_| AppSW::InternalError)?;
                    }
                    response.append(&version)?;
                }
            }
            Ok(response)
        }
        Instruction::GetProfile => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            let mut response = command.into_response();
            response.append(&[2])?;
            response.append(&(session::MAX_ENVELOPE as u16).to_be_bytes())?;
            response.append(&hashsigs_rs::shrincs::PROFILE_ID)?;
            response.append(hashsigs_rs::shrincs::PROFILE_NAME.as_bytes())?;
            Ok(response)
        }
        Instruction::GetInfo => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            let mut response = command.into_response();
            response.append(&[2, 0, 1])?;
            let capabilities: u32 = if cfg!(feature = "emulator-signing") {
                7
            } else {
                3
            };
            response.append(&capabilities.to_be_bytes())?;
            response.append(&hashsigs_rs::shrincs::PROFILE_ID)?;
            response.append(&wallet.boot_nonce)?;
            response.append(&common::CAPACITY.to_be_bytes())?;
            for value in [
                32,
                session::MAX_ENVELOPE as u16,
                common::PUBLIC_LEN as u16,
                common::MAX_CHUNK as u16,
                1,
            ] {
                response.append(&value.to_be_bytes())?;
            }
            Ok(response)
        }
        Instruction::GetState => {
            if !command.get_data().is_empty() {
                return Err(AppSW::BadData);
            }
            let mut response = command.into_response();
            #[allow(unused_mut)]
            let mut state = wallet.wallet.state_bytes(verification.is_active());
            #[cfg(feature = "emulator-signing")]
            wallet.signing.write_state(&mut state);
            response.append(&state)?;
            Ok(response)
        }
        Instruction::GetPublicKey => {
            let (prefix, chunk) = wallet.public_chunk(command.get_data())?;
            let mut response = command.into_response();
            response.append(&prefix)?;
            response.append(chunk)?;
            Ok(response)
        }
        Instruction::CreateKey => {
            wallet.check_create(command.get_data(), verification.is_active())?;
            // All parameters are now fixed; the UI never reads the APDU buffer.
            let comm = command.into_comm();
            if !review::show(
                comm,
                "Create SHRINCS key?",
                "Experimental key\n4 signatures\nLosing app state means a new public key",
                "Create key",
                "Reject",
            ) {
                return Err(AppSW::Denied);
            }
            wallet.create(comm, spinner)?;
            let id = wallet.wallet.identity().ok_or(AppSW::InternalError)?;
            let detail = format!("Commitment\n{}", hex::encode(id.commitment));
            // Both buttons acknowledge an already durable identity; neither can
            // undo creation. Recovery after a lost reply uses GET_STATE.
            review::show(comm, "Key created", &detail, "Done", "Close");
            let mut response = comm.begin_response();
            response.append(&id.commitment)?;
            response.append(&(common::PUBLIC_LEN as u16).to_be_bytes())?;
            Ok(response)
        }
        Instruction::BeginVerify => {
            let id = verification.begin(command.get_data())?;
            let mut response = command.into_response();
            response.append(&id)?;
            Ok(response)
        }
        Instruction::WriteVerify { offset } => {
            let received = verification.write(offset, command.get_data())?;
            let mut response = command.into_response();
            response.append(&received)?;
            Ok(response)
        }
        Instruction::FinishVerify => {
            let result = verification.finish(command.get_data())?;
            let mut response = command.into_response();
            response.append(&[result])?;
            Ok(response)
        }
        Instruction::Cancel => {
            verification.cancel(command.get_data())?;
            #[cfg(feature = "emulator-signing")]
            wallet.signing.cancel();
            #[cfg(feature = "signing-faults")]
            {
                wallet.stop_after_reservation = false;
                wallet.defer_reservation = false;
                wallet.storage_fault = None;
            }
            Ok(command.into_response())
        }
        Instruction::Sha256 { confirm } => {
            if verification.is_active() {
                return Err(AppSW::BadState);
            }
            let data = command.get_data();
            let length = data.len();
            let mut digest = [0u8; 32];
            Sha2_256::new()
                .hash(data, &mut digest)
                .map_err(|_| AppSW::InternalError)?;

            // Freeze the digest before entering the UI; no secret keys or signing are involved.
            let mut response = if confirm {
                let mut hex_digest = [0u8; 64];
                hex::encode_to_slice(digest, &mut hex_digest).map_err(|_| AppSW::InternalError)?;
                let hex_digest =
                    core::str::from_utf8(&hex_digest).map_err(|_| AppSW::InternalError)?;
                let detail = format!("{} bytes\nSHA-256\n{}", length, hex_digest);
                let comm = command.into_comm();
                if !review::show(comm, "Approve test hash?", &detail, "Approve", "Reject") {
                    return Err(AppSW::Denied);
                }
                comm.begin_response()
            } else {
                command.into_response()
            };
            response.append(&digest)?;
            Ok(response)
        }
    }
}
