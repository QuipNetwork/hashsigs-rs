// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::AppSW;
use hashsigs_ledger_common::{
    self as common, Block, Crypto, Error, State, Storage, Wallet, RECORD_LEN,
};
use hashsigs_rs::profiles::selected::{SelectedProfile, NUM_CHAINS, NUM_LAYERS};
use hashsigs_rs::shrincs::{Keys, ShrincsSigner};
use ledger_device_sdk::{io::Comm, nbgl::NbglSpinner, random::rand_bytes, NVMData};
use zeroize::Zeroizing;

unsafe extern "C" {
    fn wallet_app_key(out: *mut u8) -> u32;
    fn wallet_hmac(key: *const u8, data: *const u8, len: u32, out: *mut u8) -> u32;
    fn wallet_nvm_write(dst: *mut u8, src: *const u8) -> u32;
}

pub struct DeviceCrypto;
impl Crypto for DeviceCrypto {
    fn hmac(&self, key: &[u8; 32], data: &[u8], out: &mut [u8; 32]) -> Result<(), Error> {
        // C validates status and erases its keyed context on every return path.
        if unsafe {
            wallet_hmac(
                key.as_ptr(),
                data.as_ptr(),
                data.len() as u32,
                out.as_mut_ptr(),
            )
        } == 0
        {
            Ok(())
        } else {
            Err(Error::Crypto)
        }
    }
}

#[repr(C, align(512))]
struct Page([u8; RECORD_LEN]);
#[repr(C)]
struct Pages {
    marker: Page,
    payload: Page,
}
#[link_section = ".nvm_data"]
static mut WALLET_NVM: NVMData<Pages> = NVMData::new(Pages {
    marker: Page([0; RECORD_LEN]),
    payload: Page([0; RECORD_LEN]),
});

struct DeviceStorage;

#[cfg(feature = "signing-faults")]
#[derive(Clone, Copy)]
pub enum StorageFault {
    Stop(u8),
    Prefix {
        write: u8,
        length: usize,
        fail: bool,
    },
}

// Model a prefix write by committing an old/new merged block through the real
// emulator storage adapter. This is NOT an interruption inside a flash syscall.
#[cfg(feature = "signing-faults")]
struct FaultStorage {
    fault: StorageFault,
    writes: u8,
}
#[cfg(feature = "signing-faults")]
impl Storage for FaultStorage {
    fn read(&self, block: Block, out: &mut [u8; RECORD_LEN]) {
        DeviceStorage.read(block, out);
    }
    fn write(&mut self, block: Block, data: &[u8; RECORD_LEN]) -> Result<(), Error> {
        self.writes += 1;
        if let StorageFault::Prefix {
            write,
            length,
            fail,
        } = self.fault
        {
            if self.writes == write {
                let mut merged = Zeroizing::new([0; RECORD_LEN]);
                DeviceStorage.read(block, &mut merged);
                merged[..length].copy_from_slice(&data[..length]);
                DeviceStorage.write(block, &merged)?;
                return if fail { Err(Error::Storage) } else { Ok(()) };
            }
        }
        DeviceStorage.write(block, data)
    }
}

// Deliberately unsafe control, compiled only into the disposable fault ELF.
// Reservation writes/readbacks go to RAM until the test harness acknowledges
// exported output with F8. Stopping before F8 models output-before-persistence.
#[cfg(feature = "signing-faults")]
struct DeferredStorage {
    marker: Zeroizing<[u8; RECORD_LEN]>,
    payload: Zeroizing<[u8; RECORD_LEN]>,
}
#[cfg(feature = "signing-faults")]
impl DeferredStorage {
    fn snapshot() -> Self {
        let mut value = Self {
            marker: Zeroizing::new([0; RECORD_LEN]),
            payload: Zeroizing::new([0; RECORD_LEN]),
        };
        DeviceStorage.read(Block::Marker, &mut value.marker);
        DeviceStorage.read(Block::Payload, &mut value.payload);
        value
    }
}
#[cfg(feature = "signing-faults")]
impl Storage for DeferredStorage {
    fn read(&self, block: Block, out: &mut [u8; RECORD_LEN]) {
        out.copy_from_slice(match block {
            Block::Marker => &self.marker[..],
            Block::Payload => &self.payload[..],
        });
    }
    fn write(&mut self, block: Block, data: &[u8; RECORD_LEN]) -> Result<(), Error> {
        match block {
            Block::Marker => self.marker.copy_from_slice(data),
            Block::Payload => self.payload.copy_from_slice(data),
        }
        Ok(())
    }
}

impl DeviceStorage {
    fn address(block: Block) -> *mut u8 {
        // NVMData applies the SDK's RWPI/PIC translation. No reference survives
        // the syscall; volatile reads below force actual flash readback.
        unsafe {
            let pages = (&mut *core::ptr::addr_of_mut!(WALLET_NVM)).get_mut() as *mut Pages;
            match block {
                Block::Marker => core::ptr::addr_of_mut!((*pages).marker.0).cast(),
                Block::Payload => core::ptr::addr_of_mut!((*pages).payload.0).cast(),
            }
        }
    }
}
impl Storage for DeviceStorage {
    fn read(&self, block: Block, out: &mut [u8; RECORD_LEN]) {
        let address = Self::address(block);
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile(address.add(i)) };
        }
    }
    fn write(&mut self, block: Block, data: &[u8; RECORD_LEN]) -> Result<(), Error> {
        #[cfg(feature = "hardware-tests")]
        crate::hardware::nvm_write();
        if unsafe { wallet_nvm_write(Self::address(block), data.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(Error::Storage)
        }
    }
}

pub struct DeviceWallet {
    #[cfg(feature = "emulator-signing")]
    pub signing: crate::signing::SigningSession,
    #[cfg(feature = "signing-faults")]
    pub stop_after_reservation: bool,
    #[cfg(feature = "signing-faults")]
    pub defer_reservation: bool,
    #[cfg(feature = "signing-faults")]
    pub storage_fault: Option<StorageFault>,
    #[cfg(feature = "signing-faults")]
    deferred: Option<alloc::boxed::Box<DeferredStorage>>,
    #[cfg(feature = "hardware-tests")]
    pub measurement_token: Option<Zeroizing<[u8; 16]>>,
    app_key: Zeroizing<[u8; 32]>,
    pub wallet: Wallet,
    pub boot_nonce: [u8; 16],
}
impl DeviceWallet {
    // Startup derivation/reload scratch must not live in the main loop's frame.
    #[inline(never)]
    pub fn new() -> Self {
        let mut app_key = Zeroizing::new([0; 32]);
        let mut boot_nonce = [0; 16];
        rand_bytes(&mut boot_nonce);
        let derived = unsafe { wallet_app_key(app_key.as_mut_ptr()) } == 0 && *app_key != [0; 32];
        let wallet = if derived && boot_nonce != [0; 16] {
            Wallet::load(&DeviceStorage, &DeviceCrypto, &app_key)
        } else {
            Wallet::locked()
        };
        Self {
            #[cfg(feature = "emulator-signing")]
            signing: crate::signing::SigningSession::new(),
            #[cfg(feature = "signing-faults")]
            stop_after_reservation: false,
            #[cfg(feature = "signing-faults")]
            defer_reservation: false,
            #[cfg(feature = "signing-faults")]
            storage_fault: None,
            #[cfg(feature = "signing-faults")]
            deferred: None,
            #[cfg(feature = "hardware-tests")]
            measurement_token: None,
            app_key,
            wallet,
            boot_nonce,
        }
    }

    pub fn check_create(&self, data: &[u8], verifying: bool) -> Result<(), AppSW> {
        if data.len() != 36 {
            return Err(AppSW::BadData);
        }
        if self.wallet.state() == State::Locked {
            return Err(AppSW::Locked);
        }
        if data[..32] != hashsigs_rs::shrincs::PROFILE_ID
            || data[32..] != common::CAPACITY.to_be_bytes()
        {
            return Err(AppSW::UnsupportedMode);
        }
        if self.wallet.state() != State::Empty || verifying {
            return Err(AppSW::BadState);
        }
        Ok(())
    }

    /// Called only after device approval; no host seed/generation input exists.
    // Keep creation-only temporaries out of the always-live command loop.
    #[inline(never)]
    pub fn create<const N: usize>(
        &mut self,
        comm: &mut Comm<N>,
        spinner: &mut NbglSpinner,
    ) -> Result<(), AppSW> {
        let mut generation = [0; 32];
        rand_bytes(&mut generation);
        let keys = self.generate(&generation, comm, spinner)?;
        spinner.show("Storing SHRINCS key");
        self.wallet
            .install(
                &mut DeviceStorage,
                &DeviceCrypto,
                &self.app_key,
                &generation,
                &keys,
            )
            .map_err(|error| match error {
                Error::Storage => AppSW::StorageFailure,
                _ => AppSW::InternalError,
            })
    }

    // This frame must be released before install/validation and the final UI.
    // The normal build has one caller, so LTO would otherwise inline it.
    #[inline(never)]
    fn generate<const N: usize>(
        &self,
        generation: &[u8; 32],
        comm: &mut Comm<N>,
        spinner: &mut NbglSpinner,
    ) -> Result<Keys, AppSW> {
        #[cfg(feature = "hardware-tests")]
        crate::hardware::reset_progress();
        spinner.show("Deriving SHRINCS seed");
        let seed = common::keygen_seed(&DeviceCrypto, &self.app_key, generation)
            .map_err(|_| AppSW::InternalError)?;
        spinner.show("Generating SHRINCS key");
        // Full hybrid generation, including the real SPHINCS+C hypertree root.
        let mut completed = 0u32;
        let (keys, _) = ShrincsSigner::keygen_with_progress::<
            SelectedProfile,
            NUM_CHAINS,
            NUM_LAYERS,
        >(&seed[..], common::CAPACITY, || {
            completed += 1;
            #[cfg(feature = "hardware-tests")]
            crate::hardware::leaf();
            // Four leaves bound the interval between OS event handling.
            // No callback receives or serializes secret intermediates.
            if completed % 4 == 0 {
                crate::review::busy_event(comm);
            }
        })
        .ok_or(AppSW::InternalError)?;
        Ok(keys)
    }

    /// Recompute this diagnostic app's existing identity without writing NVM.
    /// All keys are dropped/zeroized before the public commitment is returned.
    #[cfg(feature = "hardware-tests")]
    pub fn benchmark<const N: usize>(
        &self,
        comm: &mut Comm<N>,
        spinner: &mut NbglSpinner,
    ) -> Result<[u8; 32], AppSW> {
        let id = self.wallet.identity().ok_or(AppSW::BadState)?;
        let keys = self.generate(&id.generation, comm, spinner)?;
        if keys.public_key_commitment().as_bytes() != &id.commitment {
            return Err(AppSW::InternalError);
        }
        Ok(id.commitment)
    }

    #[cfg(feature = "hardware-tests")]
    pub fn storage_fingerprint(&self) -> Result<[u8; 64], AppSW> {
        use ledger_device_sdk::hash::{sha2::Sha2_256, HashInit};
        let mut out = [0; 64];
        let mut bytes = Zeroizing::new([0; RECORD_LEN]);
        for (block, digest) in [Block::Marker, Block::Payload]
            .into_iter()
            .zip(out.chunks_exact_mut(32))
        {
            DeviceStorage.read(block, &mut bytes);
            Sha2_256::new()
                .hash(&bytes[..], digest)
                .map_err(|_| AppSW::InternalError)?;
        }
        Ok(out)
    }

    pub fn public_chunk(&self, data: &[u8]) -> Result<([u8; 37], &[u8]), AppSW> {
        if data.len() != 35 {
            return Err(AppSW::BadData);
        }
        let offset = u16::from_be_bytes([data[32], data[33]]) as usize;
        let length = data[34] as usize;
        if length == 0
            || length > common::MAX_CHUNK
            || offset >= common::PUBLIC_LEN
            || offset + length > common::PUBLIC_LEN
        {
            return Err(AppSW::BadData);
        }
        if self.wallet.state() == State::Locked {
            return Err(AppSW::Locked);
        }
        let id = self.wallet.identity().ok_or(AppSW::BadState)?;
        if data[..32] != id.commitment {
            return Err(AppSW::UnknownKey);
        }
        let mut prefix = [0; 37];
        prefix[..32].copy_from_slice(&id.commitment);
        prefix[32..34].copy_from_slice(&(common::PUBLIC_LEN as u16).to_be_bytes());
        prefix[34..36].copy_from_slice(&(offset as u16).to_be_bytes());
        prefix[36] = length as u8;
        Ok((prefix, &id.public[offset..offset + length]))
    }

    /// Only the experimental signer calls this, after review of a frozen request.
    #[cfg(feature = "emulator-signing")]
    #[inline(never)]
    pub fn sign<const N: usize>(
        &mut self,
        request: &crate::signing::Request,
        comm: &mut Comm<N>,
        spinner: &mut NbglSpinner,
    ) -> Result<(u32, alloc::vec::Vec<u8>), AppSW> {
        use hashsigs_rs::{VerifierInterface, VerifyOutcome};
        crate::signing::SigningSession::check_key(&self.wallet, &request.commitment)?;
        spinner.show("Reserving signing leaf");
        #[cfg(not(feature = "signing-faults"))]
        let allocation = self
            .wallet
            .reserve_leaf(&mut DeviceStorage, &DeviceCrypto, &self.app_key);
        #[cfg(feature = "signing-faults")]
        let allocation = if let Some(fault) = self.storage_fault.take() {
            if self.defer_reservation || self.stop_after_reservation || self.deferred.is_some() {
                return Err(AppSW::BadState);
            }
            let mut storage = FaultStorage { fault, writes: 0 };
            self.wallet.reserve_leaf_with_fault_hook(
                &mut storage,
                &DeviceCrypto,
                &self.app_key,
                |stage| {
                    if matches!(fault, StorageFault::Stop(stop) if stop == stage) {
                        spinner.show("Storage test stop");
                        loop {
                            crate::review::busy_event(comm);
                        }
                    }
                    Ok(())
                },
            )
        } else if core::mem::take(&mut self.defer_reservation) {
            if self.deferred.is_some() {
                return Err(AppSW::BadState);
            }
            let mut storage = alloc::boxed::Box::new(DeferredStorage::snapshot());
            let allocation = self
                .wallet
                .reserve_leaf(&mut *storage, &DeviceCrypto, &self.app_key);
            self.deferred = Some(storage);
            allocation
        } else {
            if self.deferred.is_some() {
                return Err(AppSW::BadState);
            }
            self.wallet
                .reserve_leaf(&mut DeviceStorage, &DeviceCrypto, &self.app_key)
        };
        let allocation = allocation.map_err(|error| match error {
            Error::Storage => AppSW::StorageFailure,
            _ => AppSW::Locked,
        })?;
        #[cfg(feature = "signing-faults")]
        if core::mem::take(&mut self.stop_after_reservation) {
            // Disposable emulator-only fault build: no signature is computed.
            // The harness terminates the process with saved NVM at this screen.
            spinner.show("Reserved test stop");
            loop {
                crate::review::busy_event(comm);
            }
        }
        spinner.show("Signing SHRINCS digest");
        let leaf = allocation.leaf();
        let envelope = Self::compute_signature(allocation, request, comm)?;
        spinner.show("Checking signature");
        if envelope.len() != 2752 + 32 * leaf as usize
            || hashsigs_rs::shrincs::ShrincsVerifier::new().verify(
                &request.commitment,
                &request.digest,
                &envelope,
            ) != VerifyOutcome::Valid
        {
            return Err(AppSW::InternalError);
        }
        Ok((leaf, envelope))
    }

    #[cfg(feature = "signing-faults")]
    pub fn arm_storage_fault(&mut self, data: &[u8]) -> Result<(), AppSW> {
        if data.len() != 5 {
            return Err(AppSW::BadData);
        }
        let prefix = u16::from_be_bytes([data[2], data[3]]) as usize;
        let fault = match (data[0], data[1], prefix, data[4]) {
            (0, stage @ 1..=9, 0, 0) => StorageFault::Stop(stage),
            (1, write @ 1..=3, length @ 0..=RECORD_LEN, fail @ 0..=1) => StorageFault::Prefix {
                write,
                length,
                fail: fail == 1,
            },
            _ => return Err(AppSW::BadData),
        };
        if self.storage_fault.is_some()
            || self.defer_reservation
            || self.stop_after_reservation
            || self.deferred.is_some()
        {
            return Err(AppSW::BadState);
        }
        self.storage_fault = Some(fault);
        Ok(())
    }

    /// Test-only acknowledgement AFTER output; never a production API.
    #[cfg(feature = "signing-faults")]
    pub fn commit_deferred(&mut self) -> Result<(), AppSW> {
        let pending = self.deferred.take().ok_or(AppSW::BadState)?;
        let prior = core::mem::replace(&mut self.wallet, Wallet::locked());
        let expected = prior.identity().ok_or(AppSW::Locked)?;
        let mut readback = Zeroizing::new([0; RECORD_LEN]);
        for (block, data) in [
            (Block::Marker, &[0; RECORD_LEN]),
            (Block::Payload, &*pending.payload),
            (Block::Marker, &*pending.marker),
        ] {
            DeviceStorage
                .write(block, data)
                .map_err(|_| AppSW::StorageFailure)?;
            DeviceStorage.read(block, &mut readback);
            if readback[..] != data[..] {
                return Err(AppSW::StorageFailure);
            }
        }
        let loaded = Wallet::load(&DeviceStorage, &DeviceCrypto, &self.app_key);
        if loaded.identity() != Some(expected) {
            return Err(AppSW::Locked);
        }
        self.wallet = loaded;
        Ok(())
    }

    #[cfg(feature = "emulator-signing")]
    #[inline(never)]
    fn compute_signature<const N: usize>(
        allocation: common::ReservedLeaf,
        request: &crate::signing::Request,
        comm: &mut Comm<N>,
    ) -> Result<alloc::vec::Vec<u8>, AppSW> {
        use hashsigs_rs::shrincs::{encode_stateful_envelope, PublicKey};
        let (keys, leaf) = allocation.into_signing_material();
        let public = PublicKey {
            stateful_public_key: keys.stateful().public_key().to_bytes().to_vec(),
            public_key_commitment: keys.public_key_commitment().as_bytes().to_vec(),
            pk_seed: keys.stateless().public_key.pk_seed.as_bytes().to_vec(),
            hypertree_root: keys.stateless().public_key.root.as_bytes().to_vec(),
        };
        if public.public_key_commitment.as_slice() != request.commitment {
            return Err(AppSW::InternalError);
        }
        let signature = ShrincsSigner::sign_stateful_adapter_at_leaf_with_progress::<
            SelectedProfile,
            NUM_CHAINS,
        >(&keys, &public, leaf, request.digest, || {
            crate::review::busy_event(comm)
        })
        .ok_or(AppSW::InternalError)?;
        // Drop keys, public bundle and chain buffers before self-verification.
        Ok(encode_stateful_envelope(&public, &signature))
    }
}
