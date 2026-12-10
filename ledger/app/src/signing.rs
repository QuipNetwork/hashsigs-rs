// SPDX-License-Identifier: AGPL-3.0-or-later
//! Protocol-2 public request/output state. Keys never live in this session.
use crate::AppSW;
use alloc::vec::Vec;
use hashsigs_ledger_common::{State, Wallet, CAPACITY, MAX_CHUNK};
use hashsigs_rs::shrincs::PROFILE_ID;

pub struct Request {
    pub token: [u8; 20],
    pub commitment: [u8; 32],
    pub digest: [u8; 32],
}

enum Operation {
    Pending(Request),
    Ready {
        request: Request,
        leaf: u32,
        envelope: Vec<u8>,
    },
}

pub struct SigningSession {
    next_id: u32,
    operation: Option<Operation>,
}

impl SigningSession {
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            operation: None,
        }
    }
    pub fn is_active(&self) -> bool {
        self.operation.is_some()
    }
    pub fn cancel(&mut self) {
        self.operation = None;
    }

    pub fn check_key(wallet: &Wallet, commitment: &[u8; 32]) -> Result<u32, AppSW> {
        match wallet.state() {
            State::Locked => return Err(AppSW::Locked),
            State::Empty => return Err(AppSW::UnknownKey),
            _ => {}
        }
        let id = wallet.identity().ok_or(AppSW::Locked)?;
        if &id.commitment != commitment {
            return Err(AppSW::UnknownKey);
        }
        if wallet.state() == State::Exhausted || id.next_leaf > CAPACITY {
            return Err(AppSW::Exhausted);
        }
        Ok(id.next_leaf)
    }

    pub fn begin(
        &mut self,
        data: &[u8],
        wallet: &Wallet,
        boot: &[u8; 16],
    ) -> Result<[u8; 20], AppSW> {
        if self.is_active() {
            return Err(AppSW::BadState);
        }
        if data.len() != 100 || data[..32] != PROFILE_ID || data[66..68] != [0, 32] {
            return Err(AppSW::BadData);
        }
        if data[64..66] != [0, 0] {
            return Err(AppSW::UnsupportedMode);
        }
        let commitment = data[32..64].try_into().map_err(|_| AppSW::BadData)?;
        Self::check_key(wallet, &commitment)?;
        if *boot == [0; 16] {
            return Err(AppSW::Locked);
        }
        let next = self.next_id.checked_add(1).ok_or(AppSW::BadState)?;
        let mut token = [0; 20];
        token[..16].copy_from_slice(boot);
        token[16..].copy_from_slice(&self.next_id.to_be_bytes());
        self.next_id = next;
        self.operation = Some(Operation::Pending(Request {
            token,
            commitment,
            digest: data[68..100].try_into().map_err(|_| AppSW::BadData)?,
        }));
        Ok(token)
    }

    fn check_token(&self, token: &[u8]) -> Result<(), AppSW> {
        if token.len() != 20 {
            return Err(AppSW::BadData);
        }
        let request = match self.operation.as_ref().ok_or(AppSW::BadState)? {
            Operation::Pending(request) | Operation::Ready { request, .. } => request,
        };
        if token != request.token {
            return Err(AppSW::BadData);
        }
        Ok(())
    }

    pub fn metadata(&self, token: &[u8]) -> Result<Option<[u8; 26]>, AppSW> {
        self.check_token(token)?;
        if let Some(Operation::Ready {
            request,
            leaf,
            envelope,
        }) = &self.operation
        {
            let mut out = [0; 26];
            out[..20].copy_from_slice(&request.token);
            out[20..24].copy_from_slice(&leaf.to_be_bytes());
            out[24..].copy_from_slice(&(envelope.len() as u16).to_be_bytes());
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }

    pub fn take_pending(&mut self, token: &[u8]) -> Result<Request, AppSW> {
        self.check_token(token)?;
        if !matches!(self.operation, Some(Operation::Pending(_))) {
            return Err(AppSW::BadState);
        }
        match self.operation.take() {
            Some(Operation::Pending(request)) => Ok(request),
            _ => Err(AppSW::BadState),
        }
    }

    pub fn complete(&mut self, request: Request, leaf: u32, envelope: Vec<u8>) {
        self.operation = Some(Operation::Ready {
            request,
            leaf,
            envelope,
        });
    }

    pub fn read(&self, data: &[u8]) -> Result<([u8; 29], &[u8]), AppSW> {
        if data.len() != 23 {
            return Err(AppSW::BadData);
        }
        let metadata = self.metadata(&data[..20])?.ok_or(AppSW::BadState)?;
        let offset = u16::from_be_bytes([data[20], data[21]]) as usize;
        let length = data[22] as usize;
        let Some(Operation::Ready { envelope, .. }) = &self.operation else {
            return Err(AppSW::BadState);
        };
        if length == 0
            || length > MAX_CHUNK
            || offset >= envelope.len()
            || offset + length > envelope.len()
        {
            return Err(AppSW::BadData);
        }
        let mut prefix = [0; 29];
        prefix[..26].copy_from_slice(&metadata);
        prefix[26..28].copy_from_slice(&(offset as u16).to_be_bytes());
        prefix[28] = length as u8;
        Ok((prefix, &envelope[offset..offset + length]))
    }

    pub fn write_state(&self, state: &mut [u8; 110]) {
        match &self.operation {
            Some(Operation::Pending(request)) => {
                state[89] = 2;
                state[90..].copy_from_slice(&request.token);
            }
            Some(Operation::Ready { request, .. }) => {
                state[89] = 3;
                state[90..].copy_from_slice(&request.token);
            }
            None => {}
        }
    }
}
