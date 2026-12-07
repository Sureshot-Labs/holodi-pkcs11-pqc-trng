//! Keeps the token's key pairs in the chip's application data slots so they survive a reset.
//!
//! The slots are 32 bytes each, reached through the keystore service. Their access list is open
//! and the private key bytes are stored as they are: this gives persistence, not confidentiality.
//!
//! Slot [`DIRECTORY`] holds the id the next key gets. Each of the token's key positions owns
//! [`SLOTS_PER_KEY`] slots after it: a header, the label, the object id and two for the private
//! key. A position is in use when its header starts with [`MAGIC`]; the header is written last
//! and cleared first, so an interrupted write leaves the position empty.

use holodi_p11_wire::{Algorithm, KeyRecord, MAX_NAME};
use keystore::Keystore;

use crate::pqc::{self, PrivateKey};

/// First application slot the token uses. Slots below it belong to the BIO command and to the
/// telemetry encryptor of other builds.
const DIRECTORY: usize = 256;
const SLOTS_PER_KEY: usize = 5;
const MAGIC: [u8; 4] = *b"HP11";
const VERSION: u8 = 1;
const SLOT: usize = 32;
/// Longest private key the layout holds: the SLH-DSA encoding of the 128-bit sets.
const MAX_PRIVATE: usize = 2 * SLOT;

/// The slots could not be read or written.
#[derive(Debug)]
pub struct StoreError;

pub struct Store {
    keystore: Keystore,
}

impl Store {
    pub fn new(xns: &xous_names::XousNames) -> Self { Self { keystore: Keystore::new(xns) } }

    fn read(&self, slot: usize) -> Result<[u8; SLOT], StoreError> {
        self.keystore.read_app_key(slot).map_err(|_| StoreError)
    }

    fn write(&self, slot: usize, bytes: &[u8]) -> Result<(), StoreError> {
        let mut data = [0u8; SLOT];
        data[..bytes.len()].copy_from_slice(bytes);
        self.keystore.write_app_key(slot, &data).map_err(|_| StoreError)
    }

    /// The id the next generated key gets; 0 on a token that never stored one.
    pub fn next_id(&self) -> Result<u32, StoreError> {
        let directory = self.read(DIRECTORY)?;
        if directory[..4] != MAGIC || directory[4] != VERSION {
            return Ok(0);
        }
        Ok(u32::from_le_bytes(directory[8..12].try_into().expect("4 bytes")))
    }

    pub fn set_next_id(&self, next_id: u32) -> Result<(), StoreError> {
        let mut directory = [0u8; 12];
        directory[..4].copy_from_slice(&MAGIC);
        directory[4] = VERSION;
        directory[8..].copy_from_slice(&next_id.to_le_bytes());
        self.write(DIRECTORY, &directory)
    }

    /// The key pair stored at `position`; `None` when the position is empty or its content does
    /// not decode.
    pub fn load(&self, position: usize) -> Result<Option<(KeyRecord, PrivateKey)>, StoreError> {
        let base = DIRECTORY + 1 + position * SLOTS_PER_KEY;
        let header = self.read(base)?;
        if header[..4] != MAGIC || header[4] != VERSION {
            return Ok(None);
        }
        let Some(algorithm) = Algorithm::ALL.into_iter().find(|algorithm| *algorithm as u8 == header[5])
        else {
            return Ok(None);
        };
        let (label_len, object_id_len, private_len) =
            (usize::from(header[6]), usize::from(header[7]), usize::from(header[12]));
        if label_len > MAX_NAME.min(SLOT) || object_id_len > MAX_NAME.min(SLOT) || private_len > MAX_PRIVATE {
            return Ok(None);
        }
        let id = u32::from_le_bytes(header[8..12].try_into().expect("4 bytes"));
        let label = self.read(base + 1)?[..label_len].to_vec();
        let object_id = self.read(base + 2)?[..object_id_len].to_vec();
        let mut private = [0u8; MAX_PRIVATE];
        private[..SLOT].copy_from_slice(&self.read(base + 3)?);
        private[SLOT..].copy_from_slice(&self.read(base + 4)?);
        let Some((private, public_key)) = pqc::restore(algorithm, &private[..private_len]) else {
            return Ok(None);
        };
        Ok(Some((KeyRecord { id, algorithm, label, object_id, public_key }, private)))
    }

    /// Stores a key pair at `position`, replacing what was there.
    pub fn save(&self, position: usize, record: &KeyRecord, private: &PrivateKey) -> Result<(), StoreError> {
        let bytes = private.bytes();
        if record.label.len() > SLOT || record.object_id.len() > SLOT || bytes.len() > MAX_PRIVATE {
            return Err(StoreError);
        }
        let base = DIRECTORY + 1 + position * SLOTS_PER_KEY;
        self.write(base, &[])?;
        self.write(base + 1, &record.label)?;
        self.write(base + 2, &record.object_id)?;
        let (first, second) = bytes.split_at(bytes.len().min(SLOT));
        self.write(base + 3, first)?;
        self.write(base + 4, second)?;
        let mut header = [0u8; 13];
        header[..4].copy_from_slice(&MAGIC);
        header[4] = VERSION;
        header[5] = record.algorithm as u8;
        header[6] = record.label.len() as u8;
        header[7] = record.object_id.len() as u8;
        header[8..12].copy_from_slice(&record.id.to_le_bytes());
        header[12] = bytes.len() as u8;
        self.write(base, &header)
    }

    /// Empties `position` and overwrites its private key bytes.
    pub fn erase(&self, position: usize) -> Result<(), StoreError> {
        let base = DIRECTORY + 1 + position * SLOTS_PER_KEY;
        for slot in [base, base + 3, base + 4, base + 1, base + 2] {
            self.write(slot, &[])?;
        }
        Ok(())
    }
}
