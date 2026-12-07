//! The token side of the Holodi PKCS #11 provider: answers `holodi-p11-wire` requests that arrive
//! as 64-byte reports on the raw FIDO HID interface. Key pairs are kept in the chip's application
//! data slots (see `p11_store`) and loaded again at start. Private keys never leave the chip.

use bao1x_hal_service::trng::Trng;
use holodi_p11_wire::{ErrorCode, KeyRecord, MAX_NAME, PROTOCOL, Reassembler, Request, Response, packets};
use usb_bao1x::{RawFidoReport, UsbHid};

use crate::p11_store::Store;
use crate::pqc::{self, PrivateKey};

/// Key pairs the token holds at most.
const CAPACITY: usize = 8;
/// Random bytes one `Random` request returns at most.
const MAX_RANDOM: usize = 1024;
/// Pause after each report of a longer answer. The USB service drops a report that it is handed
/// while the previous one still waits for the host to poll the endpoint, and it does not say so.
const REPORT_PACE_MS: usize = 6;

struct Token {
    trng: Trng,
    store: Store,
    /// One entry per storage position.
    keys: [Option<(KeyRecord, PrivateKey)>; CAPACITY],
    next_id: u32,
}

impl Token {
    /// Loads the stored key pairs. A position that cannot be read starts empty.
    fn new(trng: Trng, store: Store) -> Self {
        let keys = core::array::from_fn(|position| {
            store.load(position).unwrap_or_else(|error| {
                log::error!("p11-token: could not read key position {}: {:?}", position, error);
                None
            })
        });
        let stored = keys.iter().flatten().map(|(record, _)| record.id + 1).max().unwrap_or(0);
        let next_id = store.next_id().unwrap_or(0).max(stored);
        Self { trng, store, keys, next_id }
    }

    fn position(&self, key: u32) -> Result<usize, ErrorCode> {
        self.keys
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|(record, _)| record.id == key))
            .ok_or(ErrorCode::UnknownKey)
    }

    /// `N` bytes from the TRNG service (the conditioned output).
    fn entropy<const N: usize>(&self) -> Result<[u8; N], ErrorCode> {
        let mut words = [0u32; 16];
        self.trng.fill_buf(&mut words[..N.div_ceil(4)]).map_err(|_| ErrorCode::Internal)?;
        let mut bytes = [0u8; N];
        for (chunk, word) in bytes.chunks_mut(4).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        Ok(bytes)
    }

    fn random(&self, len: usize) -> Result<Vec<u8>, ErrorCode> {
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let block: [u8; 64] = self.entropy()?;
            bytes.extend_from_slice(&block[..block.len().min(len - bytes.len())]);
        }
        Ok(bytes)
    }

    fn handle(&mut self, request: Request) -> Result<Response, ErrorCode> {
        Ok(match request {
            Request::Info => {
                let keys = self.keys.iter().flatten().count() as u8;
                Response::Info { protocol: PROTOCOL, keys, capacity: CAPACITY as u8 }
            }
            Request::Random { len } => {
                if usize::from(len) > MAX_RANDOM {
                    return Err(ErrorCode::BadRequest);
                }
                Response::Random(self.random(usize::from(len))?)
            }
            Request::Generate { algorithm, label, object_id } => {
                let position = self.keys.iter().position(Option::is_none).ok_or(ErrorCode::Full)?;
                if label.len() > MAX_NAME || object_id.len() > MAX_NAME {
                    return Err(ErrorCode::BadRequest);
                }
                let (private, public_key) = pqc::generate(algorithm, &self.entropy()?);
                let record = KeyRecord { id: self.next_id, algorithm, label, object_id, public_key };
                // The id is spent before the key is stored, so no id is ever given out twice.
                self.store.set_next_id(self.next_id + 1).map_err(|_| ErrorCode::Internal)?;
                self.next_id += 1;
                self.store.save(position, &record, &private).map_err(|_| ErrorCode::Internal)?;
                self.keys[position] = Some((record.clone(), private));
                Response::Key(record)
            }
            Request::List => {
                let mut records: Vec<KeyRecord> =
                    self.keys.iter().flatten().map(|(record, _)| record.clone()).collect();
                records.sort_by_key(|record| record.id);
                Response::Keys(records)
            }
            Request::Sign { key, deterministic, context, message } => {
                let entropy = if deterministic { None } else { Some(self.entropy()?) };
                let (_, private) = self.keys[self.position(key)?].as_ref().ok_or(ErrorCode::UnknownKey)?;
                let signature =
                    pqc::sign(private, &message, &context, entropy.as_ref()).ok_or(ErrorCode::Internal)?;
                Response::Signature(signature)
            }
            Request::Delete { key } => {
                let position = self.position(key)?;
                self.store.erase(position).map_err(|_| ErrorCode::Internal)?;
                self.keys[position] = None;
                Response::Deleted
            }
            Request::Verify { algorithm, public_key, context, signature, message } => {
                Response::Verified(pqc::verify(algorithm, &public_key, &message, &context, &signature))
            }
            #[cfg(feature = "p11-kat")]
            Request::KatKeygen { algorithm, seed } => {
                let (public_key, private_key) = pqc::kat::keygen(algorithm, &seed).ok_or(ErrorCode::BadRequest)?;
                Response::KatKey { public_key, private_key }
            }
            #[cfg(feature = "p11-kat")]
            Request::KatSign { algorithm, internal, private_key, randomness, context, message } => Response::Signature(
                pqc::kat::sign(algorithm, internal, &private_key, &randomness, &context, &message)
                    .ok_or(ErrorCode::BadRequest)?,
            ),
            #[cfg(feature = "p11-kat")]
            Request::KatVerify { algorithm, internal, public_key, context, signature, message } => Response::Verified(
                pqc::kat::verify(algorithm, internal, &public_key, &context, &signature, &message),
            ),
            #[cfg(not(feature = "p11-kat"))]
            Request::KatKeygen { .. } | Request::KatSign { .. } | Request::KatVerify { .. } => {
                return Err(ErrorCode::Unsupported);
            }
        })
    }
}

fn send(hid: &UsbHid, pace: &ticktimer::Ticktimer, response: &Response) {
    let Ok(bytes) = response.encode() else {
        log::error!("p11-token: response does not fit the wire format");
        return;
    };
    for packet in packets(&bytes) {
        let mut report = RawFidoReport::default();
        report.packet.copy_from_slice(&packet);
        if let Err(error) = hid.u2f_send(report) {
            log::error!("p11-token: HID send failed: {:?}", error);
            return;
        }
        pace.sleep_ms(REPORT_PACE_MS).ok();
    }
}

fn serve() {
    let xns = xous_names::XousNames::new().expect("name server");
    let hid = UsbHid::new();
    let mut token = Token::new(Trng::new(&xns).expect("TRNG service"), Store::new(&xns));
    log::info!("p11-token: {} stored key pairs loaded", token.keys.iter().flatten().count());
    let mut incoming = Reassembler::new();
    let pace = ticktimer::Ticktimer::new().expect("ticktimer");
    log::info!("p11-token: serving on the raw HID interface");
    loop {
        let report = match hid.u2f_wait_incoming() {
            Ok(report) => report,
            Err(error) => {
                log::debug!("p11-token: HID receive failed: {:?}", error);
                continue;
            }
        };
        let message = match incoming.push(&report.packet) {
            Ok(Some(message)) => message,
            Ok(None) => continue,
            Err(error) => {
                log::warn!("p11-token: bad frame: {:?}", error);
                continue;
            }
        };
        let response = match Request::decode(&message) {
            Ok(request) => token.handle(request).unwrap_or_else(Response::Error),
            Err(_) => Response::Error(ErrorCode::BadRequest),
        };
        send(&hid, &pace, &response);
    }
}

/// Starts the token service on its own thread.
pub fn start() {
    let spawned = std::thread::Builder::new().stack_size(pqc::STACK).spawn(serve);
    if let Err(error) = spawned {
        log::error!("p11-token: could not start: {:?}", error);
    }
}
