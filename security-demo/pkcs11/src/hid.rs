//! The real token: a Dabao running the Holodi token service, reached over its raw HID interface
//! with the messages of `holodi-p11-wire`.

use std::time::{Duration, Instant};

use hidapi::{DeviceInfo, HidApi, HidDevice};
use holodi_p11_wire::{
    self as wire, ErrorCode, KeyRecord, PROTOCOL, REPORT, Reassembler, Request, Response, packets,
};

use crate::backend::{Algorithm, Backend, BackendError, Hedge, KeyId, KeyInfo, TokenDescription};

/// USB vendor and product id of a Dabao running Xous.
const USB_ID: (u16, u16) = (0x1d50, 0x6197);
/// HID usage page of the raw FIDO interface the token service listens on.
const USAGE_PAGE: u16 = 0xf1d0;
/// Longest wait for an answer; SLH-DSA-SHA2-128s signing takes about 50 s on the chip.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(180);
/// Longest wait for the answer to `Info` while looking for the token among the boards.
const INFO_TIMEOUT: Duration = Duration::from_secs(2);
/// Environment variable that names the USB serial number of the board to use.
const SERIAL_VARIABLE: &str = "HOLODI_PKCS11_SERIAL";
/// Failed reads tolerated while waiting for one answer.
const READ_RETRIES: u32 = 5;
/// Random bytes the token returns per request at most.
const RANDOM_CHUNK: usize = 1024;

fn device(error: impl std::fmt::Display) -> BackendError {
    BackendError::Device(error.to_string())
}

fn to_wire(algorithm: Algorithm) -> wire::Algorithm {
    match algorithm {
        Algorithm::MlDsa44 => wire::Algorithm::MlDsa44,
        Algorithm::MlDsa65 => wire::Algorithm::MlDsa65,
        Algorithm::MlDsa87 => wire::Algorithm::MlDsa87,
        Algorithm::SlhDsaSha2_128s => wire::Algorithm::SlhDsaSha2_128s,
        Algorithm::SlhDsaSha2_128f => wire::Algorithm::SlhDsaSha2_128f,
    }
}

fn from_wire(algorithm: wire::Algorithm) -> Algorithm {
    match algorithm {
        wire::Algorithm::MlDsa44 => Algorithm::MlDsa44,
        wire::Algorithm::MlDsa65 => Algorithm::MlDsa65,
        wire::Algorithm::MlDsa87 => Algorithm::MlDsa87,
        wire::Algorithm::SlhDsaSha2_128s => Algorithm::SlhDsaSha2_128s,
        wire::Algorithm::SlhDsaSha2_128f => Algorithm::SlhDsaSha2_128f,
    }
}

fn key_info(record: KeyRecord) -> KeyInfo {
    KeyInfo {
        id: KeyId(record.id),
        algorithm: from_wire(record.algorithm),
        public_key: record.public_key,
        label: record.label,
        object_id: record.object_id,
    }
}

fn refusal(code: ErrorCode, key: Option<KeyId>) -> BackendError {
    match (code, key) {
        (ErrorCode::UnknownKey, Some(key)) => BackendError::UnknownKey(key),
        (ErrorCode::Full, _) => BackendError::Full,
        (
            ErrorCode::BadRequest
            | ErrorCode::UnknownKey
            | ErrorCode::Internal
            | ErrorCode::Unsupported,
            _,
        ) => BackendError::Device(format!("the token answered {code:?}")),
    }
}

fn unexpected(response: &Response) -> BackendError {
    let kind = match response {
        Response::Info { .. } => "Info",
        Response::Random(_) => "Random",
        Response::Key(_) => "Key",
        Response::Keys(_) => "Keys",
        Response::Signature(_) => "Signature",
        Response::Verified(_) => "Verified",
        Response::Deleted => "Deleted",
        Response::KatKey { .. } => "KatKey",
        Response::Error(_) => "Error",
    };
    BackendError::Device(format!("the token answered with an unexpected {kind}"))
}

/// See the module documentation.
pub struct HidBackend {
    device: HidDevice,
    serial: String,
}

impl HidBackend {
    /// Opens a connected token that speaks this protocol version. When the environment variable
    /// `HOLODI_PKCS11_SERIAL` is set, only the board with that USB serial number is tried;
    /// otherwise every connected Dabao is asked, since one without the token service has the
    /// same USB ids.
    ///
    /// # Errors
    /// Fails when no connected board answers `Info` with the expected protocol version.
    pub fn open() -> Result<Self, BackendError> {
        let api = HidApi::new().map_err(device)?;
        let wanted = std::env::var(SERIAL_VARIABLE).ok();
        let mut failure = device("no Holodi token is connected");
        for found in api.device_list() {
            let serial = found.serial_number().unwrap_or("unknown");
            let is_token = (found.vendor_id(), found.product_id()) == USB_ID
                && found.usage_page() == USAGE_PAGE
                && wanted.as_deref().is_none_or(|wanted| wanted == serial);
            if !is_token {
                continue;
            }
            match Self::probe(&api, found, serial) {
                Ok(backend) => return Ok(backend),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    fn probe(api: &HidApi, found: &DeviceInfo, serial: &str) -> Result<Self, BackendError> {
        let handle = found.open_device(api).map_err(device)?;
        let mut backend = Self {
            device: handle,
            serial: serial.to_owned(),
        };
        match backend.exchange_within(&Request::Info, INFO_TIMEOUT)? {
            Response::Info {
                protocol: PROTOCOL, ..
            } => Ok(backend),
            Response::Info { protocol, .. } => Err(device(format!(
                "the token speaks protocol {protocol}, this library {PROTOCOL}"
            ))),
            other => Err(unexpected(&other)),
        }
    }

    /// Sends one request and waits for its answer. The PKCS #11 layer goes through [`Backend`];
    /// this is public for tools that speak to the token directly.
    ///
    /// # Errors
    /// Fails when the request cannot be encoded, the device fails, or no answer comes in time.
    pub fn exchange(&mut self, request: &Request) -> Result<Response, BackendError> {
        self.exchange_within(request, ANSWER_TIMEOUT)
    }

    fn exchange_within(
        &mut self,
        request: &Request,
        timeout: Duration,
    ) -> Result<Response, BackendError> {
        let bytes = request
            .encode()
            .map_err(|error| device(format!("{error:?}")))?;
        for packet in packets(&bytes) {
            let mut report = [0u8; REPORT + 1]; // hidapi wants the report id first; it is 0
            report[1..].copy_from_slice(&packet);
            self.device.write(&report).map_err(device)?;
        }
        let mut incoming = Reassembler::new();
        let deadline = Instant::now() + timeout;
        let mut read_errors = 0;
        loop {
            let mut report = [0u8; REPORT];
            let read = match self.device.read_timeout(&mut report, 200) {
                Ok(read) => read,
                // hidapi on macOS now and then fails a read with "error waiting for more data"
                // although the device is fine; the report is still queued, so read again
                Err(_) if read_errors < READ_RETRIES => {
                    read_errors += 1;
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(error) => return Err(device(error)),
            };
            if read == REPORT {
                let pushed = incoming
                    .push(&report)
                    .map_err(|error| device(format!("{error:?}")))?;
                if let Some(message) = pushed {
                    return Response::decode(&message)
                        .map_err(|error| device(format!("{error:?}")));
                }
            } else if Instant::now() > deadline {
                return Err(device("the token did not answer in time"));
            }
        }
    }
}

impl Backend for HidBackend {
    fn describe(&self) -> TokenDescription {
        TokenDescription {
            label: "Holodi",
            model: "Baochip-1x Dabao",
            serial: self.serial.clone(),
            hardware: true,
        }
    }

    fn random(&mut self, len: usize) -> Result<Vec<u8>, BackendError> {
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let want = (len - bytes.len()).min(RANDOM_CHUNK);
            let request = Request::Random {
                len: u16::try_from(want).map_err(device)?,
            };
            match self.exchange(&request)? {
                Response::Random(chunk) if chunk.len() == want => bytes.extend_from_slice(&chunk),
                Response::Error(code) => return Err(refusal(code, None)),
                other => return Err(unexpected(&other)),
            }
        }
        Ok(bytes)
    }

    fn keys(&mut self) -> Result<Vec<KeyInfo>, BackendError> {
        match self.exchange(&Request::List)? {
            Response::Keys(records) => Ok(records.into_iter().map(key_info).collect()),
            Response::Error(code) => Err(refusal(code, None)),
            other => Err(unexpected(&other)),
        }
    }

    fn generate(
        &mut self,
        algorithm: Algorithm,
        label: &[u8],
        object_id: &[u8],
    ) -> Result<KeyInfo, BackendError> {
        if label.len() > wire::MAX_NAME || object_id.len() > wire::MAX_NAME {
            return Err(BackendError::NameTooLong);
        }
        let request = Request::Generate {
            algorithm: to_wire(algorithm),
            label: label.to_vec(),
            object_id: object_id.to_vec(),
        };
        match self.exchange(&request)? {
            Response::Key(record) => Ok(key_info(record)),
            Response::Error(code) => Err(refusal(code, None)),
            other => Err(unexpected(&other)),
        }
    }

    fn delete(&mut self, key: KeyId) -> Result<(), BackendError> {
        match self.exchange(&Request::Delete { key: key.0 })? {
            Response::Deleted => Ok(()),
            Response::Error(code) => Err(refusal(code, Some(key))),
            other => Err(unexpected(&other)),
        }
    }

    fn sign(
        &mut self,
        key: KeyId,
        message: &[u8],
        context: &[u8],
        hedge: Hedge,
    ) -> Result<Vec<u8>, BackendError> {
        if context.len() > 255 {
            return Err(BackendError::ContextTooLong);
        }
        let request = Request::Sign {
            key: key.0,
            deterministic: hedge == Hedge::Deterministic,
            context: context.to_vec(),
            message: message.to_vec(),
        };
        match self.exchange(&request)? {
            Response::Signature(signature) => Ok(signature),
            Response::Error(code) => Err(refusal(code, Some(key))),
            other => Err(unexpected(&other)),
        }
    }

    fn verify(
        &mut self,
        algorithm: Algorithm,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, BackendError> {
        if context.len() > 255 {
            return Err(BackendError::ContextTooLong);
        }
        let request = Request::Verify {
            algorithm: to_wire(algorithm),
            public_key: public_key.to_vec(),
            context: context.to_vec(),
            signature: signature.to_vec(),
            message: message.to_vec(),
        };
        match self.exchange(&request)? {
            Response::Verified(valid) => Ok(valid),
            Response::Error(code) => Err(refusal(code, None)),
            other => Err(unexpected(&other)),
        }
    }
}
