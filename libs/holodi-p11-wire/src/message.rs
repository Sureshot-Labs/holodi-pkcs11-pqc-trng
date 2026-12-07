use alloc::vec::Vec;

/// Version of this message format; `Info` reports it so a host can refuse a token it does not
/// understand.
pub const PROTOCOL: u8 = 3;
/// The longest label or object id a key carries, in bytes.
pub const MAX_NAME: usize = 32;
/// The longest context string FIPS 204 and FIPS 205 allow, in bytes.
const MAX_CONTEXT: usize = 255;

/// A signature algorithm and parameter set, with its code on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Algorithm {
    MlDsa44 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
    SlhDsaSha2_128s = 4,
    SlhDsaSha2_128f = 5,
}

impl Algorithm {
    pub const ALL: [Self; 5] =
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87, Self::SlhDsaSha2_128s, Self::SlhDsaSha2_128f];

    fn from_code(code: u8) -> Result<Self, MessageError> {
        Self::ALL.into_iter().find(|algorithm| *algorithm as u8 == code).ok_or(MessageError::UnknownCode)
    }
}

/// Why the token refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    /// The request could not be decoded.
    BadRequest = 1,
    /// No key has the given id.
    UnknownKey = 2,
    /// The key store has no room for another key.
    Full = 3,
    /// The operation failed inside the token.
    Internal = 4,
    /// This firmware build does not offer the request.
    Unsupported = 5,
}

impl ErrorCode {
    fn from_code(code: u8) -> Result<Self, MessageError> {
        [Self::BadRequest, Self::UnknownKey, Self::Full, Self::Internal, Self::Unsupported]
            .into_iter()
            .find(|error| *error as u8 == code)
            .ok_or(MessageError::UnknownCode)
    }
}

/// Why bytes are not a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    /// The bytes end before the message does.
    Truncated,
    /// Bytes are left after the end of the message.
    Trailing,
    /// An opcode, algorithm or error code that this version does not define.
    UnknownCode,
    /// A label, object id or context string longer than allowed.
    TooLong,
}

/// A key pair on the token, as much of it as leaves the token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub id: u32,
    pub algorithm: Algorithm,
    pub label: Vec<u8>,
    pub object_id: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// What the host asks of the token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Info,
    /// `len` random bytes.
    Random {
        len: u16,
    },
    /// Generate a key pair and keep it under these names.
    Generate {
        algorithm: Algorithm,
        label: Vec<u8>,
        object_id: Vec<u8>,
    },
    /// List the key pairs.
    List,
    /// Sign `message` with private key `key`.
    Sign {
        key: u32,
        deterministic: bool,
        context: Vec<u8>,
        message: Vec<u8>,
    },
    /// Remove key pair `key` from the token.
    Delete {
        key: u32,
    },
    /// Known-answer test: derive a key pair from `seed` and return both halves. For ML-DSA the
    /// seed is the 32-byte xi; for SLH-DSA it is SK.seed, SK.prf and PK.seed in a row.
    KatKeygen { algorithm: Algorithm, seed: Vec<u8> },
    /// Known-answer test: sign with a private key given in the request. `internal` selects the
    /// internal interface of the standard (no context); empty `randomness` selects the
    /// deterministic variant.
    KatSign {
        algorithm: Algorithm,
        internal: bool,
        private_key: Vec<u8>,
        randomness: Vec<u8>,
        context: Vec<u8>,
        message: Vec<u8>,
    },
    /// Known-answer test: like `Verify`, with a choice of the internal interface.
    KatVerify {
        algorithm: Algorithm,
        internal: bool,
        public_key: Vec<u8>,
        context: Vec<u8>,
        signature: Vec<u8>,
        message: Vec<u8>,
    },
    /// Check `signature` over `message` against `public_key`.
    Verify {
        algorithm: Algorithm,
        public_key: Vec<u8>,
        context: Vec<u8>,
        signature: Vec<u8>,
        message: Vec<u8>,
    },
}

/// What the token answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    Info {
        protocol: u8,
        keys: u8,
        capacity: u8,
    },
    Random(Vec<u8>),
    Key(KeyRecord),
    Keys(Vec<KeyRecord>),
    Signature(Vec<u8>),
    Verified(bool),
    /// The key pair is gone.
    Deleted,
    /// Both halves of a known-answer key pair.
    KatKey { public_key: Vec<u8>, private_key: Vec<u8> },
    Error(ErrorCode),
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], MessageError> {
        if self.0.len() < len {
            return Err(MessageError::Truncated);
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, MessageError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, MessageError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, MessageError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// A byte string with a one-byte length, at most `max` long.
    fn short(&mut self, max: usize) -> Result<Vec<u8>, MessageError> {
        let len = self.u8()? as usize;
        if len > max {
            return Err(MessageError::TooLong);
        }
        Ok(self.take(len)?.to_vec())
    }

    /// A byte string with a two-byte length.
    fn long(&mut self) -> Result<Vec<u8>, MessageError> {
        let len = self.u16()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn rest(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.0).to_vec()
    }

    fn end(self) -> Result<(), MessageError> {
        if self.0.is_empty() { Ok(()) } else { Err(MessageError::Trailing) }
    }

    fn key(&mut self) -> Result<KeyRecord, MessageError> {
        Ok(KeyRecord {
            id: self.u32()?,
            algorithm: Algorithm::from_code(self.u8()?)?,
            label: self.short(MAX_NAME)?,
            object_id: self.short(MAX_NAME)?,
            public_key: self.long()?,
        })
    }
}

fn put_short(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<(), MessageError> {
    if bytes.len() > max {
        return Err(MessageError::TooLong);
    }
    out.push(bytes.len() as u8); // max is at most 255
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_long(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), MessageError> {
    let len = u16::try_from(bytes.len()).map_err(|_| MessageError::TooLong)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_key(out: &mut Vec<u8>, key: &KeyRecord) -> Result<(), MessageError> {
    out.extend_from_slice(&key.id.to_le_bytes());
    out.push(key.algorithm as u8);
    put_short(out, &key.label, MAX_NAME)?;
    put_short(out, &key.object_id, MAX_NAME)?;
    put_long(out, &key.public_key)
}

impl Request {
    /// The bytes of this request; fails when a name or context is longer than allowed.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let mut out = Vec::new();
        match self {
            Request::Info => out.push(1),
            Request::Random { len } => {
                out.push(2);
                out.extend_from_slice(&len.to_le_bytes());
            }
            Request::Generate { algorithm, label, object_id } => {
                out.push(3);
                out.push(*algorithm as u8);
                put_short(&mut out, label, MAX_NAME)?;
                put_short(&mut out, object_id, MAX_NAME)?;
            }
            Request::List => out.push(4),
            Request::Sign { key, deterministic, context, message } => {
                out.push(5);
                out.extend_from_slice(&key.to_le_bytes());
                out.push(u8::from(*deterministic));
                put_short(&mut out, context, MAX_CONTEXT)?;
                out.extend_from_slice(message);
            }
            Request::Delete { key } => {
                out.push(7);
                out.extend_from_slice(&key.to_le_bytes());
            }
            Request::KatKeygen { algorithm, seed } => {
                out.extend_from_slice(&[8, *algorithm as u8]);
                put_short(&mut out, seed, MAX_CONTEXT)?;
            }
            Request::KatSign { algorithm, internal, private_key, randomness, context, message } => {
                out.extend_from_slice(&[9, *algorithm as u8, u8::from(*internal)]);
                put_long(&mut out, private_key)?;
                put_short(&mut out, randomness, MAX_CONTEXT)?;
                put_short(&mut out, context, MAX_CONTEXT)?;
                out.extend_from_slice(message);
            }
            Request::KatVerify { algorithm, internal, public_key, context, signature, message } => {
                out.extend_from_slice(&[10, *algorithm as u8, u8::from(*internal)]);
                put_long(&mut out, public_key)?;
                put_short(&mut out, context, MAX_CONTEXT)?;
                put_long(&mut out, signature)?;
                out.extend_from_slice(message);
            }
            Request::Verify { algorithm, public_key, context, signature, message } => {
                out.push(6);
                out.push(*algorithm as u8);
                put_long(&mut out, public_key)?;
                put_short(&mut out, context, MAX_CONTEXT)?;
                put_long(&mut out, signature)?;
                out.extend_from_slice(message);
            }
        }
        Ok(out)
    }

    /// Reads a request from exactly `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let mut reader = Reader(bytes);
        let request = match reader.u8()? {
            1 => Request::Info,
            2 => Request::Random { len: reader.u16()? },
            3 => Request::Generate {
                algorithm: Algorithm::from_code(reader.u8()?)?,
                label: reader.short(MAX_NAME)?,
                object_id: reader.short(MAX_NAME)?,
            },
            4 => Request::List,
            5 => Request::Sign {
                key: reader.u32()?,
                deterministic: reader.u8()? != 0,
                context: reader.short(MAX_CONTEXT)?,
                message: reader.rest(),
            },
            6 => Request::Verify {
                algorithm: Algorithm::from_code(reader.u8()?)?,
                public_key: reader.long()?,
                context: reader.short(MAX_CONTEXT)?,
                signature: reader.long()?,
                message: reader.rest(),
            },
            7 => Request::Delete { key: reader.u32()? },
            8 => Request::KatKeygen {
                algorithm: Algorithm::from_code(reader.u8()?)?,
                seed: reader.short(MAX_CONTEXT)?,
            },
            9 => Request::KatSign {
                algorithm: Algorithm::from_code(reader.u8()?)?,
                internal: reader.u8()? != 0,
                private_key: reader.long()?,
                randomness: reader.short(MAX_CONTEXT)?,
                context: reader.short(MAX_CONTEXT)?,
                message: reader.rest(),
            },
            10 => Request::KatVerify {
                algorithm: Algorithm::from_code(reader.u8()?)?,
                internal: reader.u8()? != 0,
                public_key: reader.long()?,
                context: reader.short(MAX_CONTEXT)?,
                signature: reader.long()?,
                message: reader.rest(),
            },
            _ => return Err(MessageError::UnknownCode),
        };
        reader.end()?;
        Ok(request)
    }
}

impl Response {
    /// The bytes of this response; fails when a name is longer than allowed or a key is over
    /// 65535 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let mut out = Vec::new();
        match self {
            Response::Info { protocol, keys, capacity } => {
                out.extend_from_slice(&[1, *protocol, *keys, *capacity])
            }
            Response::Random(bytes) => {
                out.push(2);
                out.extend_from_slice(bytes);
            }
            Response::Key(key) => {
                out.push(3);
                put_key(&mut out, key)?;
            }
            Response::Keys(keys) => {
                out.push(4);
                out.push(u8::try_from(keys.len()).map_err(|_| MessageError::TooLong)?);
                for key in keys {
                    put_key(&mut out, key)?;
                }
            }
            Response::Signature(bytes) => {
                out.push(5);
                out.extend_from_slice(bytes);
            }
            Response::Verified(valid) => out.extend_from_slice(&[6, u8::from(*valid)]),
            Response::Deleted => out.push(7),
            Response::KatKey { public_key, private_key } => {
                out.push(8);
                put_long(&mut out, public_key)?;
                put_long(&mut out, private_key)?;
            }
            Response::Error(code) => out.extend_from_slice(&[0, *code as u8]),
        }
        Ok(out)
    }

    /// Reads a response from exactly `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let mut reader = Reader(bytes);
        let response = match reader.u8()? {
            0 => Response::Error(ErrorCode::from_code(reader.u8()?)?),
            1 => Response::Info { protocol: reader.u8()?, keys: reader.u8()?, capacity: reader.u8()? },
            2 => Response::Random(reader.rest()),
            3 => Response::Key(reader.key()?),
            4 => {
                let count = reader.u8()?;
                let mut keys = Vec::new();
                for _ in 0..count {
                    keys.push(reader.key()?);
                }
                Response::Keys(keys)
            }
            5 => Response::Signature(reader.rest()),
            6 => Response::Verified(reader.u8()? != 0),
            7 => Response::Deleted,
            8 => Response::KatKey { public_key: reader.long()?, private_key: reader.long()? },
            _ => return Err(MessageError::UnknownCode),
        };
        reader.end()?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use alloc::vec;
    use std::prelude::rust_2021::*;

    use proptest::prelude::*;

    use super::*;

    fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 0..=max)
    }

    fn algorithm() -> impl Strategy<Value = Algorithm> {
        prop::sample::select(Algorithm::ALL.to_vec())
    }

    fn key() -> impl Strategy<Value = KeyRecord> {
        (any::<u32>(), algorithm(), bytes(MAX_NAME), bytes(MAX_NAME), bytes(3000)).prop_map(
            |(id, algorithm, label, object_id, public_key)| KeyRecord {
                id,
                algorithm,
                label,
                object_id,
                public_key,
            },
        )
    }

    fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            Just(Request::Info),
            any::<u16>().prop_map(|len| Request::Random { len }),
            (algorithm(), bytes(MAX_NAME), bytes(MAX_NAME))
                .prop_map(|(algorithm, label, object_id)| Request::Generate { algorithm, label, object_id }),
            Just(Request::List),
            any::<u32>().prop_map(|key| Request::Delete { key }),
            (algorithm(), bytes(48)).prop_map(|(algorithm, seed)| Request::KatKeygen { algorithm, seed }),
            (algorithm(), any::<bool>(), bytes(5000), bytes(32), bytes(MAX_CONTEXT), bytes(5000)).prop_map(
                |(algorithm, internal, private_key, randomness, context, message)| Request::KatSign {
                    algorithm,
                    internal,
                    private_key,
                    randomness,
                    context,
                    message
                }
            ),
            (algorithm(), any::<bool>(), bytes(3000), bytes(MAX_CONTEXT), bytes(8000), bytes(5000)).prop_map(
                |(algorithm, internal, public_key, context, signature, message)| Request::KatVerify {
                    algorithm,
                    internal,
                    public_key,
                    context,
                    signature,
                    message
                }
            ),
            (any::<u32>(), any::<bool>(), bytes(MAX_CONTEXT), bytes(5000)).prop_map(
                |(key, deterministic, context, message)| Request::Sign {
                    key,
                    deterministic,
                    context,
                    message
                }
            ),
            (algorithm(), bytes(3000), bytes(MAX_CONTEXT), bytes(8000), bytes(5000)).prop_map(
                |(algorithm, public_key, context, signature, message)| Request::Verify {
                    algorithm,
                    public_key,
                    context,
                    signature,
                    message
                }
            ),
        ]
    }

    fn response() -> impl Strategy<Value = Response> {
        prop_oneof![
            (any::<u8>(), any::<u8>(), any::<u8>()).prop_map(|(protocol, keys, capacity)| Response::Info {
                protocol,
                keys,
                capacity
            }),
            bytes(2000).prop_map(Response::Random),
            key().prop_map(Response::Key),
            prop::collection::vec(key(), 0..4).prop_map(Response::Keys),
            bytes(18000).prop_map(Response::Signature),
            any::<bool>().prop_map(Response::Verified),
            Just(Response::Deleted),
            (bytes(3000), bytes(5000))
                .prop_map(|(public_key, private_key)| Response::KatKey { public_key, private_key }),
            prop::sample::select(vec![
                ErrorCode::BadRequest,
                ErrorCode::UnknownKey,
                ErrorCode::Full,
                ErrorCode::Internal,
                ErrorCode::Unsupported
            ])
            .prop_map(Response::Error),
        ]
    }

    proptest! {
        #[test]
        fn requests_survive_the_round_trip(request in request()) {
            prop_assert_eq!(Request::decode(&request.encode().unwrap()), Ok(request));
        }

        #[test]
        fn responses_survive_the_round_trip(response in response()) {
            prop_assert_eq!(Response::decode(&response.encode().unwrap()), Ok(response));
        }

        #[test]
        fn arbitrary_bytes_never_panic(bytes in bytes(300)) {
            let _ = Request::decode(&bytes);
            let _ = Response::decode(&bytes);
        }

        #[test]
        fn a_shortened_fixed_size_request_is_truncated(request in request(), cut in 1..8usize) {
            let encoded = request.encode().unwrap();
            let open_ended = matches!(
                request,
                Request::Sign { .. } | Request::Verify { .. } | Request::KatSign { .. } | Request::KatVerify { .. }
            );
            if !open_ended && cut <= encoded.len() {
                let shortened = &encoded[..encoded.len() - cut];
                prop_assert!(Request::decode(shortened).is_err());
            }
        }
    }

    #[test]
    fn unknown_codes_are_refused() {
        assert_eq!(Request::decode(&[99]), Err(MessageError::UnknownCode));
        assert_eq!(Request::decode(&[3, 9, 0, 0]), Err(MessageError::UnknownCode));
        assert_eq!(Response::decode(&[99]), Err(MessageError::UnknownCode));
        assert_eq!(Response::decode(&[0, 77]), Err(MessageError::UnknownCode));
        assert_eq!(Request::decode(&[]), Err(MessageError::Truncated));
    }

    #[test]
    fn trailing_bytes_are_refused() {
        assert_eq!(Request::decode(&[1, 0]), Err(MessageError::Trailing));
        assert_eq!(Response::decode(&[6, 1, 0]), Err(MessageError::Trailing));
    }

    #[test]
    fn long_names_are_refused_both_ways() {
        let request = Request::Generate {
            algorithm: Algorithm::MlDsa44,
            label: vec![0; MAX_NAME + 1],
            object_id: vec![],
        };
        assert_eq!(request.encode(), Err(MessageError::TooLong));
        let mut encoded = vec![3, 1, (MAX_NAME + 1) as u8];
        encoded.extend_from_slice(&[0; MAX_NAME + 2]);
        assert_eq!(Request::decode(&encoded), Err(MessageError::TooLong));
    }
}
