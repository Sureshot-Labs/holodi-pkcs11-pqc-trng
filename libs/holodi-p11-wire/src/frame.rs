use alloc::vec::Vec;

/// Size of one HID report in bytes.
pub const REPORT: usize = 64;
const HEADER: usize = 3;
/// Message bytes one report carries.
pub const CHUNK: usize = REPORT - HEADER;
/// Largest message either side accepts, in bytes.
pub const MAX_MESSAGE: usize = 32 * 1024;

const FIRST: u8 = 0x01;
const LAST: u8 = 0x02;

/// Why a report could not be added to the message being received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A report that does not start a message arrived while none was in progress.
    NoMessage,
    /// The sequence number is not the next one; a report was lost or repeated.
    OutOfOrder,
    /// The length byte is larger than a report can hold, or the flags are unknown.
    Malformed,
    /// The message grew past [`MAX_MESSAGE`].
    TooLong,
}

/// Splits `message` into reports. An empty message is one report with no data.
pub fn packets(message: &[u8]) -> impl Iterator<Item = [u8; REPORT]> + '_ {
    let count = message.len().div_ceil(CHUNK).max(1);
    (0..count).map(move |index| {
        let chunk = message.chunks(CHUNK).nth(index).unwrap_or(&[]);
        let mut report = [0u8; REPORT];
        let first = if index == 0 { FIRST } else { 0 };
        let last = if index + 1 == count { LAST } else { 0 };
        report[0] = first | last;
        report[1] = index as u8; // wraps on purpose: the receiver counts the same way
        report[2] = chunk.len() as u8; // at most CHUNK, which fits
        report[HEADER..HEADER + chunk.len()].copy_from_slice(chunk);
        report
    })
}

/// Rebuilds messages from reports.
#[derive(Default)]
pub struct Reassembler {
    message: Vec<u8>,
    next: u8,
    active: bool,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one report; returns the message once its last report has arrived. A report that
    /// starts a message discards any unfinished one. After an error the unfinished message is
    /// dropped.
    pub fn push(&mut self, report: &[u8; REPORT]) -> Result<Option<Vec<u8>>, FrameError> {
        let outcome = self.accept(report);
        if !matches!(outcome, Ok(None)) {
            self.active = false;
        }
        outcome
    }

    fn accept(&mut self, report: &[u8; REPORT]) -> Result<Option<Vec<u8>>, FrameError> {
        let (flags, sequence, length) = (report[0], report[1], report[2] as usize);
        if flags & !(FIRST | LAST) != 0 || length > CHUNK {
            return Err(FrameError::Malformed);
        }
        if flags & FIRST != 0 {
            self.message.clear();
            self.next = 0;
            self.active = true;
        } else if !self.active {
            return Err(FrameError::NoMessage);
        }
        if sequence != self.next {
            return Err(FrameError::OutOfOrder);
        }
        if self.message.len() + length > MAX_MESSAGE {
            return Err(FrameError::TooLong);
        }
        self.next = self.next.wrapping_add(1);
        self.message.extend_from_slice(&report[HEADER..HEADER + length]);
        if flags & LAST != 0 { Ok(Some(core::mem::take(&mut self.message))) } else { Ok(None) }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use alloc::vec;
    use std::prelude::rust_2021::*;

    use proptest::prelude::*;

    use super::*;

    fn rebuild(reports: &[[u8; REPORT]]) -> Result<Option<Vec<u8>>, FrameError> {
        let mut reassembler = Reassembler::new();
        let mut result = Ok(None);
        for report in reports {
            result = reassembler.push(report);
            if result.is_err() {
                break;
            }
        }
        result
    }

    proptest! {
        #[test]
        fn any_message_survives_the_round_trip(message in prop::collection::vec(any::<u8>(), 0..20_000)) {
            let reports: Vec<_> = packets(&message).collect();
            prop_assert_eq!(reports.len(), message.len().div_ceil(CHUNK).max(1));
            prop_assert_eq!(rebuild(&reports), Ok(Some(message)));
        }

        #[test]
        fn a_missing_report_is_noticed(len in (2 * CHUNK + 1)..5000usize, drop in any::<prop::sample::Index>()) {
            let message = vec![0xa5u8; len];
            let mut reports: Vec<_> = packets(&message).collect();
            let index = 1 + drop.index(reports.len() - 2);
            reports.remove(index);
            prop_assert_eq!(rebuild(&reports), Err(FrameError::OutOfOrder));
        }

        #[test]
        fn arbitrary_reports_never_panic(reports in prop::collection::vec(any::<[u8; REPORT]>(), 0..40)) {
            let mut reassembler = Reassembler::new();
            for report in &reports {
                let _ = reassembler.push(report);
            }
        }
    }

    #[test]
    fn empty_message_is_one_report() {
        let reports: Vec<_> = packets(&[]).collect();
        assert_eq!(reports.len(), 1);
        assert_eq!(rebuild(&reports), Ok(Some(vec![])));
    }

    #[test]
    fn continuation_without_a_start_is_refused() {
        let reports: Vec<_> = packets(&[7u8; 200]).collect();
        assert_eq!(rebuild(&reports[1..]), Err(FrameError::NoMessage));
    }

    #[test]
    fn bad_length_or_flags_are_refused() {
        let mut report = packets(&[1, 2, 3]).next().unwrap();
        report[2] = (CHUNK + 1) as u8;
        assert_eq!(rebuild(&[report]), Err(FrameError::Malformed));
        report[2] = 3;
        report[0] |= 0x80;
        assert_eq!(rebuild(&[report]), Err(FrameError::Malformed));
    }

    #[test]
    fn oversized_message_is_refused() {
        let message = vec![0u8; MAX_MESSAGE + 1];
        let reports: Vec<_> = packets(&message).collect();
        assert_eq!(rebuild(&reports), Err(FrameError::TooLong));
    }

    #[test]
    fn a_new_start_replaces_an_unfinished_message() {
        let mut reassembler = Reassembler::new();
        let stale: Vec<_> = packets(&[9u8; 200]).collect();
        assert_eq!(reassembler.push(&stale[0]), Ok(None));
        let fresh: Vec<_> = packets(&[1, 2, 3]).collect();
        assert_eq!(reassembler.push(&fresh[0]), Ok(Some(vec![1, 2, 3])));
    }
}
