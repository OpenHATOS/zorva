//! Packet capture in the pcap format.

use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes packets until a size limit.
#[derive(Debug)]
pub struct PcapWriter<W> {
    output: W,
    left: u64,
}

const HEADER_BYTES: u64 = 24;
const RECORD_HEADER_BYTES: u64 = 16;
/// Largest frame in the file.
pub(crate) const MAX_FRAME_BYTES: u32 = 65_535;
const LINK_TYPE_ETHERNET: u32 = 1;

impl<W: Write> PcapWriter<W> {
    /// Writes the file header.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the write fails.
    pub fn new(mut output: W, max_bytes: u64) -> io::Result<Self> {
        output.write_all(&0xa1b2_c3d4_u32.to_le_bytes())?;
        for version in [2_u16, 4] {
            output.write_all(&version.to_le_bytes())?;
        }
        for field in [0, 0, MAX_FRAME_BYTES, LINK_TYPE_ETHERNET] {
            output.write_all(&field.to_le_bytes())?;
        }
        Ok(Self {
            output,
            left: max_bytes.saturating_sub(HEADER_BYTES),
        })
    }

    /// Writes one Ethernet frame. Returns `false` when the file is full.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the write fails.
    pub fn packet(&mut self, time: SystemTime, frame: &[u8]) -> io::Result<bool> {
        let length = u32::try_from(frame.len()).map_err(io::Error::other)?;
        let Some(left) = self
            .left
            .checked_sub(RECORD_HEADER_BYTES + u64::from(length))
        else {
            self.left = 0;
            return Ok(false);
        };
        self.left = left;
        let time = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        // The format has 32 bits for the time, which is sufficient until 2106.
        let seconds = u32::try_from(time.as_secs()).unwrap_or(u32::MAX);
        for field in [seconds, time.subsec_micros(), length, length] {
            self.output.write_all(&field.to_le_bytes())?;
        }
        self.output.write_all(frame)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn capture_has_a_valid_header_and_a_size_limit() {
        let mut bytes = Vec::new();
        let mut writer = PcapWriter::new(&mut bytes, 24 + 16 + 60 + 20).unwrap();
        let time = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 5_000);
        assert!(writer.packet(time, &[7; 60]).unwrap());
        assert!(!writer.packet(time, &[8; 60]).unwrap());
        // A smaller packet after the limit would hide the gap.
        assert!(!writer.packet(time, &[9; 1]).unwrap());
        assert_eq!(bytes.len(), 24 + 16 + 60);
        assert_eq!(bytes[..8], [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        assert_eq!(bytes[20..24], [1, 0, 0, 0], "Ethernet");
        assert_eq!(bytes[24..28], 1_700_000_000_u32.to_le_bytes());
        assert_eq!(bytes[28..32], 5_u32.to_le_bytes());
        assert_eq!(bytes[32..40], [60, 0, 0, 0, 60, 0, 0, 0]);
        assert_eq!(bytes[40..], [7; 60]);
    }
}
