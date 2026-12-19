//! Local indicator from the observed Grenam file pairs. This is evidence
//! for an alert only. A non-match says nothing about the safety of an image.
use std::io::{self, Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};

const TEXT_LEN: u32 = 459_264;
pub const TEXT_SHA256: &str = "b7acea346059267a271b7be11c300c5146842ea61af869701fa8d5ba426b5e84";

pub fn matches(reader: &mut (impl Read + Seek), size: u64) -> io::Result<bool> {
    matches_digest(reader, size, TEXT_SHA256)
}

fn matches_digest(reader: &mut (impl Read + Seek), size: u64, expected: &str) -> io::Result<bool> {
    if size < u64::from(TEXT_LEN) {
        return Ok(false);
    }
    let mut dos = [0u8; 64];
    reader.rewind()?;
    reader.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(false);
    }

    let pe = u64::from(u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]));
    // Offset is a DWORD. All arithmetic is widened before adding lengths.
    if pe < 64 || pe + 24 > size {
        return Ok(false);
    }
    reader.seek(SeekFrom::Start(pe))?;
    let mut header = [0u8; 24];
    reader.read_exact(&mut header)?;
    let count = u16::from_le_bytes([header[6], header[7]]);
    if &header[..4] != b"PE\0\0" || !(1..=96).contains(&count) {
        return Ok(false);
    }
    let optional = u16::from_le_bytes([header[20], header[21]]);
    let table = pe + 24 + u64::from(optional);
    let end = table + 40 * u64::from(count);
    if end > size {
        return Ok(false);
    }

    for index in 0..count {
        reader.seek(SeekFrom::Start(table + 40 * u64::from(index)))?;
        let mut section = [0u8; 40];
        reader.read_exact(&mut section)?;
        if &section[..8] != b".text\0\0\0" {
            continue;
        }
        let len = u32::from_le_bytes([section[16], section[17], section[18], section[19]]);
        let raw = u32::from_le_bytes([section[20], section[21], section[22], section[23]]);
        let offset = u64::from(raw);
        if len != TEXT_LEN || offset < end || offset + u64::from(len) > size {
            continue;
        }
        reader.seek(SeekFrom::Start(offset))?;
        let mut hash = Sha256::new();
        let copied = io::copy(&mut reader.take(u64::from(len)), &mut hash)?;
        if copied != u64::from(len) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        // Only the exact digest is evidence. Bound the work to one candidate.
        return Ok(hex::encode(hash.finalize()) == expected);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 512 + TEXT_LEN as usize];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[70] = 2;
        bytes[84] = 224;
        let text = 64 + 24 + 224 + 40;
        bytes[text..text + 5].copy_from_slice(b".text");
        bytes[text + 16..text + 20].copy_from_slice(&TEXT_LEN.to_le_bytes());
        bytes[text + 20..text + 24].copy_from_slice(&512u32.to_le_bytes());
        bytes
    }

    #[test]
    fn size_and_name_alone_are_not_a_match() -> io::Result<()> {
        let bytes = fixture();
        let mut source = Cursor::new(&bytes);
        assert!(!matches(&mut source, bytes.len() as u64)?);
        assert_eq!(source.position(), bytes.len() as u64);
        let digest = hex::encode(Sha256::digest(&bytes[512..]));
        assert!(matches_digest(&mut source, bytes.len() as u64, &digest)?);
        Ok(())
    }

    #[test]
    fn malformed_offsets_and_truncated_sections() -> io::Result<()> {
        let mut bytes = fixture();
        bytes.pop();
        let size = bytes.len() as u64;
        assert!(!matches(&mut Cursor::new(&bytes), size)?);
        bytes[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!matches(&mut Cursor::new(&bytes), size)?);
        assert!(!matches(&mut Cursor::new([]), 0)?);
        Ok(())
    }
}
