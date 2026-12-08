/*
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//! The digest a bridge hands back for each output it computes.

use md4::{Digest, Md4};

/// The four words hashcat compares, from the MD4 of one output.
///
/// A bridge computes whole outputs, but the mode's transfer record carries only the MD4 of each, and the
/// comparison kernel never looks at anything else. Hashcat's own MD4 is a `static inline` in
/// `include/bridge_generic.h` that a plugin cannot import, so the digest is computed here.
pub fn md4_words(output: &[u8]) -> [u32; 4] {
    let digest = Md4::digest(output);

    let mut words = [0u32; 4];

    for (word, bytes) in words.iter_mut().zip(digest.chunks_exact(4)) {
        *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }

    words
}

#[cfg(test)]
mod test {
    use super::*;

    fn words(output: &[u8]) -> String {
        md4_words(output)
            .iter()
            .map(|word| format!("{word:08x}"))
            .collect()
    }

    /// The expected values come from hashcat's own MD4, `generic_hash_digest ()` in
    /// `include/bridge_generic.h`, run over the same inputs. A bridge that disagreed with it would
    /// compute the right hash and report a miss.

    #[test]
    fn matches_hashcat_md4() {
        let mut buf = [0u8; 256];

        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = i as u8;
        }

        assert_eq!(words(b""), "e0cfd63131e96ad1d7593cb7c089c0e0");
        assert_eq!(words(b"hashcat"), "6748e0af45387aeca9795514a7ec725f");
        assert_eq!(words(&buf[..64]), "8f57e62dfa98780e4bd8ac173a5d6879");
        assert_eq!(words(&buf[..256]), "bc058a29cd1e6e5041fd475ad2f174f8");
    }
}
