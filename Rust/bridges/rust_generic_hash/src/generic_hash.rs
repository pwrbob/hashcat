/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */
use std::ffi::CStr;

use hashcat_sys::{Bridge, BridgeParams, HashRecord, Outputs, Unit, hashcat_bridge};
use sha2::{Digest, Sha256};

const ST_HASH: &CStr =
    c"33522b0fd9812aa68586f66dba7c17a8ce64344137f9c7d8b11f32a6921c22de*9348746780603343";
const ST_PASS: &CStr = c"hashcat";

/// sha256(salt.pass), then 10000 more rounds of sha256, in hex.
fn calc_hash(password: &[u8], salt: &[u8]) -> [u8; 64] {
    let mut hash = Sha256::new()
        .chain_update(salt)
        .chain_update(password)
        .finalize();

    for _ in 0..10_000 {
        hash = Sha256::digest(hash);
    }

    let mut hex = [0; 64];

    hex::encode_to_slice(hash, &mut hex).expect("a sha256 is 64 hex digits");

    hex
}

/// A bridge that computes one hash per candidate, which is the shape most bridges have.
struct GenericHash {
    /// How many units to expose, or `None` for the default. Each unit is one thread.
    units: Option<usize>,
}

impl Bridge for GenericHash {
    type ThreadState = ();

    const SELFTEST: Option<(&'static CStr, &'static CStr)> = Some((ST_HASH, ST_PASS));

    fn init(params: BridgeParams) -> GenericHash {
        // Every unit is a thread here but a device context in the core, so a machine with many
        // processors wants to say how many it is willing to afford rather than take the default. The
        // parameter used to name the plugin's library, so a value that is not a count is refused
        // rather than ignored.

        let units = params.get(1).map(|value| {
            value
                .parse()
                .unwrap_or_else(|_| panic!("--bridge-parameter1 is a unit count, not {value:?}"))
        });

        GenericHash { units }
    }

    fn units(&self) -> Vec<Unit> {
        self.units.map_or_else(Unit::default_units, Unit::units)
    }

    fn calc_hash(&self, _state: &mut (), password: &[u8], record: &HashRecord, out: &mut Outputs) {
        out.push(&calc_hash(password, record.salt));
    }
}

hashcat_bridge!(GenericHash);

#[cfg(test)]
mod tests {
    use super::*;
    use hashcat_sys::{hash_one, md4_words};

    /// The pair the mode self tests with has to be the hash this bridge computes, or the run stops
    /// before it has cracked anything.

    #[test]
    fn the_selftest_pair_cracks() {
        let (hash, salt) = ST_HASH.to_str().unwrap().split_once('*').unwrap();

        let record = HashRecord {
            salt: salt.as_bytes(),
        };

        let bridge = GenericHash { units: None };

        assert_eq!(
            hash_one(&bridge, &mut (), ST_PASS.to_bytes(), record),
            [md4_words(hash.as_bytes())]
        );
    }
}
