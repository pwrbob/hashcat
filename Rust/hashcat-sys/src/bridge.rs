/*
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

use std::{
    ffi::{CStr, c_int},
    iter::Enumerate,
    mem::size_of_val,
    slice,
};

use crate::{abi::generic_io_dgst_tmp_t, digest::md4_words};

/// A bridge: one call per candidate, a password and its hash record in, hashes out.
///
/// The bridge itself is shared by every unit, each driven by a thread of its own, so state that changes
/// during a run belongs in [`Self::ThreadState`].
///
/// A bridge is a crate whose directory name is the name a mode asks for: `Rust/bridges/<name>/` builds
/// into `bridges/bridge_<name>.so`.
///
/// # Example
///
/// ```
/// use hashcat_sys::{Bridge, BridgeParams, HashRecord, Outputs, hashcat_bridge};
///
/// /// Answers with the salt followed by the candidate. That is not a hash: a real bridge brings the
/// /// algorithm it exists for.
/// struct Example;
///
/// impl Bridge for Example {
///     type ThreadState = ();
///
///     fn init(_params: BridgeParams) -> Example {
///         Example
///     }
///
///     fn calc_hash(&self, _state: &mut (), password: &[u8], record: &HashRecord, out: &mut Outputs) {
///         out.push(&[record.salt, password].concat());
///     }
/// }
///
/// hashcat_bridge!(Example);
/// ```
pub trait Bridge: Sized + Send + Sync + 'static {
    /// State one unit keeps between launches, such as scratch buffers. It is dropped when the unit ends.
    type ThreadState: Default + Send + 'static;

    /// The hash line and password the core self tests the mode with.
    ///
    /// A bridge without one runs without a self test, which is right for a bridge that computes something
    /// the mode has no reference hash for.
    const SELFTEST: Option<(&'static CStr, &'static CStr)> = None;

    /// Called once when the core loads the bridge, with the bridge parameters the user gave.
    fn init(params: BridgeParams) -> Self;

    /// The units to expose. One unit is one thread hashcat drives.
    fn units(&self) -> Vec<Unit> {
        Unit::default_units()
    }

    /// What the unit info shows after the plugin's file name, as in `Rust [bridge_<name>.so] [<info>]`.
    fn info(&self) -> Option<String> {
        None
    }

    /// Build the state of one unit, before its first launch.
    fn thread_init(&self) -> Self::ThreadState {
        Self::ThreadState::default()
    }

    /// Push every hash this candidate produces to `out`: none, one, or several.
    fn calc_hash(
        &self,
        state: &mut Self::ThreadState,
        password: &[u8],
        record: &HashRecord,
        out: &mut Outputs,
    );

    /// One launch. A bridge that runs its own threads or hands the batch to hardware overrides this and
    /// divides the candidates itself.
    fn launch(&self, state: &mut Self::ThreadState, batch: Batch<'_>) {
        for mut candidate in batch {
            self.calc_hash(
                state,
                candidate.password,
                &candidate.record,
                &mut candidate.out,
            );
        }
    }
}

/// `--bridge-parameter1` through `4`, as the user gave them.
#[derive(Clone, Debug, Default)]
pub struct BridgeParams(pub(crate) [Option<String>; 4]);

impl BridgeParams {
    /// `--bridge-parameter<n>`, for `n` from 1 to 4.
    pub fn get(&self, n: usize) -> Option<&str> {
        self.0.get(n.checked_sub(1)?)?.as_deref()
    }
}

/// What a candidate is computed with, borrowed from the hash line the core kept.
///
/// The hash field is not here: every line with the same salt is checked against one computation, so a
/// candidate is not computed for any one of them.
#[derive(Clone, Copy, Debug, Default)]
pub struct HashRecord<'a> {
    /// The part of the `hash*salt` line after the `*`.
    pub salt: &'a [u8],
}

/// Where the hashes of one candidate go.
pub struct Outputs<'a> {
    count: &'a mut u32,
    digests: &'a mut [[u32; 4]; 32],
}

impl Outputs<'_> {
    /// Add one hash, as the bytes the hash field of the line carries: hexadecimal text for a line that
    /// carries hexadecimal text. Only its MD4 travels back to the comparison kernel, and a candidate
    /// keeps its first 32.
    pub fn push(&mut self, hash: &[u8]) {
        if let Some(digest) = self.digests.get_mut(*self.count as usize) {
            *digest = md4_words(hash);
            *self.count += 1;
        }
    }
}

/// One candidate of a launch.
pub struct Candidate<'a> {
    pub password: &'a [u8],
    pub record: HashRecord<'a>,
    pub out: Outputs<'a>,
}

/// The candidates of one launch. Collect it to divide them between threads.
pub struct Batch<'a> {
    pub(crate) slots: Enumerate<slice::IterMut<'a, generic_io_dgst_tmp_t>>,
    /// One record for the whole batch, or one per candidate under an association attack.
    pub(crate) records: &'a [HashRecord<'a>],
}

impl<'a> Iterator for Batch<'a> {
    type Item = Candidate<'a>;

    fn next(&mut self) -> Option<Candidate<'a>> {
        let (i, slot) = self.slots.next()?;

        let generic_io_dgst_tmp_t {
            pw_buf,
            pw_len,
            out_cnt,
            out_dgst,
        } = slot;

        // The core writes a candidate into pw_buf byte by byte, so its bytes are the buffer's memory.

        let pw_buf: &'a [u32; 64] = pw_buf;

        let bytes =
            unsafe { slice::from_raw_parts(pw_buf.as_ptr().cast::<u8>(), size_of_val(pw_buf)) };

        Some(Candidate {
            password: &bytes[..(*pw_len as usize).min(bytes.len())],
            record: self.records[if self.records.len() == 1 { 0 } else { i }],
            out: Outputs {
                count: out_cnt,
                digests: out_dgst,
            },
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.slots.size_hint()
    }
}

impl ExactSizeIterator for Batch<'_> {}

/// What `calc_hash` hands back for one candidate: the [`md4_words`](crate::md4_words) of every hash it
/// pushed, which is what reaches the comparison kernel. For a bridge's own unit tests.
pub fn hash_one<B: Bridge>(
    bridge: &B,
    state: &mut B::ThreadState,
    password: &[u8],
    record: HashRecord,
) -> Vec<[u32; 4]> {
    let mut count = 0;
    let mut digests = [[0; 4]; 32];

    bridge.calc_hash(
        state,
        password,
        &record,
        &mut Outputs {
            count: &mut count,
            digests: &mut digests,
        },
    );

    digests[..count as usize].to_vec()
}

/// One unit of work: in the usual case, a thread hashcat drives.
#[derive(Clone, Copy, Debug)]
pub struct Unit {
    pub workitem_count: c_int,
    /// A unit that computes in waves never wants a partial one.
    pub workitem_multiple: c_int,
}

impl Unit {
    /// A thread hashing its batch one candidate at a time.
    ///
    /// A candidate costs 776 bytes of the device buffer and its host mirror, so 16384 of them are
    /// 12.7 MB a unit. Mode 74000 lets autotune pick the batch below that by time.
    pub const DEFAULT: Unit = Unit {
        workitem_count: 16384,
        workitem_multiple: 1,
    };

    /// One unit per processor, up to 16.
    ///
    /// Every unit is a virtual device in the core with a context of its own on the device that generates
    /// the candidates, and a 384 thread machine cannot have 384 of those on one GPU. A bridge that can use
    /// more threads runs them inside a unit.
    pub fn default_units() -> Vec<Unit> {
        Self::units(std::thread::available_parallelism().map_or(1, |n| n.get().min(16)))
    }

    /// `count` default units, and never none.
    pub fn units(count: usize) -> Vec<Unit> {
        vec![Unit::DEFAULT; count.max(1)]
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::md4_words;

    struct Repeat(usize);

    impl Bridge for Repeat {
        type ThreadState = ();

        fn init(_params: BridgeParams) -> Self {
            Repeat(1)
        }

        fn calc_hash(
            &self,
            _state: &mut (),
            password: &[u8],
            record: &HashRecord,
            out: &mut Outputs,
        ) {
            for _ in 0..self.0 {
                out.push(&[record.salt, password].concat());
            }
        }
    }

    #[test]
    fn hash_one_returns_what_was_pushed_up_to_32() {
        let record = HashRecord { salt: b"salt" };

        assert!(hash_one(&Repeat(0), &mut (), b"pw", record).is_empty());
        assert_eq!(
            hash_one(&Repeat(2), &mut (), b"pw", record),
            [md4_words(b"saltpw"); 2]
        );
        assert_eq!(hash_one(&Repeat(40), &mut (), b"pw", record).len(), 32);
    }
}
