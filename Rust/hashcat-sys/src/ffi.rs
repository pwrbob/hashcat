/*
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//! The callback table, filled with callbacks generic over the bridge.
//!
//! Every callback catches a panic, which must not unwind into the core: the default hook has already
//! printed it, and the core sees a failed call.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    mem::size_of,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
};

use crate::{
    abi::{
        attack_mode_ATTACK_MODE_ASSOCIATION, bridge_ctx_t, generic_io_dgst_tmp_t, generic_io_t,
        hashcat_ctx_t, hashconfig_t, hashes_t, hc_device_param_t,
    },
    bridge::{Batch, Bridge, BridgeParams, HashRecord, Unit},
};

struct Platform<B: Bridge> {
    bridge: B,
    /// The same for every unit on purpose: the core shares tunings between units whose descriptions match.
    info: CString,
    units: Vec<Unit>,
    threads: Vec<Mutex<Option<B::ThreadState>>>,
}

/// The crate's name, which `make` names the plugin file after. One plugin is one crate, so one name.
static NAME: OnceLock<&'static str> = OnceLock::new();

fn guard<R>(fallback: R, f: impl FnOnce() -> R) -> R {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// A callback that can only answer `false` reports why itself: a plugin cannot reach hashcat's logging.
fn check(what: &str, f: impl FnOnce() -> Result<(), String>) -> bool {
    guard(false, || {
        f().map_err(|e| eprintln!("bridge: {what}: {e}")).is_ok()
    })
}

/// # Safety
///
/// `bridge_ctx` must be the table the core passes to `bridge_init`.
pub unsafe fn bridge_init<B: Bridge>(bridge_ctx: *mut bridge_ctx_t, name: &'static str) {
    let _ = NAME.set(name);

    let Some(ctx) = (unsafe { bridge_ctx.as_mut() }) else {
        return;
    };

    ctx.bridge_context_size = size_of::<bridge_ctx_t>();
    ctx.bridge_interface_version = crate::plugin_abi::BRIDGE_INTERFACE_VERSION;

    std::hint::black_box(crate::plugin_abi::PLUGIN_ABI_MARKER);

    ctx.platform_init = Some(platform_init::<B>);
    ctx.platform_term = Some(platform_term::<B>);
    ctx.get_unit_count = Some(get_unit_count::<B>);
    ctx.get_unit_info = Some(get_unit_info::<B>);
    ctx.get_workitem_count = Some(get_workitem_count::<B>);
    ctx.get_workitem_multiple = Some(get_workitem_multiple::<B>);
    ctx.thread_init = Some(thread_init::<B>);
    ctx.thread_term = Some(thread_term::<B>);
    ctx.launch_loop = Some(launch_loop::<B>);

    // Without a pair these answer NULL, which skips the self test. Left unset, the core would test the
    // bridge against the mode's own pair, which belongs to another algorithm.

    ctx.st_update_hash = Some(st_update_hash::<B>);
    ctx.st_update_pass = Some(st_update_pass::<B>);
}

unsafe extern "C" fn platform_init<B: Bridge>(hashcat_ctx: *mut hashcat_ctx_t) -> *mut c_void {
    guard(ptr::null_mut(), || {
        let options = unsafe { &*(*hashcat_ctx).user_options };

        let params = [
            options.bridge_parameter1,
            options.bridge_parameter2,
            options.bridge_parameter3,
            options.bridge_parameter4,
        ]
        .map(|p| {
            (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
        });

        let bridge = B::init(BridgeParams(params));

        let file = format!(
            "bridge_{}.{}",
            NAME.get().copied().unwrap_or_default(),
            if cfg!(windows) { "dll" } else { "so" }
        );

        let info = match bridge.info() {
            Some(info) => format!("Rust [{file}] [{info}]"),
            None => format!("Rust [{file}]"),
        };

        let info = CString::new(info.replace('\0', "")).unwrap_or_default();

        let mut units = bridge.units();

        if units.is_empty() {
            units = Unit::default_units();
        }

        let threads = units.iter().map(|_| Mutex::new(None)).collect();

        Box::into_raw(Box::new(Platform {
            bridge,
            info,
            units,
            threads,
        }))
        .cast()
    })
}

unsafe extern "C" fn platform_term<B: Bridge>(_: *mut hashcat_ctx_t, platform: *mut c_void) {
    if !platform.is_null() {
        guard((), || {
            drop(unsafe { Box::from_raw(platform.cast::<Platform<B>>()) })
        });
    }
}

/// The core never calls past `platform_init` without the context it returned.
unsafe fn platform<'a, B: Bridge>(platform: *mut c_void) -> &'a Platform<B> {
    unsafe { &*platform.cast() }
}

unsafe fn unit<B: Bridge>(platform: *mut c_void, unit_idx: c_int) -> Unit {
    unsafe { self::platform::<B>(platform) }.units[unit_idx as usize]
}

unsafe extern "C" fn get_unit_count<B: Bridge>(
    _: *mut hashcat_ctx_t,
    platform: *mut c_void,
) -> c_int {
    guard(0, || {
        unsafe { self::platform::<B>(platform) }.units.len() as c_int
    })
}

unsafe extern "C" fn get_unit_info<B: Bridge>(
    _: *mut hashcat_ctx_t,
    platform: *mut c_void,
    _unit_idx: c_int,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        unsafe { self::platform::<B>(platform) }
            .info
            .as_ptr()
            .cast_mut()
    })
}

unsafe extern "C" fn get_workitem_count<B: Bridge>(
    _: *mut hashcat_ctx_t,
    platform: *mut c_void,
    unit_idx: c_int,
) -> c_int {
    guard(
        0,
        || unsafe { unit::<B>(platform, unit_idx) }.workitem_count,
    )
}

unsafe extern "C" fn get_workitem_multiple<B: Bridge>(
    _: *mut hashcat_ctx_t,
    platform: *mut c_void,
    unit_idx: c_int,
) -> c_int {
    guard(
        1,
        || unsafe { unit::<B>(platform, unit_idx) }.workitem_multiple,
    )
}

/// The state of the unit `device_param` drives. Each unit is driven by one thread, so the lock is never
/// contended. It is what lets every unit hold the shared platform at once. A panic in an earlier call has
/// already failed the run and said why, so the lock it poisoned is taken anyway.
fn thread_state<'a, B: Bridge>(
    platform: &'a Platform<B>,
    device_param: &hc_device_param_t,
) -> Result<MutexGuard<'a, Option<B::ThreadState>>, String> {
    platform
        .threads
        .get(device_param.bridge_link_device as usize)
        .map(|state| state.lock().unwrap_or_else(PoisonError::into_inner))
        .ok_or_else(|| "unit index out of range".to_string())
}

unsafe extern "C" fn thread_init<B: Bridge>(
    _: *mut hashcat_ctx_t,
    platform: *mut c_void,
    device_param: *mut hc_device_param_t,
    hashconfig: *mut hashconfig_t,
    _: *mut hashes_t,
) -> bool {
    check("thread_init", || {
        let hashconfig = unsafe { &*hashconfig };

        if hashconfig.esalt_size != size_of::<generic_io_t>() as u64 {
            return Err(format!(
                "the mode's esalt is {} bytes, not a generic_io_t",
                hashconfig.esalt_size
            ));
        }

        if hashconfig.tmp_size != size_of::<generic_io_dgst_tmp_t>() as u64 {
            return Err(format!(
                "the mode's tmp is {} bytes, not a generic_io_dgst_tmp_t",
                hashconfig.tmp_size
            ));
        }

        let platform = unsafe { self::platform::<B>(platform) };

        *thread_state(platform, unsafe { &*device_param })? = Some(platform.bridge.thread_init());

        Ok(())
    })
}

unsafe extern "C" fn thread_term<B: Bridge>(
    _: *mut hashcat_ctx_t,
    platform: *mut c_void,
    device_param: *mut hc_device_param_t,
    _: *mut hashconfig_t,
    _: *mut hashes_t,
) {
    guard((), || {
        if let Ok(mut state) = thread_state(unsafe { self::platform::<B>(platform) }, unsafe {
            &*device_param
        }) {
            *state = None;
        }
    })
}

/// The record of the salt at `salt_pos`, borrowed from the line the core kept for it.
///
/// The esalt holds the two lengths and the bytes are in the hash's original line, or for the self test in
/// the mode's own line. A benchmark is handed an empty record, beside a self test line not meant for it.
unsafe fn record<'a>(
    hashconfig: &'a hashconfig_t,
    hashes: &'a hashes_t,
    salt_pos: u32,
    selftest: bool,
) -> Result<HashRecord<'a>, String> {
    let (esalt, orighash) = if selftest {
        (
            unsafe { hashes.st_esalts_buf.cast::<generic_io_t>().as_ref() }
                .ok_or("the self test esalt is missing")?,
            ptr::null(),
        )
    } else {
        if salt_pos >= hashes.salts_cnt || hashes.salts_buf.is_null() || hashes.esalts_buf.is_null()
        {
            return Err(format!("salt {salt_pos} is not loaded"));
        }

        // The esalts are one per digest, and a salt is named by its first.

        let digest = unsafe { (*hashes.salts_buf.add(salt_pos as usize)).digests_offset } as usize;

        let esalt = unsafe { &*hashes.esalts_buf.cast::<generic_io_t>().add(digest) };

        let hash_info = if hashes.hash_info.is_null() {
            ptr::null_mut()
        } else {
            unsafe { *hashes.hash_info.add(digest) }
        };

        (
            esalt,
            if hash_info.is_null() {
                ptr::null()
            } else {
                unsafe { (*hash_info).orighash }
            },
        )
    };

    let (hash_len, salt_len) = (esalt.hash_len as usize, esalt.salt_len as usize);

    if hash_len == 0 && salt_len == 0 {
        return Ok(HashRecord::default());
    }

    [orighash, hashconfig.st_hash]
        .into_iter()
        .filter(|line| !line.is_null())
        .map(|line| unsafe { CStr::from_ptr(line) }.to_bytes())
        .find(|line| {
            line.len() == hash_len + 1 + salt_len && (hash_len == 0 || line[hash_len] == b'*')
        })
        .map(|line| HashRecord {
            salt: &line[hash_len + 1..],
        })
        .ok_or_else(|| {
            format!("no hash line fits a record of {hash_len} hash and {salt_len} salt bytes")
        })
}

unsafe extern "C" fn launch_loop<B: Bridge>(
    hashcat_ctx: *mut hashcat_ctx_t,
    platform: *mut c_void,
    device_param: *mut hc_device_param_t,
    hashconfig: *mut hashconfig_t,
    hashes: *mut hashes_t,
    salt_pos: u32,
    pws_cnt: u64,
) -> bool {
    check("launch_loop", || {
        if pws_cnt == 0 {
            return Ok(());
        }

        let (device_param, hashconfig, hashes) =
            unsafe { (&*device_param, &*hashconfig, &*hashes) };

        if device_param.h_tmps.is_null() {
            return Err("the host tmp buffer is missing".to_string());
        }

        let tmp = unsafe {
            slice::from_raw_parts_mut(
                device_param.h_tmps.cast::<generic_io_dgst_tmp_t>(),
                pws_cnt as usize,
            )
        };

        // The self test hands over a copy of hashes_t that holds its own salt buffer. Only an association
        // attack varies the salt within a batch, one per candidate from where the batch starts: this is
        // bridge_salt_pos () in include/bridges.h, which a plugin cannot call.

        let selftest = hashes.salts_buf == hashes.st_salts_buf;

        let association = !selftest
            && unsafe { (*(*hashcat_ctx).user_options).attack_mode }
                == attack_mode_ATTACK_MODE_ASSOCIATION;

        let records = if association {
            (0..pws_cnt)
                .map(|i| unsafe {
                    record(
                        hashconfig,
                        hashes,
                        (device_param.kernel_param.pws_pos + i) as u32,
                        false,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            vec![unsafe { record(hashconfig, hashes, salt_pos, selftest) }?]
        };

        let platform = unsafe { self::platform::<B>(platform) };

        let mut state = thread_state(platform, device_param)?;

        let state = state.as_mut().ok_or("the unit was not initialised")?;

        // A slot holds the digests of the launch before until it is written, and an override of launch
        // need not reach every candidate.

        for slot in tmp.iter_mut() {
            slot.out_cnt = 0;
        }

        platform.bridge.launch(
            state,
            Batch {
                slots: tmp.iter_mut().enumerate(),
                records: &records,
            },
        );

        Ok(())
    })
}

unsafe extern "C" fn st_update_hash<B: Bridge>(
    _: *mut hashcat_ctx_t,
    _: *mut c_void,
) -> *const c_char {
    B::SELFTEST.map_or(ptr::null(), |(hash, _)| hash.as_ptr())
}

unsafe extern "C" fn st_update_pass<B: Bridge>(
    _: *mut hashcat_ctx_t,
    _: *mut c_void,
) -> *const c_char {
    B::SELFTEST.map_or(ptr::null(), |(_, pass)| pass.as_ptr())
}
