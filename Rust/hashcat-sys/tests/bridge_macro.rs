/*
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//! The callback table as the core reads it. A launch needs a run, which `tools/test.py -m 74000` covers.

use std::{ffi::CStr, mem, ptr};

use hashcat_sys::{
    Bridge, BridgeParams, HashRecord, Outputs,
    abi::{bridge_ctx_t, hashcat_ctx_t, user_options_t},
    hashcat_bridge,
};

struct Dummy;

impl Bridge for Dummy {
    type ThreadState = ();

    const SELFTEST: Option<(&'static CStr, &'static CStr)> = Some((c"00*salt", c"pass"));

    fn init(_params: BridgeParams) -> Self {
        Dummy
    }

    fn calc_hash(&self, _state: &mut (), password: &[u8], _record: &HashRecord, out: &mut Outputs) {
        out.push(password);
    }
}

hashcat_bridge!(Dummy);

#[test]
fn the_plugin_comes_up() {
    let mut user_options: user_options_t = unsafe { mem::zeroed() };
    let mut hashcat_ctx: hashcat_ctx_t = unsafe { mem::zeroed() };
    let mut ctx: bridge_ctx_t = unsafe { mem::zeroed() };

    hashcat_ctx.user_options = &mut user_options;

    unsafe { bridge_init(&mut ctx) };

    assert_eq!(ctx.bridge_context_size, mem::size_of::<bridge_ctx_t>());

    unsafe {
        let hash = ctx.st_update_hash.unwrap()(&mut hashcat_ctx, ptr::null_mut());
        let pass = ctx.st_update_pass.unwrap()(&mut hashcat_ctx, ptr::null_mut());

        assert_eq!(CStr::from_ptr(hash), c"00*salt");
        assert_eq!(CStr::from_ptr(pass), c"pass");

        let platform = ctx.platform_init.unwrap()(&mut hashcat_ctx);

        assert!(!platform.is_null());

        let units = ctx.get_unit_count.unwrap()(&mut hashcat_ctx, platform);

        assert!(units >= 1);

        let info = ctx.get_unit_info.unwrap()(&mut hashcat_ctx, platform, units - 1);

        assert!(
            CStr::from_ptr(info)
                .to_bytes()
                .starts_with(b"Rust [bridge_hashcat-sys.")
        );

        ctx.platform_term.unwrap()(&mut hashcat_ctx, platform);
    }
}
