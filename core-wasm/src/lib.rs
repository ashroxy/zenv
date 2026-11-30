// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use core::slice;
use std::alloc::{alloc, dealloc, Layout};

#[link(wasm_import_module = "env")]
extern "C" {
    fn zenv_random_fill(ptr: u32, len: u32) -> i32;
}

fn custom_getrandom(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    if dest.is_empty() {
        return Ok(());
    }
    let rc = unsafe { zenv_random_fill(dest.as_mut_ptr() as u32, dest.len() as u32) };
    if rc == 0 {
        Ok(())
    } else {
        Err(getrandom::Error::UNSUPPORTED)
    }
}

getrandom::register_custom_getrandom!(custom_getrandom);

#[no_mangle]
pub extern "C" fn zenv_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return core::ptr::null_mut();
    };
    unsafe { alloc(layout) }
}

#[no_mangle]
pub extern "C" fn zenv_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        unsafe { dealloc(ptr, layout) };
    }
}

/// Dispatches a UTF-8 JSON request in linear memory and returns `(out_ptr << 32) | out_len`.
/// Caller must free the returned buffer with `zenv_free`.
#[no_mangle]
pub extern "C" fn zenv_dispatch(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() || len == 0 {
        return 0;
    }
    let req_bytes = unsafe { slice::from_raw_parts(ptr, len) };
    let Ok(req_str) = core::str::from_utf8(req_bytes) else {
        return pack_response(br#"{"ok":false,"error":"invalid utf8 request"}"#);
    };

    let response = zenv_core::rpc::dispatch(req_str);
    pack_response(response.as_bytes())
}

fn pack_response(bytes: &[u8]) -> u64 {
    let out_len = bytes.len();
    let out_ptr = zenv_alloc(out_len);
    if out_ptr.is_null() {
        return 0;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, out_len);
    }
    ((out_ptr as u64) << 32) | (out_len as u64)
}
