// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;

#[no_mangle]
pub extern "system" fn Java_com_zenv_app_ZenvCoreBridge_nativeDispatch<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
) -> jstring {
    let req: String = match env.get_string(&request_json) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string(r#"{"ok":false,"error":"invalid JNI request string"}"#)
                .map(|s| s.into_raw())
                .unwrap_or(core::ptr::null_mut());
        }
    };

    let resp = zenv_core::rpc::dispatch(&req);
    env.new_string(resp)
        .map(|s| s.into_raw())
        .unwrap_or(core::ptr::null_mut())
}
