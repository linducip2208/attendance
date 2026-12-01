//! Session token protection via AndroidKeyStore (AES/GCM/NoPadding).
//!
//! Design: the AES key never leaves the TEE-backed keystore (`KEY_ALIAS`);
//! only IV+ciphertext touch the app-private file `session.bin`. Memory holds
//! the live copy; the encrypted file restores sessions across restarts.
//! No password, no user-auth binding (would force a lock screen); the threat
//! model is at-rest extraction, which this defeats.
//! All JNI failures are returned as Err (never silent); device-only.

pub const KEY_ALIAS: &str = "ag-session-key";
pub const SESSION_FILE: &str = "/data/data/id.attendance.guard/files/session.bin";

/// IV(12) || ciphertext blob (host-testable, pure).
pub fn encode_blob(iv: &[u8], ct: &[u8]) -> Vec<u8> {
    debug_assert_eq!(iv.len(), 12);
    [iv, ct].concat()
}

/// Split a blob back into (iv, ciphertext).
pub fn decode_blob(blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if blob.len() < 13 {
        return None;
    }
    Some((blob[..12].to_vec(), blob[12..].to_vec()))
}

#[cfg(target_os = "android")]
pub fn store_token(token: &str) -> Result<(), String> {
    use jni::objects::{JObject, JValue};
    let ctx = ndk_context::android_context();
    if ctx.vm().is_null() || ctx.context().is_null() {
        return Err("no android context".to_string());
    }
    let vm =
        unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) }.map_err(|e| format!("vm handle: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("attach: {e}"))?;
    let null = JObject::null();
    // ---- KeyStore handle ----
    let ks_name = JObject::from(
        env.new_string("AndroidKeyStore")
            .map_err(|e| format!("ks name: {e}"))?,
    );
    let ks = env
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&ks_name)],
        )
        .map_err(|e| format!("getInstance: {e}"))?
        .l()
        .map_err(|e| format!("keystore obj: {e}"))?;
    env.call_method(
        &ks,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&null)],
    )
    .map_err(|e| {
        let _ = env.exception_clear();
        format!("ks load: {e}")
    })?;
    // ---- Generate key on first run ----
    let alias = JObject::from(
        env.new_string(KEY_ALIAS)
            .map_err(|e| format!("alias: {e}"))?,
    );
    let has: bool = env
        .call_method(
            &ks,
            "containsAlias",
            "(Ljava/lang/String;)Z",
            &[JValue::Object(&alias)],
        )
        .map_err(|e| format!("containsAlias: {e}"))?
        .z()
        .map_err(|e| format!("alias flag: {e}"))?;
    if !has {
        ensure_key(&mut env)?;
    }
    // ---- Encrypt ----
    let key = env
        .call_method(
            &ks,
            "getKey",
            "(Ljava/lang/String;[C)Ljava/security/Key;",
            &[JValue::Object(&alias), JValue::Object(&null)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("getKey: {e}")
        })?
        .l()
        .map_err(|e| format!("key obj: {e}"))?;
    let tx = JObject::from(
        env.new_string("AES/GCM/NoPadding")
            .map_err(|e| format!("tx: {e}"))?,
    );
    let cipher = env
        .call_static_method(
            "javax/crypto/Cipher",
            "getInstance",
            "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            &[JValue::Object(&tx)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("cipher instance: {e}")
        })?
        .l()
        .map_err(|e| format!("cipher obj: {e}"))?;
    // Cipher.ENCRYPT_MODE == 1
    env.call_method(
        &cipher,
        "init",
        "(ILjava/security/Key;)V",
        &[JValue::Int(1), JValue::Object(&key)],
    )
    .map_err(|e| {
        let _ = env.exception_clear();
        format!("cipher init: {e}")
    })?;
    let pt = JObject::from(
        env.byte_array_from_slice(token.as_bytes())
            .map_err(|e| format!("plaintext: {e}"))?,
    );
    let ct_arr = env
        .call_method(&cipher, "doFinal", "([B)[B", &[JValue::Object(&pt)])
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("doFinal: {e}")
        })?
        .l()
        .map_err(|e| format!("ct obj: {e}"))?;
    let iv_arr = env
        .call_method(&cipher, "getIV", "()[B", &[])
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("getIV: {e}")
        })?
        .l()
        .map_err(|e| format!("iv obj: {e}"))?;
    let ct: Vec<u8> = env
        .convert_byte_array(&jni::objects::JByteArray::from(ct_arr))
        .map_err(|e| format!("ct bytes: {e}"))?;
    let iv: Vec<u8> = env
        .convert_byte_array(&jni::objects::JByteArray::from(iv_arr))
        .map_err(|e| format!("iv bytes: {e}"))?;
    std::fs::write(SESSION_FILE, encode_blob(&iv, &ct))
        .map_err(|e| format!("write session.bin: {e}"))?;
    Ok(())
}

/// Create the AES key inside AndroidKeyStore (first run only).
#[cfg(target_os = "android")]
fn ensure_key(env: &mut jni::JNIEnv) -> Result<(), String> {
    use jni::objects::{JObject, JValue};
    let kg_alg = JObject::from(env.new_string("AES").map_err(|e| format!("kg alg: {e}"))?);
    let ks_name = JObject::from(
        env.new_string("AndroidKeyStore")
            .map_err(|e| format!("ks name: {e}"))?,
    );
    let kg = env
        .call_static_method(
            "javax/crypto/KeyGenerator",
            "getInstance",
            "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
            &[JValue::Object(&kg_alg), JValue::Object(&ks_name)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("keygen instance: {e}")
        })?
        .l()
        .map_err(|e| format!("keygen obj: {e}"))?;
    let alias = JObject::from(
        env.new_string(KEY_ALIAS)
            .map_err(|e| format!("alias: {e}"))?,
    );
    // PURPOSE_ENCRYPT(1) | PURPOSE_DECRYPT(2)
    let mut spec = env
        .new_object(
            "android/security/keystore/KeyGenParameterSpec$Builder",
            "(Ljava/lang/String;I)V",
            &[JValue::Object(&alias), JValue::Int(1 | 2)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("spec builder: {e}")
        })?;
    for (m, sig, arg) in [
        (
            "setBlockModes",
            "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
            "GCM",
        ),
        (
            "setEncryptionPaddings",
            "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
            "NoPadding",
        ),
    ] {
        let elem = JObject::from(env.new_string(arg).map_err(|e| format!("mode: {e}"))?);
        let arr = env
            .new_object_array(1, "java/lang/String", elem)
            .map_err(|e| {
                let _ = env.exception_clear();
                format!("mode array: {e}")
            })?;
        let arr_obj = JObject::from(arr);
        spec = env
            .call_method(&spec, m, sig, &[JValue::Object(&arr_obj)])
            .map_err(|e| {
                let _ = env.exception_clear();
                format!("{m}: {e}")
            })?
            .l()
            .map_err(|e| format!("{m} obj: {e}"))?;
    }
    let params = env
        .call_method(
            &spec,
            "build",
            "()Landroid/security/keystore/KeyGenParameterSpec;",
            &[],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("spec build: {e}")
        })?
        .l()
        .map_err(|e| format!("spec obj: {e}"))?;
    env.call_method(
        &kg,
        "init",
        "(Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[JValue::Object(&params)],
    )
    .map_err(|e| {
        let _ = env.exception_clear();
        format!("keygen init: {e}")
    })?;
    env.call_method(&kg, "generateKey", "()Ljavax/crypto/SecretKey;", &[])
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("generateKey: {e}")
        })?;
    Ok(())
}

#[cfg(target_os = "android")]
pub fn load_token() -> Result<String, String> {
    use jni::objects::{JObject, JValue};
    let blob = std::fs::read(SESSION_FILE).map_err(|e| format!("read session.bin: {e}"))?;
    let (iv, ct) = decode_blob(&blob).ok_or_else(|| "corrupt session.bin".to_string())?;
    let ctx = ndk_context::android_context();
    if ctx.vm().is_null() || ctx.context().is_null() {
        return Err("no android context".to_string());
    }
    let vm =
        unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) }.map_err(|e| format!("vm handle: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("attach: {e}"))?;
    let null = JObject::null();
    let ks_name = JObject::from(
        env.new_string("AndroidKeyStore")
            .map_err(|e| format!("ks name: {e}"))?,
    );
    let ks = env
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&ks_name)],
        )
        .map_err(|e| format!("getInstance: {e}"))?
        .l()
        .map_err(|e| format!("keystore obj: {e}"))?;
    env.call_method(
        &ks,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&null)],
    )
    .map_err(|e| {
        let _ = env.exception_clear();
        format!("ks load: {e}")
    })?;
    let alias = JObject::from(
        env.new_string(KEY_ALIAS)
            .map_err(|e| format!("alias: {e}"))?,
    );
    let key = env
        .call_method(
            &ks,
            "getKey",
            "(Ljava/lang/String;[C)Ljava/security/Key;",
            &[JValue::Object(&alias), JValue::Object(&null)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("getKey: {e}")
        })?
        .l()
        .map_err(|e| format!("key obj: {e}"))?;
    let tx = JObject::from(
        env.new_string("AES/GCM/NoPadding")
            .map_err(|e| format!("tx: {e}"))?,
    );
    let cipher = env
        .call_static_method(
            "javax/crypto/Cipher",
            "getInstance",
            "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            &[JValue::Object(&tx)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("cipher instance: {e}")
        })?
        .l()
        .map_err(|e| format!("cipher obj: {e}"))?;
    let iv_arr = JObject::from(
        env.byte_array_from_slice(&iv)
            .map_err(|e| format!("iv: {e}"))?,
    );
    let spec = env
        .new_object(
            "javax/crypto/spec/GCMParameterSpec",
            "(I[B)V",
            &[JValue::Int(128), JValue::Object(&iv_arr)],
        )
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("gcm spec: {e}")
        })?;
    // Cipher.DECRYPT_MODE == 2
    env.call_method(
        &cipher,
        "init",
        "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[JValue::Int(2), JValue::Object(&key), JValue::Object(&spec)],
    )
    .map_err(|e| {
        let _ = env.exception_clear();
        format!("cipher init: {e}")
    })?;
    let ct_arr = JObject::from(
        env.byte_array_from_slice(&ct)
            .map_err(|e| format!("ct: {e}"))?,
    );
    let pt_arr = env
        .call_method(&cipher, "doFinal", "([B)[B", &[JValue::Object(&ct_arr)])
        .map_err(|e| {
            let _ = env.exception_clear();
            format!("doFinal: {e}")
        })?
        .l()
        .map_err(|e| format!("pt obj: {e}"))?;
    let pt: Vec<u8> = env
        .convert_byte_array(&jni::objects::JByteArray::from(pt_arr))
        .map_err(|e| format!("pt bytes: {e}"))?;
    String::from_utf8(pt).map_err(|e| format!("token utf8: {e}"))
}

#[cfg(target_os = "android")]
pub fn clear_token() {
    let _ = std::fs::remove_file(std::path::Path::new(SESSION_FILE));
}

#[cfg(not(target_os = "android"))]
pub fn store_token(_token: &str) -> Result<(), String> {
    Err("keystore is device-only (not on Android)".to_string())
}

#[cfg(not(target_os = "android"))]
pub fn load_token() -> Result<String, String> {
    Err("keystore is device-only (not on Android)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blob_roundtrip() {
        let iv = vec![7u8; 12];
        let ct = b"secret-bytes".to_vec();
        let blob = encode_blob(&iv, &ct);
        assert_eq!(blob.len(), 24);
        let (i2, c2) = decode_blob(&blob).unwrap();
        assert_eq!(i2, iv);
        assert_eq!(c2, ct);
    }
    #[test]
    fn blob_rejects_short() {
        assert!(decode_blob(&[1u8; 12]).is_none());
        assert!(decode_blob(&[]).is_none());
    }
    #[test]
    fn non_android_keystore_errors_honestly() {
        #[cfg(not(target_os = "android"))]
        {
            assert!(store_token("x").is_err());
            assert!(load_token().is_err());
        }
    }
}
