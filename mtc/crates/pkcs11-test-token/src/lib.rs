//! Test-only in-memory PKCS#11 shared library exposing deterministic ML-DSA
//! keys backed by `aws-lc-rs` so `activity-mtc` integration tests execute the
//! real `cryptoki` FFI driver (`libloading`, `C_Initialize`, `C_Login`,
//! `C_FindObjects`, `C_GetAttributeValue`, `C_SignInit(CKM_ML_DSA)`, `C_Sign`).

#![allow(non_snake_case)]

use std::collections::HashMap;
use std::ptr;
use std::sync::{Mutex, OnceLock};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
};
use cryptoki_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_PTR, CK_BBOOL, CK_BYTE_PTR, CK_FALSE, CK_FLAGS, CK_FUNCTION_LIST,
    CK_FUNCTION_LIST_PTR_PTR, CK_MECHANISM_PTR, CK_NOTIFY, CK_OBJECT_CLASS, CK_OBJECT_HANDLE,
    CK_OBJECT_HANDLE_PTR, CK_PROFILE_ID, CK_RV, CK_SESSION_HANDLE, CK_SESSION_HANDLE_PTR,
    CK_SIGN_ADDITIONAL_CONTEXT, CK_SLOT_ID, CK_SLOT_ID_PTR, CK_TOKEN_INFO_PTR, CK_TRUE, CK_ULONG,
    CK_ULONG_PTR, CK_UNAVAILABLE_INFORMATION, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_VERSION,
    CK_VOID_PTR, CKA_ALWAYS_SENSITIVE, CKA_CLASS, CKA_EXTRACTABLE, CKA_ID, CKA_KEY_TYPE, CKA_LABEL,
    CKA_NEVER_EXTRACTABLE, CKA_PARAMETER_SET, CKA_SENSITIVE, CKA_SIGN, CKA_VALUE,
    CKF_TOKEN_PRESENT, CKK_ML_DSA, CKM_ML_DSA, CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CKP_ML_DSA_44,
    CKP_ML_DSA_87, CKR_ARGUMENTS_BAD, CKR_ATTRIBUTE_TYPE_INVALID, CKR_BUFFER_TOO_SMALL,
    CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_ERROR, CKR_KEY_HANDLE_INVALID, CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID, CKR_OK, CKR_OPERATION_NOT_INITIALIZED, CKR_PIN_INCORRECT,
    CKR_SESSION_HANDLE_INVALID, CKR_SLOT_ID_INVALID, CKR_USER_NOT_LOGGED_IN, CKU_USER,
};

const TEST_SLOT_ID: CK_SLOT_ID = 1;
const TEST_TOKEN_LABEL: &[u8] = b"mtc-mirror";
const TEST_USER_PIN: &[u8] = b"test-pin";

struct TokenObject {
    handle: CK_OBJECT_HANDLE,
    class: CK_OBJECT_CLASS,
    label: Vec<u8>,
    id: Vec<u8>,
    sign: Option<bool>,
    sensitive: Option<bool>,
    extractable: Option<bool>,
    always_sensitive: Option<bool>,
    never_extractable: Option<bool>,
    param_set: Option<CK_PROFILE_ID>,
    raw_public: Option<Vec<u8>>,
    signer: Option<PqdsaKeyPair>,
    sig_len: usize,
}

struct SessionState {
    logged_in: bool,
    find_results: Option<Vec<CK_OBJECT_HANDLE>>,
    find_cursor: usize,
    sign_key: Option<CK_OBJECT_HANDLE>,
}

struct TokenState {
    initialized: bool,
    next_session: CK_SESSION_HANDLE,
    sessions: HashMap<CK_SESSION_HANDLE, SessionState>,
    objects: Vec<TokenObject>,
}

fn state() -> &'static Mutex<TokenState> {
    static STATE: OnceLock<Mutex<TokenState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(TokenState {
            initialized: false,
            next_session: 1,
            sessions: HashMap::new(),
            objects: build_test_objects(),
        })
    })
}

fn generate_key(alg: &'static PqdsaSigningAlgorithm, raw_len: usize) -> (PqdsaKeyPair, Vec<u8>) {
    let pair = PqdsaKeyPair::generate(alg).expect("generate ML-DSA key");
    let spki = pair.public_key().as_der().expect("spki der");
    let spki_bytes = spki.as_ref();
    let raw = spki_bytes[spki_bytes.len() - raw_len..].to_vec();
    (pair, raw)
}

#[allow(clippy::too_many_arguments)]
fn push_key_pair(
    out: &mut Vec<TokenObject>,
    next_handle: &mut CK_OBJECT_HANDLE,
    label: &str,
    id: &[u8],
    alg: &'static PqdsaSigningAlgorithm,
    raw_len: usize,
    sig_len: usize,
    param_set: Option<CK_PROFILE_ID>,
    sign: Option<bool>,
    sensitive: Option<bool>,
    extractable: Option<bool>,
    always_sensitive: Option<bool>,
    never_extractable: Option<bool>,
    include_public: bool,
    mismatch_public: bool,
) {
    let (pair, raw_pub) = generate_key(alg, raw_len);
    let priv_handle = *next_handle;
    *next_handle += 1;
    out.push(TokenObject {
        handle: priv_handle,
        class: CKO_PRIVATE_KEY,
        label: label.as_bytes().to_vec(),
        id: id.to_vec(),
        sign,
        sensitive,
        extractable,
        always_sensitive,
        never_extractable,
        param_set,
        raw_public: None,
        signer: Some(pair),
        sig_len,
    });
    if include_public {
        let pub_bytes = if mismatch_public {
            let (_, other_pub) = generate_key(alg, raw_len);
            other_pub
        } else {
            raw_pub
        };
        let pub_handle = *next_handle;
        *next_handle += 1;
        out.push(TokenObject {
            handle: pub_handle,
            class: CKO_PUBLIC_KEY,
            label: label.as_bytes().to_vec(),
            id: id.to_vec(),
            sign: None,
            sensitive: None,
            extractable: None,
            always_sensitive: None,
            never_extractable: None,
            param_set,
            raw_public: Some(pub_bytes),
            signer: None,
            sig_len: 0,
        });
    }
}

fn build_test_objects() -> Vec<TokenObject> {
    let mut out = Vec::new();
    let mut h = 100;

    // 1. Valid ML-DSA-44 key meeting all non-exportability invariants.
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-good",
        &[0x01, 0x02],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(false),
        Some(true),
        Some(true),
        true,
        false,
    );
    // 2. Extractable key (CKA_EXTRACTABLE=true) -> must be refused.
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-extractable",
        &[0x02],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(true),
        Some(true),
        Some(false),
        true,
        false,
    );
    // 3. Non-sensitive key (CKA_SENSITIVE=false) -> must be refused.
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-nonsensitive",
        &[0x03],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(false),
        Some(false),
        Some(false),
        Some(true),
        true,
        false,
    );
    // 4. Not always-sensitive -> must be refused.
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-not-always-sensitive",
        &[0x04],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(false),
        Some(false),
        Some(true),
        true,
        false,
    );
    // 5. Not never-extractable -> must be refused.
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-not-never-extractable",
        &[0x05],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(false),
        Some(true),
        Some(false),
        true,
        false,
    );
    // 6a. Missing CKA_SENSITIVE -> must fail closed on CKA_SENSITIVE!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-missing-sensitive",
        &[0x06],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        None,
        Some(false),
        Some(true),
        Some(true),
        true,
        false,
    );
    // 6b. Missing CKA_EXTRACTABLE -> must fail closed on CKA_EXTRACTABLE!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-missing-extractable",
        &[0x16],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        None,
        Some(true),
        Some(true),
        true,
        false,
    );
    // 6c. Missing CKA_ALWAYS_SENSITIVE -> must fail closed on CKA_ALWAYS_SENSITIVE!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-missing-always-sensitive",
        &[0x26],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(false),
        None,
        Some(true),
        true,
        false,
    );
    // 6d. Missing CKA_NEVER_EXTRACTABLE -> must fail closed on CKA_NEVER_EXTRACTABLE!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-missing-never-extractable",
        &[0x36],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(false),
        Some(true),
        None,
        true,
        false,
    );
    // 7. Missing CKA_PARAMETER_SET -> must fail closed!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-missing-param",
        &[0x07],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        None,
        Some(true),
        Some(true),
        Some(false),
        Some(true),
        Some(true),
        true,
        false,
    );
    // 8. Wrong parameter set (ML-DSA-87) -> must fail with SignerError::Level!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-wrong-level",
        &[0x08],
        &ML_DSA_87_SIGNING,
        2592,
        4627,
        Some(CKP_ML_DSA_87),
        Some(true),
        Some(true),
        Some(false),
        Some(true),
        Some(true),
        true,
        false,
    );
    // 9. Public key object does not match private key -> must fail startup probe!
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-mismatched-pub",
        &[0x09],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(true),
        Some(true),
        Some(false),
        Some(true),
        Some(true),
        true,
        true,
    );
    // 10. Non-signing key (CKA_SIGN=false) -> must not be matched.
    push_key_pair(
        &mut out,
        &mut h,
        "mirror-no-sign",
        &[0x0a],
        &ML_DSA_44_SIGNING,
        1312,
        2420,
        Some(CKP_ML_DSA_44),
        Some(false),
        Some(true),
        Some(false),
        Some(true),
        Some(true),
        true,
        false,
    );
    out
}

unsafe extern "C" fn C_Initialize(_pInitArgs: CK_VOID_PTR) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    st.initialized = true;
    CKR_OK
}

unsafe extern "C" fn C_Finalize(_pReserved: CK_VOID_PTR) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    st.initialized = false;
    st.sessions.clear();
    CKR_OK
}

unsafe extern "C" fn C_GetSlotList(
    tokenPresent: CK_BBOOL,
    pSlotList: CK_SLOT_ID_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    let _ = tokenPresent;
    let Ok(st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    if !st.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pulCount.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        if pSlotList.is_null() {
            *pulCount = 1;
            return CKR_OK;
        }
        if *pulCount < 1 {
            *pulCount = 1;
            return CKR_BUFFER_TOO_SMALL;
        }
        *pSlotList = TEST_SLOT_ID;
        *pulCount = 1;
    }
    CKR_OK
}

unsafe extern "C" fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: CK_TOKEN_INFO_PTR) -> CK_RV {
    let Ok(st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    if !st.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != TEST_SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if pInfo.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        ptr::write_bytes(pInfo, 0, 1);
        let info = &mut *pInfo;
        info.label.fill(b' ');
        info.label[..TEST_TOKEN_LABEL.len()].copy_from_slice(TEST_TOKEN_LABEL);
        info.manufacturerID.fill(b' ');
        info.model.fill(b' ');
        info.serialNumber.fill(b' ');
        info.flags = CKF_TOKEN_PRESENT;
    }
    CKR_OK
}

unsafe extern "C" fn C_OpenSession(
    slotID: CK_SLOT_ID,
    _flags: CK_FLAGS,
    _pApplication: CK_VOID_PTR,
    _notify: CK_NOTIFY,
    phSession: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    if !st.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != TEST_SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if phSession.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let handle = st.next_session;
    st.next_session += 1;
    st.sessions.insert(
        handle,
        SessionState {
            logged_in: false,
            find_results: None,
            find_cursor: 0,
            sign_key: None,
        },
    );
    unsafe {
        *phSession = handle;
    }
    CKR_OK
}

unsafe extern "C" fn C_CloseSession(hSession: CK_SESSION_HANDLE) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    if st.sessions.remove(&hSession).is_none() {
        return CKR_SESSION_HANDLE_INVALID;
    }
    CKR_OK
}

unsafe extern "C" fn C_Login(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    pPin: CK_UTF8CHAR_PTR,
    ulPinLen: CK_ULONG,
) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    let Some(sess) = st.sessions.get_mut(&hSession) else {
        return CKR_SESSION_HANDLE_INVALID;
    };
    if userType != CKU_USER || pPin.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let pin = unsafe { std::slice::from_raw_parts(pPin, ulPinLen as usize) };
    if pin != TEST_USER_PIN {
        return CKR_PIN_INCORRECT;
    }
    sess.logged_in = true;
    CKR_OK
}

fn attr_matches(obj: &TokenObject, attr: &CK_ATTRIBUTE) -> bool {
    if attr.pValue.is_null() {
        return false;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(attr.pValue.cast::<u8>(), attr.ulValueLen as usize) };
    match attr.type_ {
        CKA_CLASS => {
            if bytes.len() != std::mem::size_of::<CK_OBJECT_CLASS>() {
                return false;
            }
            let val = CK_OBJECT_CLASS::from_ne_bytes(bytes.try_into().expect("class bytes"));
            obj.class == val
        }
        CKA_KEY_TYPE => {
            if bytes.len() != std::mem::size_of::<CK_ULONG>() {
                return false;
            }
            let val = CK_ULONG::from_ne_bytes(bytes.try_into().expect("key type bytes"));
            val == CKK_ML_DSA
        }
        CKA_LABEL => obj.label == bytes,
        CKA_ID => obj.id == bytes,
        CKA_SIGN => bytes.len() == 1 && obj.sign == Some(bytes[0] != CK_FALSE),
        _ => false,
    }
}

unsafe extern "C" fn C_FindObjectsInit(
    hSession: CK_SESSION_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    if !st.sessions.contains_key(&hSession) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let template = if ulCount == 0 {
        &[][..]
    } else if pTemplate.is_null() {
        return CKR_ARGUMENTS_BAD;
    } else {
        unsafe { std::slice::from_raw_parts(pTemplate, ulCount as usize) }
    };
    let matches: Vec<CK_OBJECT_HANDLE> = st
        .objects
        .iter()
        .filter(|obj| template.iter().all(|attr| attr_matches(obj, attr)))
        .map(|obj| obj.handle)
        .collect();
    if let Some(sess) = st.sessions.get_mut(&hSession) {
        sess.find_results = Some(matches);
        sess.find_cursor = 0;
    }
    CKR_OK
}

unsafe extern "C" fn C_FindObjects(
    hSession: CK_SESSION_HANDLE,
    phObject: CK_OBJECT_HANDLE_PTR,
    ulMaxObjectCount: CK_ULONG,
    pulObjectCount: CK_ULONG_PTR,
) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    let Some(sess) = st.sessions.get_mut(&hSession) else {
        return CKR_SESSION_HANDLE_INVALID;
    };
    if pulObjectCount.is_null() || (ulMaxObjectCount > 0 && phObject.is_null()) {
        return CKR_ARGUMENTS_BAD;
    }
    let Some(results) = &sess.find_results else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let remaining = &results[sess.find_cursor..];
    let count = remaining.len().min(ulMaxObjectCount as usize);
    for (i, &handle) in remaining.iter().take(count).enumerate() {
        unsafe {
            *phObject.add(i) = handle;
        }
    }
    sess.find_cursor += count;
    unsafe {
        *pulObjectCount = count as CK_ULONG;
    }
    CKR_OK
}

unsafe extern "C" fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    let Some(sess) = st.sessions.get_mut(&hSession) else {
        return CKR_SESSION_HANDLE_INVALID;
    };
    sess.find_results = None;
    sess.find_cursor = 0;
    CKR_OK
}

fn fill_attr(attr: &mut CK_ATTRIBUTE, data: Option<&[u8]>) -> CK_RV {
    let Some(bytes) = data else {
        attr.ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_ATTRIBUTE_TYPE_INVALID;
    };
    if attr.pValue.is_null() {
        attr.ulValueLen = bytes.len() as CK_ULONG;
        return CKR_OK;
    }
    if (attr.ulValueLen as usize) < bytes.len() {
        attr.ulValueLen = bytes.len() as CK_ULONG;
        return CKR_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), attr.pValue.cast::<u8>(), bytes.len());
    }
    attr.ulValueLen = bytes.len() as CK_ULONG;
    CKR_OK
}

unsafe extern "C" fn C_GetAttributeValue(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    let Ok(st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    if !st.sessions.contains_key(&hSession) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let Some(obj) = st.objects.iter().find(|o| o.handle == hObject) else {
        return CKR_KEY_HANDLE_INVALID;
    };
    if ulCount == 0 {
        return CKR_OK;
    }
    if pTemplate.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let attrs = unsafe { std::slice::from_raw_parts_mut(pTemplate, ulCount as usize) };
    let mut final_rv = CKR_OK;
    for attr in attrs {
        let rv = match attr.type_ {
            CKA_SENSITIVE => {
                let b = obj.sensitive.map(|v| [if v { CK_TRUE } else { CK_FALSE }]);
                fill_attr(attr, b.as_ref().map(|x| x.as_slice()))
            }
            CKA_EXTRACTABLE => {
                let b = obj
                    .extractable
                    .map(|v| [if v { CK_TRUE } else { CK_FALSE }]);
                fill_attr(attr, b.as_ref().map(|x| x.as_slice()))
            }
            CKA_ALWAYS_SENSITIVE => {
                let b = obj
                    .always_sensitive
                    .map(|v| [if v { CK_TRUE } else { CK_FALSE }]);
                fill_attr(attr, b.as_ref().map(|x| x.as_slice()))
            }
            CKA_NEVER_EXTRACTABLE => {
                let b = obj
                    .never_extractable
                    .map(|v| [if v { CK_TRUE } else { CK_FALSE }]);
                fill_attr(attr, b.as_ref().map(|x| x.as_slice()))
            }
            CKA_PARAMETER_SET => {
                let p = obj.param_set.map(CK_ULONG::to_ne_bytes);
                fill_attr(attr, p.as_ref().map(|x| x.as_slice()))
            }
            CKA_VALUE => fill_attr(attr, obj.raw_public.as_deref()),
            _ => fill_attr(attr, None),
        };
        if rv != CKR_OK && final_rv == CKR_OK {
            final_rv = rv;
        }
    }
    final_rv
}

unsafe extern "C" fn C_SignInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    let Some(sess) = st.sessions.get(&hSession) else {
        return CKR_SESSION_HANDLE_INVALID;
    };
    if !sess.logged_in {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if pMechanism.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mech = unsafe { &*pMechanism };
    if mech.mechanism != CKM_ML_DSA {
        return CKR_MECHANISM_INVALID;
    }
    // Enforce pure ML-DSA with empty context.
    if !mech.pParameter.is_null() {
        if mech.ulParameterLen as usize != std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() {
            return CKR_MECHANISM_PARAM_INVALID;
        }
        let ctx =
            unsafe { ptr::read_unaligned(mech.pParameter.cast::<CK_SIGN_ADDITIONAL_CONTEXT>()) };
        if ctx.ulContextLen != 0 {
            return CKR_MECHANISM_PARAM_INVALID;
        }
    }
    let has_key = st
        .objects
        .iter()
        .any(|o| o.handle == hKey && o.signer.is_some());
    if !has_key {
        return CKR_KEY_HANDLE_INVALID;
    }
    if let Some(sess) = st.sessions.get_mut(&hSession) {
        sess.sign_key = Some(hKey);
    }
    CKR_OK
}

unsafe extern "C" fn C_Sign(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    let Ok(mut st) = state().lock() else {
        return CKR_DEVICE_ERROR;
    };
    let Some(key_handle) = st.sessions.get(&hSession).and_then(|s| s.sign_key) else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    if pulSignatureLen.is_null() || (ulDataLen > 0 && pData.is_null()) {
        return CKR_ARGUMENTS_BAD;
    }
    let Some(obj) = st.objects.iter().find(|o| o.handle == key_handle) else {
        return CKR_KEY_HANDLE_INVALID;
    };
    let Some(pair) = &obj.signer else {
        return CKR_KEY_HANDLE_INVALID;
    };
    let sig_len = obj.sig_len;
    if pSignature.is_null() {
        unsafe {
            *pulSignatureLen = sig_len as CK_ULONG;
        }
        return CKR_OK;
    }
    unsafe {
        if (*pulSignatureLen as usize) < sig_len {
            *pulSignatureLen = sig_len as CK_ULONG;
            return CKR_BUFFER_TOO_SMALL;
        }
    }
    let msg = if ulDataLen == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(pData, ulDataLen as usize) }
    };
    let mut sig = vec![0u8; sig_len];
    let Ok(written) = pair.sign(msg, &mut sig) else {
        return CKR_DEVICE_ERROR;
    };
    unsafe {
        ptr::copy_nonoverlapping(sig.as_ptr(), pSignature, written);
        *pulSignatureLen = written as CK_ULONG;
    }
    if let Some(sess) = st.sessions.get_mut(&hSession) {
        sess.sign_key = None;
    }
    CKR_OK
}

static mut FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: None,
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: None,
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: None,
    C_GetMechanismInfo: None,
    C_InitToken: None,
    C_InitPIN: None,
    C_SetPIN: None,
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: None,
    C_GetSessionInfo: None,
    C_GetOperationState: None,
    C_SetOperationState: None,
    C_Login: Some(C_Login),
    C_Logout: None,
    C_CreateObject: None,
    C_CopyObject: None,
    C_DestroyObject: None,
    C_GetObjectSize: None,
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: None,
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: None,
    C_Encrypt: None,
    C_EncryptUpdate: None,
    C_EncryptFinal: None,
    C_DecryptInit: None,
    C_Decrypt: None,
    C_DecryptUpdate: None,
    C_DecryptFinal: None,
    C_DigestInit: None,
    C_Digest: None,
    C_DigestUpdate: None,
    C_DigestKey: None,
    C_DigestFinal: None,
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: None,
    C_SignFinal: None,
    C_SignRecoverInit: None,
    C_SignRecover: None,
    C_VerifyInit: None,
    C_Verify: None,
    C_VerifyUpdate: None,
    C_VerifyFinal: None,
    C_VerifyRecoverInit: None,
    C_VerifyRecover: None,
    C_DigestEncryptUpdate: None,
    C_DecryptDigestUpdate: None,
    C_SignEncryptUpdate: None,
    C_DecryptVerifyUpdate: None,
    C_GenerateKey: None,
    C_GenerateKeyPair: None,
    C_WrapKey: None,
    C_UnwrapKey: None,
    C_DeriveKey: None,
    C_SeedRandom: None,
    C_GenerateRandom: None,
    C_GetFunctionStatus: None,
    C_CancelFunction: None,
    C_WaitForSlotEvent: None,
};

/// PKCS#11 v2.40 entry point discovered via `libloading` by `cryptoki`.
///
/// # Safety
/// Caller must pass a valid non-null `ppFunctionList` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(ppFunctionList: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if ppFunctionList.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        *ppFunctionList = ptr::addr_of_mut!(FUNCTION_LIST);
    }
    CKR_OK
}
