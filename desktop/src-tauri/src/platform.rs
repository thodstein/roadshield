//! Windows-specific security primitives: DPAPI secret protection and Windows Hello consent.

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn protect_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Err("empty secret".into());
        }
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err("DPAPI CryptProtectData failed".into());
        }
        let result = unsafe {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        unsafe {
            LocalFree(output.pbData as *mut core::ffi::c_void);
        }
        Ok(result)
    }

    fn unprotect_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Err("empty DPAPI blob".into());
        }
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err("DPAPI CryptUnprotectData failed".into());
        }
        let result = unsafe {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        unsafe {
            LocalFree(output.pbData as *mut core::ffi::c_void);
        }
        Ok(result)
    }

    pub fn protect_secret_base64(plaintext_b64: &str) -> Result<String, String> {
        let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, plaintext_b64)
            .map_err(|e| format!("invalid base64: {e}"))?;
        let protected = protect_bytes(&raw)?;
        Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            protected,
        ))
    }

    pub fn unprotect_secret_base64(protected_b64: &str) -> Result<String, String> {
        let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, protected_b64)
            .map_err(|e| format!("invalid base64: {e}"))?;
        let plain = unprotect_bytes(&raw)?;
        Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            plain,
        ))
    }

    /// Windows Hello consent prompt (UserConsentVerifier). Returns true only when verified.
    pub fn verify_windows_hello(reason: &str) -> Result<bool, String> {
        use windows::core::HSTRING;
        use windows::Security::Credentials::UI::{
            UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
        };
        let availability = UserConsentVerifier::CheckAvailabilityAsync()
            .map_err(|e| format!("Windows Hello availability: {e}"))?
            .get()
            .map_err(|e| format!("Windows Hello availability: {e}"))?;
        if availability != UserConsentVerifierAvailability::Available {
            return Ok(false);
        }
        let result = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(reason))
            .map_err(|e| format!("Windows Hello prompt: {e}"))?
            .get()
            .map_err(|e| format!("Windows Hello prompt: {e}"))?;
        Ok(result == UserConsentVerificationResult::Verified)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dpapi_roundtrip_and_tamper_detection() {
            let encoded = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"roadshield-secret-value",
            );
            let protected = protect_secret_base64(&encoded).expect("protect");
            assert_ne!(protected, encoded);
            assert_eq!(unprotect_secret_base64(&protected).expect("unprotect"), encoded);
            let mut tampered = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &protected,
            )
            .unwrap();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            let bad = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, tampered);
            assert!(unprotect_secret_base64(&bad).is_err());
            assert!(protect_secret_base64("not-base64!!").is_err());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn protect_secret_base64(_plaintext_b64: &str) -> Result<String, String> {
        Err("DPAPI is only available on Windows".into())
    }

    pub fn unprotect_secret_base64(_protected_b64: &str) -> Result<String, String> {
        Err("DPAPI is only available on Windows".into())
    }

    pub fn verify_windows_hello(_reason: &str) -> Result<bool, String> {
        Err("Windows Hello is only available on Windows".into())
    }
}

pub use imp::{protect_secret_base64, unprotect_secret_base64, verify_windows_hello};
