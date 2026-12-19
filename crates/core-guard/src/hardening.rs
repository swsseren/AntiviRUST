use anyhow::{Context, Result};
use windows::Win32::System::{LibraryLoader::*, Threading::*};

pub fn lock() -> Result<()> {
    // SAFETY: This documented search flag requires no caller-owned storage.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .context("DLL search policy")?;
    // All three SDK structures are a single DWORD union. Bit zero selects
    // ProhibitDynamicCode, DisableExtensionPoints and MicrosoftSignedOnly.
    let flags = 1u32;
    for policy in [
        ProcessDynamicCodePolicy,
        ProcessExtensionPointDisablePolicy,
        ProcessSignaturePolicy,
    ] {
        // SAFETY: Each selected policy consumes exactly one aligned DWORD synchronously.
        unsafe {
            SetProcessMitigationPolicy(policy, std::ptr::from_ref(&flags).cast(), size_of::<u32>())
        }
        .with_context(|| format!("mitigation {policy:?}"))?;
    }
    Ok(())
}
