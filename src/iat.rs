//! PE64 IAT walker, slot patching/restoration, ToolHelp module sweep,
//! and `GameAssembly.dll` IL2CPP hardcoded P/Invoke table (`kKernel32Functions`) patching.

use crate::hooks_file;
use crate::hooks_registry;
use crate::log::{from_ansi_ptr, log_line, to_ansi_string, to_wide_nul};
use crate::path::equals_ci;
use core::ffi::c_void;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, HMODULE, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_NT_HEADERS64, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleFileNameW, GetModuleHandleExW,
    GetModuleHandleW, GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};
use windows_sys::Win32::System::SystemServices::{
    IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_IMPORT_BY_NAME, IMAGE_IMPORT_DESCRIPTOR,
    IMAGE_NT_SIGNATURE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::System::WindowsProgramming::IMAGE_THUNK_DATA64;

const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;

/// IL2CPP `kKernel32Functions` hardcoded P/Invoke table RVA in `GameAssembly.dll`.
pub const GA_KERNEL32_TABLE_RVA: usize = 0x3aa2520;
/// Number of entries in `kKernel32Functions`.
pub const GA_KERNEL32_TABLE_COUNT: usize = 23;
/// Lazy P/Invoke cache slot for `GetFileAttributesExW` in `GameAssembly.dll`.
pub const GA_CACHE_GET_FILE_ATTR_EX_W_RVA: usize = 0x3aab810;
/// Lazy P/Invoke cache slot for `FindFirstFileExW` in `GameAssembly.dll`.
pub const GA_CACHE_FIND_FIRST_EX_W_RVA: usize = 0x3aab7f0;

#[repr(C)]
struct Il2CppHardcodedPInvokeEntry {
    name: *const u8,
    func: *mut c_void,
    len: usize,
}

#[derive(Clone, Copy)]
struct PatchRecord {
    module: usize,
    slot: usize,
    original: usize,
}

struct PatchState {
    patches: Vec<PatchRecord>,
    patched_bases: HashSet<usize>,
}

static PATCH_STATE: OnceLock<Mutex<PatchState>> = OnceLock::new();
static GA_PINVOKE_PATCHED: AtomicBool = AtomicBool::new(false);

fn patch_state() -> &'static Mutex<PatchState> {
    PATCH_STATE.get_or_init(|| {
        Mutex::new(PatchState {
            patches: Vec::new(),
            patched_bases: HashSet::new(),
        })
    })
}

/// Return the `HMODULE` containing this crate's code (without incrementing refcount).
pub fn self_module() -> HMODULE {
    let mut hmod: HMODULE = core::ptr::null_mut();
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            self_module as *const u16,
            &mut hmod,
        );
    }
    hmod
}

/// Pin the module containing this crate so `FreeLibrary` cannot unmap live IAT hook targets.
pub fn pin_self_module() {
    let self_mod = self_module();
    if !self_mod.is_null() {
        let mut pinned: HMODULE = core::ptr::null_mut();
        unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                self_mod as *const u16,
                &mut pinned,
            );
        }
    }
}

unsafe fn resolve_exports_from(module: HMODULE, names: &[&str], register: fn(&str, usize) -> bool) {
    unsafe {
        if module.is_null() {
            return;
        }
        for &name in names {
            let mut cstr = Vec::with_capacity(name.len() + 1);
            cstr.extend_from_slice(name.as_bytes());
            cstr.push(0);
            if let Some(proc) = GetProcAddress(module, cstr.as_ptr()) {
                register(name, proc as usize);
            }
        }
    }
}

/// Validate PE64 DOS/NT headers for a mapped image at `base`.
///
/// # Safety
/// `base` must point to the start of a readable PE image mapping.
pub(crate) unsafe fn pe64_nt_headers(base: *const u8) -> Option<&'static IMAGE_NT_HEADERS64> {
    unsafe {
        if base.is_null() {
            return None;
        }
        let dos = &*(base as *const IMAGE_DOS_HEADER);
        if dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000 {
            return None;
        }
        let nt = &*(base.add(dos.e_lfanew as usize) as *const IMAGE_NT_HEADERS64);
        if nt.Signature != IMAGE_NT_SIGNATURE
            || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
        {
            return None;
        }
        Some(nt)
    }
}

/// Resolve all original Win32 file and registry function pointers upfront before patching IATs.
pub fn resolve_originals_upfront() {
    const K32_NAMES: &[&str] = &[
        "CreateFileW",
        "CreateFileA",
        "WriteFile",
        "CreateDirectoryW",
        "CreateDirectoryA",
        "DeleteFileW",
        "DeleteFileA",
        "MoveFileExW",
        "MoveFileExA",
        "CopyFileW",
        "CopyFileA",
        "RemoveDirectoryW",
        "RemoveDirectoryA",
        "GetTempPathW",
        "FindFirstFileW",
        "FindFirstFileA",
        "FindFirstFileExW",
        "GetFileAttributesW",
        "GetFileAttributesA",
        "GetFileAttributesExW",
        "GetProcAddress",
    ];
    const ADV_NAMES: &[&str] = &[
        "RegSetValueExW",
        "RegSetValueExA",
        "RegCreateKeyExW",
        "RegCreateKeyExA",
        "RegOpenKeyExW",
        "RegOpenKeyExA",
        "RegCreateKeyW",
        "RegCreateKeyA",
        "RegOpenKeyW",
        "RegOpenKeyA",
        "RegCloseKey",
        "RegQueryValueExW",
        "RegQueryValueExA",
        "RegDeleteValueW",
        "RegDeleteValueA",
        "RegDeleteKeyW",
        "RegDeleteKeyA",
        "RegEnumValueW",
        "RegEnumValueA",
    ];

    unsafe {
        let k32 = GetModuleHandleW(to_wide_nul("kernel32.dll").as_ptr());
        let kbase = GetModuleHandleW(to_wide_nul("kernelbase.dll").as_ptr());
        let mut adv = GetModuleHandleW(to_wide_nul("advapi32.dll").as_ptr());
        if adv.is_null() {
            adv = LoadLibraryW(to_wide_nul("advapi32.dll").as_ptr());
        }
        let mut shlw = GetModuleHandleW(to_wide_nul("shlwapi.dll").as_ptr());
        if shlw.is_null() {
            shlw = LoadLibraryW(to_wide_nul("shlwapi.dll").as_ptr());
        }

        hooks_file::set_system_modules(k32, kbase, adv, shlw);
        resolve_exports_from(k32, K32_NAMES, hooks_file::register_original);
        resolve_exports_from(adv, ADV_NAMES, hooks_registry::register_original);

        if !shlw.is_null()
            && let Some(proc) = GetProcAddress(shlw, c"SHDeleteKeyW".as_ptr().cast())
        {
            hooks_registry::register_original("SHDeleteKeyW", proc as usize);
        }
    }
}

fn replacement_for(name: &str) -> Option<*mut c_void> {
    hooks_file::file_replacement_for(name)
        .or_else(|| hooks_file::extra_kernel32_replacement_for(name))
        .or_else(|| hooks_registry::registry_replacement_for(name))
}

fn register_original(name: &str, ptr: usize) {
    if !hooks_file::register_original(name, ptr) {
        hooks_registry::register_original(name, ptr);
    }
}

unsafe fn patch_slot(
    module: HMODULE,
    slot: *mut *mut c_void,
    replacement: *mut c_void,
) -> Option<usize> {
    unsafe {
        if (*slot) == replacement {
            return None;
        }
        let mut old_protect: u32 = 0;
        if VirtualProtect(
            slot as *const c_void,
            core::mem::size_of::<*mut c_void>(),
            PAGE_READWRITE,
            &mut old_protect,
        ) == 0
        {
            return None;
        }
        let original = *slot as usize;
        *slot = replacement;
        let mut ignored: u32 = 0;
        VirtualProtect(
            slot as *const c_void,
            core::mem::size_of::<*mut c_void>(),
            old_protect,
            &mut ignored,
        );
        let mut state = patch_state().lock().unwrap_or_else(|e| e.into_inner());
        state.patches.push(PatchRecord {
            module: module as usize,
            slot: slot as usize,
            original,
        });
        Some(original)
    }
}

/// Patch `GameAssembly.dll`'s static IL2CPP `kKernel32Functions` table (RVA `0x3aa2520`)
/// and lazy P/Invoke cache slots (`0x3aab810`, `0x3aab7f0`), verified by string sentinels.
pub fn patch_game_assembly_pinvoke_table(ga_base: usize) {
    if ga_base == 0 || GA_PINVOKE_PATCHED.load(Ordering::Acquire) {
        return;
    }
    unsafe {
        let base = ga_base as *const u8;
        let Some(nt) = pe64_nt_headers(base) else {
            return;
        };
        let image_size = nt.OptionalHeader.SizeOfImage as usize;
        if image_size
            <= GA_KERNEL32_TABLE_RVA
                + GA_KERNEL32_TABLE_COUNT * core::mem::size_of::<Il2CppHardcodedPInvokeEntry>()
        {
            return;
        }

        let in_image = |p: *const u8| -> bool {
            let addr = p as usize;
            addr >= ga_base && addr < ga_base.saturating_add(image_size)
        };

        let entries = base.add(GA_KERNEL32_TABLE_RVA) as *mut Il2CppHardcodedPInvokeEntry;
        let e6 = (*entries.add(6)).name;
        let e9 = (*entries.add(9)).name;
        let e11 = (*entries.add(11)).name;
        if !in_image(e6) || !in_image(e9) || !in_image(e11) {
            return;
        }
        if from_ansi_ptr(e6) != "GetFileAttributesExW"
            || from_ansi_ptr(e9) != "CreateFileW"
            || from_ansi_ptr(e11) != "FindFirstFileExW"
        {
            log_line(
                "iat-hook",
                "PatchGameAssemblyPInvokeTable",
                "info",
                "GameAssembly.dll",
                "sentinel mismatch; skipped",
            );
            return;
        }

        let ga_mod = ga_base as HMODULE;
        let mut patched: usize = 0;
        for i in 0..GA_KERNEL32_TABLE_COUNT {
            let entry = &mut *entries.add(i);
            if !in_image(entry.name) {
                continue;
            }
            let name = from_ansi_ptr(entry.name);
            let Some(hook) = hooks_file::file_replacement_for(&name) else {
                continue;
            };
            if let Some(orig) = patch_slot(ga_mod, &mut entry.func, hook) {
                register_original(&name, orig);
                patched += 1;
            }
        }

        // Update lazy P/Invoke cache slots if already resolved to raw originals.
        let orig_attr_ex = hooks_file::orig_get_file_attributes_ex_w_addr();
        if orig_attr_ex != 0
            && image_size > GA_CACHE_GET_FILE_ATTR_EX_W_RVA + core::mem::size_of::<*mut c_void>()
        {
            let slot = base.add(GA_CACHE_GET_FILE_ATTR_EX_W_RVA) as *mut *mut c_void;
            if (*slot as usize) == orig_attr_ex
                && patch_slot(
                    ga_mod,
                    slot,
                    hooks_file::hook_get_file_attributes_ex_w_ptr(),
                )
                .is_some()
            {
                patched += 1;
            }
        }
        let orig_find_ex = hooks_file::orig_find_first_file_ex_w_addr();
        if orig_find_ex != 0
            && image_size > GA_CACHE_FIND_FIRST_EX_W_RVA + core::mem::size_of::<*mut c_void>()
        {
            let slot = base.add(GA_CACHE_FIND_FIRST_EX_W_RVA) as *mut *mut c_void;
            if (*slot as usize) == orig_find_ex
                && patch_slot(ga_mod, slot, hooks_file::hook_find_first_file_ex_w_ptr()).is_some()
            {
                patched += 1;
            }
        }

        GA_PINVOKE_PATCHED.store(true, Ordering::Release);
        log_line(
            "iat-hook",
            "PatchGameAssemblyPInvokeTable",
            "info",
            "GameAssembly.dll",
            &format!("patched_entries={patched}"),
        );
    }
}

/// Patch the PE64 Import Address Table of `module`.
///
/// Skips own module, `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, previously patched
/// module bases, and import descriptors with `OriginalFirstThunk == 0`.
///
/// # Safety
/// `module` must be null or a valid mapped PE64 module handle in the current process.
pub unsafe fn patch_module_imports(module: HMODULE) {
    unsafe {
        if module.is_null() {
            return;
        }
        if module == self_module() {
            return;
        }

        let mut mod_base_name = String::new();
        let mut mod_path = [0u16; MAX_PATH as usize];
        let len = GetModuleFileNameW(module, mod_path.as_mut_ptr(), MAX_PATH);
        if len > 0 {
            let full = String::from_utf16_lossy(&mod_path[..len as usize]);
            let base = match full.rfind('\\') {
                Some(pos) => &full[pos + 1..],
                None => full.as_str(),
            };
            mod_base_name = to_ansi_string(base);
            if equals_ci(base, "ntdll.dll")
                || equals_ci(base, "kernel32.dll")
                || equals_ci(base, "kernelbase.dll")
            {
                return;
            }
        }

        {
            let mut state = patch_state().lock().unwrap_or_else(|e| e.into_inner());
            if !state.patched_bases.insert(module as usize) {
                return;
            }
        }

        let base = module as *const u8;
        let Some(nt) = pe64_nt_headers(base) else {
            return;
        };
        if (nt.OptionalHeader.NumberOfRvaAndSizes as usize) <= IMAGE_DIRECTORY_ENTRY_IMPORT as usize
        {
            return;
        }
        let import_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT as usize];
        if import_dir.VirtualAddress == 0 || import_dir.Size == 0 {
            return;
        }

        let mut desc =
            base.add(import_dir.VirtualAddress as usize) as *const IMAGE_IMPORT_DESCRIPTOR;
        let mut patched_slots: usize = 0;

        while (*desc).Name != 0 {
            let dll_name = from_ansi_ptr(base.add((*desc).Name as usize));
            let lower = dll_name.to_ascii_lowercase();
            if lower == "kernel32.dll" || lower == "advapi32.dll" || lower == "shlwapi.dll" {
                let oft = (*desc).Anonymous.OriginalFirstThunk;
                let ft = (*desc).FirstThunk;
                // Names live in OriginalFirstThunk (INT). Never fall back to FirstThunk
                // when OriginalFirstThunk == 0 (resolved VAs, not RVAs).
                if oft == 0 || ft == 0 {
                    log_line(
                        "iat-hook",
                        "PatchModuleImports",
                        "info",
                        &format!("{mod_base_name}!{dll_name}"),
                        "OriginalFirstThunk or FirstThunk missing (not found); skipped",
                    );
                } else {
                    let names = base.add(oft as usize) as *const IMAGE_THUNK_DATA64;
                    let iat = base.add(ft as usize) as *mut IMAGE_THUNK_DATA64;
                    let mut i = 0usize;
                    loop {
                        let addr_of_data = (*names.add(i)).u1.AddressOfData;
                        if addr_of_data == 0 {
                            break;
                        }
                        if (addr_of_data & IMAGE_ORDINAL_FLAG64) == 0 {
                            let by_name =
                                base.add(addr_of_data as usize) as *const IMAGE_IMPORT_BY_NAME;
                            let fn_name = from_ansi_ptr((*by_name).Name.as_ptr() as *const u8);
                            if let Some(replacement) = replacement_for(&fn_name) {
                                let slot = iat.add(i) as *mut *mut c_void;
                                if let Some(orig) = patch_slot(module, slot, replacement) {
                                    register_original(&fn_name, orig);
                                    patched_slots += 1;
                                }
                            }
                        }
                        i += 1;
                    }
                }
            }
            desc = desc.add(1);
        }

        if patched_slots > 0
            && (equals_ci(&mod_base_name, "UnityPlayer.dll")
                || equals_ci(&mod_base_name, "GameAssembly.dll")
                || equals_ci(&mod_base_name, "Flight of the Swallow.exe"))
        {
            log_line(
                "iat-hook",
                "PatchModuleImports",
                "info",
                &mod_base_name,
                &format!("patched_slots={patched_slots}"),
            );
        }

        if equals_ci(&mod_base_name, "GameAssembly.dll") {
            patch_game_assembly_pinvoke_table(module as usize);
        }
    }
}

/// Enumerate all loaded modules in the current process and patch their IATs.
pub fn patch_all_loaded_modules() {
    unsafe {
        let snap = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
            GetCurrentProcessId(),
        );
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return;
        }
        let mut entry: MODULEENTRY32W = core::mem::zeroed();
        entry.dwSize = core::mem::size_of::<MODULEENTRY32W>() as u32;
        if Module32FirstW(snap, &mut entry) != 0 {
            loop {
                let mut held: HMODULE = core::ptr::null_mut();
                if GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                    entry.hModule as *const u16,
                    &mut held,
                ) != 0
                    && !held.is_null()
                {
                    patch_module_imports(held);
                    FreeLibrary(held);
                }
                if Module32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
}

/// Restore all patched IAT and P/Invoke slots and reset tracking state.
pub fn restore_all_patches() {
    let mut state = patch_state().lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        for p in &state.patches {
            let mut owner: HMODULE = core::ptr::null_mut();
            if GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                p.slot as *const u16,
                &mut owner,
            ) == 0
                || owner as usize != p.module
            {
                continue;
            }
            let slot = p.slot as *mut *mut c_void;
            let mut old_protect: u32 = 0;
            if VirtualProtect(
                slot as *const c_void,
                core::mem::size_of::<*mut c_void>(),
                PAGE_READWRITE,
                &mut old_protect,
            ) != 0
            {
                *slot = p.original as *mut c_void;
                let mut ignored: u32 = 0;
                VirtualProtect(
                    slot as *const c_void,
                    core::mem::size_of::<*mut c_void>(),
                    old_protect,
                    &mut ignored,
                );
            }
        }
    }
    state.patches.clear();
    state.patched_bases.clear();
    GA_PINVOKE_PATCHED.store(false, Ordering::Release);
}
