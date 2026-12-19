//! The PE loader reads this directory before executing the Rust entry point.
//! This is the prefix of IMAGE_LOAD_CONFIG_DIRECTORY64 through SEHandlerCount.
#[repr(C, align(8))]
struct LoadConfig {
    size: u32,
    preceding_fields: [u8; 74],
    dependent_load_flags: u16,
    remaining_fields: [u64; 4],
}

const _: () = assert!(std::mem::offset_of!(LoadConfig, dependent_load_flags) == 78);

// SAFETY: ld.lld reserves this exact external name for the read-only PE load configuration.
#[used]
#[unsafe(no_mangle)]
static _load_config_used: LoadConfig = LoadConfig {
    size: size_of::<LoadConfig>() as u32,
    preceding_fields: [0; 74],
    dependent_load_flags: 0x0800, // LOAD_LIBRARY_SEARCH_SYSTEM32
    remaining_fields: [0; 4],
};
