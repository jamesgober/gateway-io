//! Pictures from anyone go through `strip_metadata` before they are kept:
//! it must never panic, never make a picture bigger, give the same bytes
//! when run again, and never keep anything of the parts it takes out. The
//! first byte picks a file as it is, or a JPEG (with a second picture after
//! its end), PNG or WebP with the rest in every metadata part.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wasp::site_media::fuzz_strip(data);
});
