//! A cursor comes back from the visitor and may be anything: it is
//! refused or used, never a panic, and a page after an accepted one stays
//! within bounds.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wasp_search::fuzz::cursor(data);
});
