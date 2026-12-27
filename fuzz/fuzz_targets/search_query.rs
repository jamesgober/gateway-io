//! Search queries come straight from page addresses: reading one must
//! never panic, every bound must hold on every answer, and following the
//! cursors page by page must take back each cursor given and never show
//! an entry twice.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wasp_search::fuzz::query(data);
});
