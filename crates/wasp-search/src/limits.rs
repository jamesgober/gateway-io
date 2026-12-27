//! Every bound the crate keeps, so that no query, entry or schema can make
//! one search cost more than a known amount.

/// The most characters of a filter value, after it is normalized.
pub const VALUE_CHARS: usize = 100;

/// The most bytes of an entry's key.
pub const KEY_BYTES: usize = 200;

/// The most values an entry holds in one filter field.
pub const ENTRY_VALUES: usize = 64;

/// The most query parameters read; the rest are counted as ignored.
pub const QUERY_PARAMS: usize = 100;

/// The most fields one query restricts (filters and ranges together).
pub const QUERY_FIELDS: usize = 12;

/// The most values one query picks in one filter field.
pub const FIELD_VALUES: usize = 20;

/// The most values one query picks in all.
pub const QUERY_VALUES: usize = 64;

/// The most characters of a query's text.
pub const TEXT_CHARS: usize = 100;

/// Results on a page when a query doesn't say.
pub const PAGE_DEFAULT: usize = 24;

/// The most results on one page.
pub const PAGE_MAX: usize = 48;

/// The most refused entries a build lists by key; the rest are only
/// counted.
pub const REFUSED_LISTED: usize = 100;

/// The longest cursor read, in characters.
pub const CURSOR_CHARS: usize = 400;

/// The most filter fields a schema declares.
pub const SCHEMA_FILTERS: usize = 32;

/// The most range fields a schema declares.
pub const SCHEMA_RANGES: usize = 16;

/// The most sorts a schema declares.
pub const SCHEMA_SORTS: usize = 16;

/// The most extra parameter names a schema declares.
pub const SCHEMA_PARAMS: usize = 32;

/// The most aliases one filter field declares.
pub const ALIASES: usize = 1_000;

/// Value bands per range field: a range query reads whole bands and checks
/// only the rows of the two bands at its ends one by one.
pub const BANDS: usize = 128;
