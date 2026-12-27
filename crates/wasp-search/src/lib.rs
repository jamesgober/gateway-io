//! An in-memory index for finding entries by the fields a site declares:
//! filters (any of these values), ranges (from, to), an order, and pages
//! that hold their place while entries change.
//!
//! It knows field names and kinds, never what the entries are. A site
//! declares a [`Schema`]; the caller puts [`Doc`]s in, takes them out by
//! key, and reads a [`Query`] from the page's parameters. The caller's
//! store stays the truth: the index holds only what search may show and
//! can be built again from the entries at any time.
//!
//! ```
//! use wasp_search::{Doc, Filter, Index, Query, Range, Schema, Sort};
//!
//! let schema = Schema::builder()
//!     .filter(Filter::new("class"))
//!     .filter(Filter::new("make").alias("merc", "mercury"))
//!     .range(Range::new("price").limits(500, 20_000_000))
//!     .sort(Sort::ascending("price", "price"))
//!     .param("max", "price.max")
//!     .build()?;
//! let mut index = Index::new(schema);
//! index.upsert(&Doc::new("2019-fountain-38").value("class", "race").value("make", "Mercury").number("price", 289_000))?;
//! index.upsert(&Doc::new("2021-yamaha-24").value("class", "jet").value("make", "Yamaha").number("price", 41_000))?;
//!
//! let q = Query::parse(index.schema(), [("make", "Merc"), ("max", "300000")]);
//! let answer = index.search(&q);
//! assert_eq!(answer.hits, ["2019-fountain-38"]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Changes and copies
//!
//! Every part of an [`Index`] is shared between copies until one of them
//! changes it. To publish a change, clone the index, apply the change to
//! the clone and swap the clone in: readers keep the copy they hold, and
//! the change costs what it touches. Measured with 50,000 entries, a
//! change is tens of microseconds.
//!
//! A value no entry holds any more is let go, and empty row and value
//! numbers are used again, so an index that changes for ever stays the
//! size of what it holds. After it shrinks a lot,
//! [`Index::rebuild_due`] says so, and [`Index::compacted`] gives the same
//! entries in a fresh index that answers every query the same way.
//!
//! # Refused entries
//!
//! An entry the schema can't take (an undeclared field, too many values,
//! a key too long) is refused, never half put in. [`Index::build`] leaves
//! it out and lists it in [`Refused`]; [`Index::upsert`] refuses it and
//! takes out the entry with its key, so an old version is never found in
//! place of the one refused.
//!
//! # A time limit
//!
//! [`Index::search_within`] asks its caller between steps whether to go
//! on, and stops with [`TooMuch`] when told no, never giving part of an
//! answer. The crate keeps no clock: the caller's check holds its
//! deadline.
//!
//! # What may go in
//!
//! Everything in the index can be found: a default pick only orders what
//! a plain search shows, and `*` shows all of it. Entries nobody may see
//! must not be put in at all.
//!
//! # Rules
//!
//! - A query picks values per filter field: an entry matches a field when
//!   it holds any value picked, and must match every field picked. A field
//!   can have a default pick, used when a query picks nothing there; `*`
//!   picks every value.
//! - Values are compared lower case, with spaces trimmed and runs of space
//!   made one ([`normalize`]), after the field's aliases.
//! - An entry without a value in a range field never matches a range on
//!   it, sorts after every entry with one (in both directions), and is
//!   counted in [`Answer::left_out`] when a range on it left it out.
//! - Ties in an order are broken by key, and a cursor holds the last
//!   result's value and key, so a next page starts exactly after it
//!   whatever changed in between. Only a result whose own sort value
//!   changed can move across a page edge. Paging has no depth limit: a
//!   cursor only names a place, every page costs the same, and how much
//!   one visitor may read is for the caller's own limits.
//! - Every input is bounded ([`limits`]): a query past a bound is cut, and
//!   reading one never fails.

mod bits;
mod cursor;
#[doc(hidden)]
pub mod fuzz;
mod index;
pub mod limits;
mod query;
mod schema;

pub use index::{Answer, Doc, DocError, Index, Refused, TooMuch};
pub use query::Query;
pub use schema::{
    Filter, PLATFORM_FIELDS, Range, Schema, SchemaBuilder, SchemaError, Sort, normalize,
};
