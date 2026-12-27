//! What can be searched: the fields a site declares, how each is used,
//! and the names a query may give them.

use std::fmt;

use crate::limits;

/// Field names kept for fields the platform fills, not the site: who
/// offers an entry (`@seller`) and whether its price was cut
/// (`@price_drop`). They may be declared as filters or ranges like any
/// other; no other name may start with `@`, so a site's own field names,
/// which follow the plain rule, can never take one of them.
pub const PLATFORM_FIELDS: [&str; 2] = ["@seller", "@price_drop"];

/// A field whose entries hold words from a list, such as a class or a
/// make. A query picks values; an entry matches when it holds any of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub(crate) name: String,
    pub(crate) defaults: Vec<String>,
    pub(crate) aliases: Vec<(String, String)>,
}

impl Filter {
    /// A filter on the field `name`.
    #[must_use]
    pub fn new(name: &str) -> Filter {
        Filter {
            name: name.to_owned(),
            defaults: Vec::new(),
            aliases: Vec::new(),
        }
    }

    /// A value picked when a query picks none for this field. A query asks
    /// for every value with `*`. With a default, a site can keep entries
    /// in the index that a plain search leaves out, such as sold ones, and
    /// still offer them as a choice.
    #[must_use]
    pub fn default_value(mut self, value: &str) -> Filter {
        self.defaults.push(value.to_owned());
        self
    }

    /// Another way to write a value: `from` is read as `to`, in entries
    /// and in queries alike (`alias("merc", "mercury")`).
    #[must_use]
    pub fn alias(mut self, from: &str, to: &str) -> Filter {
        self.aliases.push((from.to_owned(), to.to_owned()));
        self
    }
}

/// A field holding a whole number, such as a price or a year. A query
/// gives a least and a most value; an entry without a value never matches
/// a range on the field, and sorts after every entry with one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub(crate) name: String,
    pub(crate) min: i64,
    pub(crate) max: i64,
}

impl Range {
    /// A range on the field `name`.
    #[must_use]
    pub fn new(name: &str) -> Range {
        Range {
            name: name.to_owned(),
            min: i64::MIN,
            max: i64::MAX,
        }
    }

    /// The least and most values a query may ask for. Entries may hold any
    /// value. A query's least below `min` or most above `max` sets no
    /// bound on that side, so entries past the limits are found; a least
    /// above `max` is read as `max`, and a most below `min` as `min`.
    #[must_use]
    pub fn limits(mut self, min: i64, max: i64) -> Range {
        self.min = min;
        self.max = max;
        self
    }
}

/// An order for results, on a range field. Ties are broken by key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sort {
    pub(crate) name: String,
    pub(crate) field: String,
    pub(crate) descending: bool,
}

impl Sort {
    /// Smallest first, named `name` in queries (`sort=<name>`). A name
    /// follows the field rules, with one `-` allowed in front.
    #[must_use]
    pub fn ascending(name: &str, field: &str) -> Sort {
        Sort {
            name: name.to_owned(),
            field: field.to_owned(),
            descending: false,
        }
    }

    /// Largest first, named `name` in queries.
    #[must_use]
    pub fn descending(name: &str, field: &str) -> Sort {
        Sort {
            name: name.to_owned(),
            field: field.to_owned(),
            descending: true,
        }
    }
}

/// What a query parameter name stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Param {
    Filter(usize),
    Min(usize),
    Max(usize),
    Sort,
    After,
    Page,
    Text,
}

/// A declared field refused, with why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaError(String);

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SchemaError {}

/// Collects fields, sorts and parameter names; [`build`](Self::build)
/// checks them.
#[derive(Clone, Debug, Default)]
pub struct SchemaBuilder {
    filters: Vec<Filter>,
    ranges: Vec<Range>,
    sorts: Vec<Sort>,
    params: Vec<(String, String)>,
}

impl SchemaBuilder {
    /// Adds a filter field.
    #[must_use]
    pub fn filter(mut self, f: Filter) -> SchemaBuilder {
        self.filters.push(f);
        self
    }

    /// Adds a range field.
    #[must_use]
    pub fn range(mut self, r: Range) -> SchemaBuilder {
        self.ranges.push(r);
        self
    }

    /// Adds an order. The first one added is used when a query names none.
    #[must_use]
    pub fn sort(mut self, s: Sort) -> SchemaBuilder {
        self.sorts.push(s);
        self
    }

    /// Lets a query write `name` for `target`: a filter's name, or a
    /// range's name with `.min` or `.max` (`param("max", "price.max")`).
    #[must_use]
    pub fn param(mut self, name: &str, target: &str) -> SchemaBuilder {
        self.params.push((name.to_owned(), target.to_owned()));
        self
    }

    /// The schema, or the first thing wrong with it.
    ///
    /// # Errors
    ///
    /// A name that isn't lower case letters, digits and `_` starting with
    /// a letter (at most 40 characters) and isn't one of
    /// [`PLATFORM_FIELDS`] for a filter or range, a name used twice or one of the
    /// query's own (`q`, `sort`, `after`, `n`), a sort on a field that isn't
    /// a range, a range whose least value is above its most, a default or
    /// alias that isn't a usable value, a parameter name for something
    /// undeclared, or more fields, sorts or names than [`limits`] allows.
    pub fn build(self) -> Result<Schema, SchemaError> {
        let err = |m: String| Err(SchemaError(m));
        if self.filters.len() > limits::SCHEMA_FILTERS {
            return err(format!("at most {} filters", limits::SCHEMA_FILTERS));
        }
        if self.ranges.len() > limits::SCHEMA_RANGES {
            return err(format!("at most {} ranges", limits::SCHEMA_RANGES));
        }
        if self.sorts.len() > limits::SCHEMA_SORTS {
            return err(format!("at most {} sorts", limits::SCHEMA_SORTS));
        }
        if self.params.len() > limits::SCHEMA_PARAMS {
            return err(format!("at most {} parameter names", limits::SCHEMA_PARAMS));
        }
        let mut names: Vec<(String, Param)> = vec![
            ("q".into(), Param::Text),
            ("sort".into(), Param::Sort),
            ("after".into(), Param::After),
            ("n".into(), Param::Page),
        ];
        let mut fields: Vec<&str> = Vec::new();
        let mut filters = Vec::with_capacity(self.filters.len());
        for (i, f) in self.filters.into_iter().enumerate() {
            check_field_name(&f.name, "filter")?;
            if fields.contains(&f.name.as_str()) || names.iter().any(|(n, _)| *n == f.name) {
                return err(format!("`{}` is declared twice or is a query word", f.name));
            }
            names.push((f.name.clone(), Param::Filter(i)));
            let mut aliases = Vec::with_capacity(f.aliases.len());
            if f.aliases.len() > limits::ALIASES {
                return err(format!("`{}`: at most {} aliases", f.name, limits::ALIASES));
            }
            for (from, to) in &f.aliases {
                let (Some(from), Some(to)) = (normalize(from), normalize(to)) else {
                    return err(format!(
                        "`{}`: alias `{from}` = `{to}` is empty or too long",
                        f.name
                    ));
                };
                if aliases.iter().any(|(a, _)| *a == from) {
                    return err(format!("`{}`: alias `{from}` given twice", f.name));
                }
                aliases.push((from, to));
            }
            // An alias of an alias would read differently in one pass.
            for (_, to) in &aliases {
                if aliases.iter().any(|(from, _)| from == to) {
                    return err(format!("`{}`: `{to}` is both an alias and a value", f.name));
                }
            }
            aliases.sort();
            let mut defaults = Vec::new();
            if f.defaults.len() > limits::FIELD_VALUES {
                return err(format!(
                    "`{}`: at most {} defaults",
                    f.name,
                    limits::FIELD_VALUES
                ));
            }
            for d in &f.defaults {
                let Some(d) = normalize(d) else {
                    return err(format!("`{}`: default `{d}` is empty or too long", f.name));
                };
                let d = alias_of(&aliases, d);
                if !defaults.contains(&d) {
                    defaults.push(d);
                }
            }
            filters.push(FilterSpec {
                name: f.name,
                defaults,
                aliases,
            });
        }
        for f in &filters {
            fields.push(&f.name);
        }
        let mut ranges = Vec::with_capacity(self.ranges.len());
        for (i, r) in self.ranges.iter().enumerate() {
            check_field_name(&r.name, "range")?;
            if fields.contains(&r.name.as_str()) || names.iter().any(|(n, _)| *n == r.name) {
                return err(format!("`{}` is declared twice or is a query word", r.name));
            }
            if r.min > r.max {
                return err(format!("`{}`: its least value is above its most", r.name));
            }
            fields.push(&r.name);
            names.push((format!("{}.min", r.name), Param::Min(i)));
            names.push((format!("{}.max", r.name), Param::Max(i)));
            ranges.push(r.clone());
        }
        let mut sorts = Vec::with_capacity(self.sorts.len());
        for s in self.sorts {
            // A sort's name is a value, not a parameter: `-price` reads well.
            check_name(s.name.strip_prefix('-').unwrap_or(&s.name), "sort")?;
            if sorts.iter().any(|x: &SortSpec| x.name == s.name) {
                return err(format!("sort `{}` is declared twice", s.name));
            }
            let Some(field) = ranges.iter().position(|r| r.name == s.field) else {
                return err(format!(
                    "sort `{}`: `{}` is not a range field",
                    s.name, s.field
                ));
            };
            sorts.push(SortSpec {
                name: s.name,
                field,
                descending: s.descending,
            });
        }
        for (name, target) in self.params {
            check_name(&name, "parameter")?;
            if names.iter().any(|(n, _)| *n == name) {
                return err(format!("parameter `{name}` is already a name"));
            }
            let Some(p) = names.iter().find(|(n, _)| *n == target).map(|(_, p)| *p) else {
                return err(format!("parameter `{name}`: `{target}` is not declared"));
            };
            names.push((name, p));
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Schema {
            filters,
            ranges,
            sorts,
            names,
        })
    }
}

/// One checked filter field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FilterSpec {
    pub(crate) name: String,
    /// Normalized, aliases applied.
    pub(crate) defaults: Vec<String>,
    /// Normalized, sorted by `from`.
    aliases: Vec<(String, String)>,
}

impl FilterSpec {
    /// `value` normalized, with this field's aliases applied; `None` when
    /// it is empty or too long.
    pub(crate) fn value(&self, value: &str) -> Option<String> {
        normalize(value).map(|v| alias_of(&self.aliases, v))
    }
}

/// One checked sort.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SortSpec {
    pub(crate) name: String,
    /// The range field it orders by.
    pub(crate) field: usize,
    pub(crate) descending: bool,
}

/// The checked fields, sorts and parameter names of one kind of entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    pub(crate) filters: Vec<FilterSpec>,
    pub(crate) ranges: Vec<Range>,
    pub(crate) sorts: Vec<SortSpec>,
    /// Every name a query may use, sorted.
    names: Vec<(String, Param)>,
}

impl Schema {
    /// An empty builder.
    #[must_use]
    pub fn builder() -> SchemaBuilder {
        SchemaBuilder::default()
    }

    /// What the query parameter `name` stands for.
    pub(crate) fn param(&self, name: &str) -> Option<Param> {
        self.names
            .binary_search_by(|(n, _)| n.as_str().cmp(name))
            .ok()
            .map(|i| self.names[i].1)
    }

    pub(crate) fn filter_index(&self, name: &str) -> Option<usize> {
        self.filters.iter().position(|f| f.name == name)
    }

    pub(crate) fn range_index(&self, name: &str) -> Option<usize> {
        self.ranges.iter().position(|r| r.name == name)
    }

    /// The name of each sort, the default first.
    pub fn sort_names(&self) -> impl Iterator<Item = &str> {
        self.sorts.iter().map(|s| s.name.as_str())
    }
}

/// A filter or range name: the plain rule, or one of [`PLATFORM_FIELDS`].
fn check_field_name(name: &str, what: &str) -> Result<(), SchemaError> {
    if PLATFORM_FIELDS.contains(&name) {
        return Ok(());
    }
    check_name(name, what)
}

fn check_name(name: &str, what: &str) -> Result<(), SchemaError> {
    let mut chars = name.chars();
    let ok = name.len() <= 40
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(SchemaError(format!(
            "{what} `{name}`: lower case letters, digits and `_`, starting with a letter, at most 40"
        )))
    }
}

/// `v` read through `aliases` (sorted by their first part).
fn alias_of(aliases: &[(String, String)], v: String) -> String {
    match aliases.binary_search_by(|(from, _)| from.as_str().cmp(&v)) {
        Ok(i) => aliases[i].1.clone(),
        Err(_) => v,
    }
}

/// A value as the index keeps it: lower case, spaces and control
/// characters at either end dropped, and each run inside made one space.
/// `None` when nothing is left, or more than [`limits::VALUE_CHARS`]
/// characters are.
#[must_use]
pub fn normalize(v: &str) -> Option<String> {
    let mut out = String::with_capacity(v.len().min(limits::VALUE_CHARS * 4));
    let mut chars = 0usize;
    let mut gap = false;
    for c in v.chars() {
        if c.is_whitespace() || c.is_control() {
            gap = !out.is_empty();
            continue;
        }
        if gap {
            out.push(' ');
            chars += 1;
            gap = false;
        }
        for l in c.to_lowercase() {
            out.push(l);
            chars += 1;
        }
        if chars > limits::VALUE_CHARS {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_kept_one_way() {
        assert_eq!(
            normalize("  Mercury \t Racing\n").as_deref(),
            Some("mercury racing")
        );
        assert_eq!(normalize("ÉCLAIR").as_deref(), Some("éclair"));
        assert_eq!(normalize(" \u{0}\t "), None);
        assert_eq!(
            normalize(&"a".repeat(limits::VALUE_CHARS)).map(|v| v.len()),
            Some(limits::VALUE_CHARS)
        );
        assert_eq!(normalize(&"a".repeat(limits::VALUE_CHARS + 1)), None);
    }

    #[test]
    fn a_schema_refuses_what_a_query_could_not_use() {
        let bad = [
            (Schema::builder().filter(Filter::new("Make")), "lower case"),
            (Schema::builder().filter(Filter::new("sort")), "query word"),
            (
                Schema::builder()
                    .filter(Filter::new("a"))
                    .range(Range::new("a")),
                "twice",
            ),
            (
                Schema::builder().sort(Sort::ascending("s", "price")),
                "not a range",
            ),
            (
                Schema::builder().range(Range::new("p").limits(5, 1)),
                "above",
            ),
            (Schema::builder().param("x", "nothing"), "not declared"),
            (
                Schema::builder().filter(Filter::new("m").alias("a", "b").alias("b", "c")),
                "both an alias",
            ),
            (
                Schema::builder().filter(Filter::new("m").default_value(" ")),
                "empty",
            ),
            (
                Schema::builder().filter(Filter::new("@owner")),
                "lower case",
            ),
            (Schema::builder().param("@seller", "class"), "lower case"),
            (
                Schema::builder()
                    .range(Range::new("p"))
                    .sort(Sort::ascending("@seller", "p")),
                "lower case",
            ),
        ];
        for (b, want) in bad {
            let e = b.build().expect_err(want).to_string();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn names_reach_their_fields() {
        let s = Schema::builder()
            .filter(Filter::new("class").default_value(" Race "))
            .range(Range::new("price"))
            .sort(Sort::descending("newest", "price"))
            .param("cls", "class")
            .param("max", "price.max")
            .build()
            .expect("schema");
        assert_eq!(s.param("cls"), Some(Param::Filter(0)));
        assert_eq!(s.param("class"), Some(Param::Filter(0)));
        assert_eq!(s.param("max"), Some(Param::Max(0)));
        assert_eq!(s.param("price.min"), Some(Param::Min(0)));
        assert_eq!(s.param("after"), Some(Param::After));
        assert_eq!(s.param("price"), None);
        assert_eq!(s.filters[0].defaults, vec!["race".to_owned()]);
    }

    #[test]
    fn the_platform_names_are_fields_like_any_other() {
        let s = Schema::builder()
            .filter(Filter::new("@seller"))
            .range(Range::new("@price_drop"))
            .sort(Sort::descending("dropped", "@price_drop"))
            .build()
            .expect("schema");
        assert_eq!(s.param("@seller"), Some(Param::Filter(0)));
        assert_eq!(s.param("@price_drop.min"), Some(Param::Min(0)));
    }
}
