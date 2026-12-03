//! What the command line says. A reader that went away (`wasp upgrade |
//! head`, `wasp account list | less`, a control panel that closes its pipe)
//! is never an error: the line is dropped, the command goes on, and its exit
//! code says how the work went, never how the printing did. `println!` would
//! panic there, part way through an upgrade or an install.

use std::fmt;
use std::io::Write as _;

/// Writes to standard output, dropping what can't be written.
#[doc(hidden)]
pub fn out(args: fmt::Arguments<'_>, newline: bool) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_fmt(args);
    if newline {
        let _ = o.write_all(b"\n");
    }
    let _ = o.flush();
}

/// Writes to standard error, dropping what can't be written.
#[doc(hidden)]
pub fn err(args: fmt::Arguments<'_>, newline: bool) {
    let mut e = std::io::stderr().lock();
    let _ = e.write_fmt(args);
    if newline {
        let _ = e.write_all(b"\n");
    }
}

/// `println!` that never panics (see [`crate::cli`]).
#[doc(hidden)]
#[macro_export]
macro_rules! outln {
    () => { $crate::cli::out(format_args!(""), true) };
    ($($t:tt)*) => { $crate::cli::out(format_args!($($t)*), true) };
}

/// `print!` that never panics (see [`crate::cli`]).
#[doc(hidden)]
#[macro_export]
macro_rules! out {
    ($($t:tt)*) => { $crate::cli::out(format_args!($($t)*), false) };
}

/// `eprintln!` that never panics (see [`crate::cli`]).
#[doc(hidden)]
#[macro_export]
macro_rules! errln {
    () => { $crate::cli::err(format_args!(""), true) };
    ($($t:tt)*) => { $crate::cli::err(format_args!($($t)*), true) };
}

/// `eprint!` that never panics (see [`crate::cli`]).
#[doc(hidden)]
#[macro_export]
macro_rules! err {
    ($($t:tt)*) => { $crate::cli::err(format_args!($($t)*), false) };
}
