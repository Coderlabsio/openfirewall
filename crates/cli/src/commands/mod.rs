//! One module per subcommand.

mod check;
mod run;
mod schema;

pub(crate) use check::check;
pub(crate) use run::run;
pub(crate) use schema::schema;
