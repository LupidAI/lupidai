//! The records of the context (R23 §2.2), one [`facet!`](crate::facet!)
//! declaration each.
//!
//! - [`shell`]: what a program run does (`remote`, `files`, `net`, `kube`,
//!   `aws`, `db`, `code`). The values are the ones the shell analyzer wrote
//!   before R23; `remote` gained `profile`, `region` and `container`.
//! - [`call`]: what a call is about (`mcp`, `descriptor`,
//!   `arguments_meta`, `http`).

pub mod call;
pub mod shell;

pub use call::{ArgumentsMeta, DescriptorFacts, Http, Mcp};
pub use shell::{Aws, Code, Db, Files, Kube, Net, Remote};
