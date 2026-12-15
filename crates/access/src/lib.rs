//! Access control policy for Fibril.
//!
//! A policy assigns roles to users. A role holds allow and deny rules, and a
//! rule names actions and, for data actions, resource patterns. A request is
//! allowed when some rule in the user's roles allows it and no rule in any of
//! those roles denies it.
//!
//! The crate is pure logic: parsing, validation, matching and the check
//! function. Storage, replication and enforcement live in the broker and the
//! admin API, which all call [`Policy::check`] so that one implementation
//! decides every request and explains every decision.

mod action;
mod document;
mod name;
mod pattern;
mod policy;

pub use action::{Action, ActionSet, UnknownAction};
pub use document::{PolicyDocument, RoleSpec, RuleSpec, RuleTable};
pub use name::{NameError, validate_name};
pub use pattern::{Pattern, PatternError};
pub use policy::{
    AdministrationAccess, Decision, Denial, DenyReason, EditScope, Effect, EffectiveAccess, Grant,
    Location, Policy, PolicyError, PolicyErrorKind, PolicyErrors, Resource, RuleRef, ScopeRefusal,
};

/// Group that data operations use when a client names none.
pub const DEFAULT_GROUP: &str = "default";
