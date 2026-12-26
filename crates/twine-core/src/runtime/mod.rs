//! Platform-agnostic runtime traits implemented by `twine-win` (Windows 11) and future Android `twine-ffi`.

pub mod traits;

pub use traits::{
    CoreRunner, CoreState, ProcessEnumerator, RuleAssetManager, RunningProcess, SystemProxyAdapter,
};
