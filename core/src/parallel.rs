//! Keep CPU work on the caller's Rayon pool and collect in input order.
//! WebAssembly uses the same operations without a worker pool.
pub(crate) fn join<A: Send, B: Send>(
    left: impl FnOnce() -> A + Send,
    right: impl FnOnce() -> B + Send,
) -> (A, B) {
    #[cfg(not(target_family = "wasm"))]
    {
        rayon::join(left, right)
    }
    #[cfg(target_family = "wasm")]
    {
        (left(), right())
    }
}

pub(crate) fn map<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync + Send) -> Vec<T> {
    #[cfg(not(target_family = "wasm"))]
    if n > 1 {
        use rayon::prelude::*;
        return (0..n).into_par_iter().map(f).collect();
    }
    (0..n).map(f).collect()
}

pub(crate) fn enabled() -> bool {
    workers() > 1
}
pub(crate) fn workers() -> usize {
    #[cfg(not(target_family = "wasm"))]
    {
        rayon::current_num_threads()
    }
    #[cfg(target_family = "wasm")]
    {
        1
    }
}

/// Report the first failure in path order and skip unnecessary work.
pub(crate) fn check(
    n: usize,
    f: impl Fn(usize) -> crate::Result<()> + Sync + Send,
) -> crate::Result<()> {
    #[cfg(not(target_family = "wasm"))]
    if n > 1 {
        use rayon::prelude::*;
        return (0..n)
            .into_par_iter()
            .map(f)
            .find_first(Result::is_err)
            .unwrap_or(Ok(()));
    }
    (0..n).try_for_each(f)
}
