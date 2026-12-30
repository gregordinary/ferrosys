//! How many threads a run may work on at once, and the one way work is spread over them.
//!
//! What is spread is digests of runs of bytes that do not depend on each other. Each answer goes
//! to a place of its own, so what comes of the work is the same for any number of threads.

use std::num::NonZeroUsize;
use std::sync::{Mutex, PoisonError};

/// The most threads a run digests on at once, the thread that asks for the work among them.
///
/// A digest of one run of bytes is taken a block after another, so what goes to more threads is
/// digests of different runs: the files of a source, the sectors of a btrfs. **No number of
/// threads changes a byte of what is written, or a word of what is reported.** It decides how
/// many processors the work takes, and so how long.
///
/// The library works on the calling thread alone unless it is given another number.
///
/// ```
/// # use ferrosys::{Manifest, Threads};
/// let mut manifest = Manifest::new(Vec::new()).threads(Threads::available());
/// manifest.digest("image", &b"abc"[..])?;
/// # Ok::<_, std::io::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Threads(NonZeroUsize);

impl Threads {
    /// The calling thread alone.
    pub const ONE: Self = Self(NonZeroUsize::MIN);

    /// At most `threads`.
    #[must_use]
    pub const fn new(threads: NonZeroUsize) -> Self {
        Self(threads)
    }

    /// As many as the system offers this process, which follows the processors it is held to
    /// where the system says so, and one where the system does not say.
    #[must_use]
    pub fn available() -> Self {
        std::thread::available_parallelism().map_or(Self::ONE, Self)
    }

    /// How many.
    #[must_use]
    pub const fn get(self) -> NonZeroUsize {
        self.0
    }

    /// As many of these as `bytes` bytes to digest are worth: one for each [`SHARE`] of them.
    pub(crate) fn for_bytes(self, bytes: u64) -> Self {
        let worth = usize::try_from(bytes / SHARE).unwrap_or(usize::MAX);
        Self(NonZeroUsize::new(worth).map_or(NonZeroUsize::MIN, |worth| worth.min(self.0)))
    }

    /// Hand every item of `work` to `each`, on as many threads at once.
    ///
    /// The items are taken in order, each by whichever thread is free. The calling thread is one
    /// of them, so where the system starts fewer than asked, or none, the work is still done.
    pub(crate) fn share<T: Send>(
        self,
        work: impl Iterator<Item = T> + Send,
        each: impl Fn(T) + Sync,
    ) {
        let items = work.size_hint().1.unwrap_or(usize::MAX);
        let threads = self.0.get().min(items);
        if threads <= 1 {
            return work.for_each(each);
        }
        let work = Mutex::new(work);
        // A thread holds the lock while it takes an item, and not while it works on one.
        let next = || work.lock().unwrap_or_else(PoisonError::into_inner).next();
        let run = || {
            while let Some(item) = next() {
                each(item);
            }
        };
        std::thread::scope(|scope| {
            for _ in 1..threads {
                if std::thread::Builder::new()
                    .spawn_scoped(scope, run)
                    .is_err()
                {
                    break;
                }
            }
            run();
        });
    }
}

/// One, as [`Threads::ONE`].
impl Default for Threads {
    fn default() -> Self {
        Self::ONE
    }
}

/// How many bytes to digest are worth a thread: at this many, starting one is a small part of
/// what the digest takes.
const SHARE: u64 = 128 << 10;

#[cfg(test)]
mod tests {
    use super::*;

    fn threads(n: usize) -> Threads {
        Threads::new(NonZeroUsize::new(n).unwrap())
    }

    #[test]
    fn every_item_is_worked_on_once_whatever_the_number_of_threads() {
        for n in [1, 2, 7, 64] {
            let mut out = vec![0u32; 1000];
            threads(n).share(out.iter_mut().zip(0u32..), |(slot, i)| *slot += i * 3 + 1);
            assert!(
                out.iter().zip(0u32..).all(|(&got, i)| got == i * 3 + 1),
                "{n} threads"
            );
        }
    }

    #[test]
    fn two_threads_work_at_once() {
        // Each item waits for the other, so one thread alone would never finish the first.
        let both = std::sync::Barrier::new(2);
        threads(2).share(0..2, |_| {
            both.wait();
        });
    }

    #[test]
    fn a_short_run_is_worth_the_calling_thread_alone() {
        assert_eq!(threads(8).for_bytes(0), Threads::ONE);
        assert_eq!(threads(8).for_bytes(2 * SHARE - 1), Threads::ONE);
        assert_eq!(threads(8).for_bytes(2 * SHARE), threads(2));
        assert_eq!(threads(8).for_bytes(u64::MAX), threads(8));
        assert_eq!(Threads::ONE.for_bytes(u64::MAX), Threads::ONE);
        assert_eq!(Threads::default(), Threads::ONE);
    }
}
