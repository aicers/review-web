//! The running additions and removals of packet holds.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
};

use tokio::{
    sync::{Mutex as AsyncMutex, OwnedMutexGuard, oneshot},
    task::{JoinError, JoinSet},
};
use tracing::error;

/// Runs the additions and removals of packet holds, those of one customer one
/// at a time.
///
/// An operation runs in a task of its own, so that it finishes, and asks the
/// sensors to release what it does not store, also when its caller is gone.
///
/// It takes the lock of its customer first and holds it until it has sent
/// everything it sends. The deletion of a customer's data takes the same lock
/// around its removal of the customer's holds with
/// [`blocking_lock`](Self::blocking_lock). So an addition that began before
/// the deletion has stored its hold or given up when the holds are removed,
/// and one that comes later finds the deletion unfinished and is refused.
///
/// Take the lock before the store: a reader of the store that waits for this
/// lock could wait on a writer queued behind it, which the holder of this lock
/// would then wait for too.
///
/// The lock of the customer does not keep a deletion from starting, since a
/// change may hold it for as long as its sensors take to answer.
/// [`block_deletion_start`](Self::block_deletion_start) does, for the moment
/// between a change's check for a deletion and its write.
#[derive(Default)]
pub(crate) struct PacketHoldOperations {
    /// The lock of each customer that an operation holds or waits for.
    locks: Mutex<HashMap<u32, Weak<AsyncMutex<()>>>>,
    tasks: Mutex<JoinSet<()>>,
    /// Held for a change's check for a deletion with the write after it, and
    /// for the write that starts a deletion.
    deletion_start: Mutex<()>,
    /// Runs once, between the check for a deletion and the write of the next
    /// addition.
    #[cfg(test)]
    pub(super) before_store: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl PacketHoldOperations {
    /// Runs `operation` to its end, also if the returned future is dropped,
    /// and returns its result, or `None` if it panicked or was aborted.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        operation: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        let (sender, receiver) = oneshot::channel();
        {
            let mut tasks = locked(&self.tasks);
            while let Some(ended) = tasks.try_join_next() {
                log_failure(ended);
            }
            tasks.spawn(async move {
                // The caller may be gone.
                _ = sender.send(operation.await);
            });
        }
        receiver.await.ok()
    }

    /// Waits until no operation runs.
    pub(crate) async fn finish(&self) {
        loop {
            let mut tasks = std::mem::take(&mut *locked(&self.tasks));
            if tasks.is_empty() {
                return;
            }
            while let Some(ended) = tasks.join_next().await {
                log_failure(ended);
            }
        }
    }

    /// Waits until no other operation runs for customer `customer_id`, and
    /// keeps others from running until the guard is dropped.
    pub(crate) async fn lock(&self, customer_id: u32) -> OwnedMutexGuard<()> {
        self.lock_of(customer_id).lock_owned().await
    }

    /// Does what [`lock`](Self::lock) does, blocking the thread.
    ///
    /// # Panics
    ///
    /// Panics if called within an asynchronous execution context; call it
    /// from a blocking worker.
    pub(crate) fn blocking_lock(&self, customer_id: u32) -> OwnedMutexGuard<()> {
        self.lock_of(customer_id).blocking_lock_owned()
    }

    /// Keeps the deletion of a customer's data from starting until the guard is
    /// dropped.
    ///
    /// A change of packet holds takes it for its check for a deletion and the
    /// write that follows, and the deletion for writing its first job. So a
    /// change finds the job and is refused, or is stored before the deletion
    /// starts. Take it before the store, and only for these writes: it is one
    /// lock for all customers and blocks the thread.
    pub(crate) fn block_deletion_start(&self) -> MutexGuard<'_, ()> {
        locked(&self.deletion_start)
    }

    fn lock_of(&self, customer_id: u32) -> Arc<AsyncMutex<()>> {
        let mut locks = locked(&self.locks);
        if let Some(lock) = locks.get(&customer_id).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::default();
        locks.insert(customer_id, Arc::downgrade(&lock));
        lock
    }

    /// Returns how many operations hold or wait for the lock of customer
    /// `customer_id`.
    #[cfg(test)]
    pub(crate) fn users(&self, customer_id: u32) -> usize {
        locked(&self.locks)
            .get(&customer_id)
            .map_or(0, Weak::strong_count)
    }

    /// Returns whether something keeps a deletion from starting.
    #[cfg(test)]
    pub(crate) fn deletion_start_is_blocked(&self) -> bool {
        self.deletion_start.try_lock().is_err()
    }

    /// Runs what a test set to run before the write of a hold.
    #[cfg(test)]
    pub(super) fn run_before_store(&self) {
        let hook = locked(&self.before_store).take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Locks `mutex`, whose values no panic leaves half changed.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn log_failure(ended: Result<(), JoinError>) {
    if let Err(e) = ended {
        error!("a change of packet holds ended before it was done: {e}");
    }
}
