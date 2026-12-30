//! What providers answer slowly and rarely change (price lists, machine types), kept a while.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Values by key, each kept for `ttl` after it was fetched. Failures aren't kept.
pub(crate) struct Cache<T> {
    ttl: Duration,
    entries: Mutex<BTreeMap<String, (Instant, Arc<T>)>>,
}

impl<T> Cache<T> {
    pub(crate) const fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// The value of `key`: the kept one while it is fresh, else what `fetch` gets now.
    pub(crate) async fn get<E, Fut>(
        &self,
        key: &str,
        fetch: impl FnOnce() -> Fut,
    ) -> Result<Arc<T>, E>
    where
        Fut: Future<Output = Result<T, E>>,
    {
        if let Some(value) = self.fresh(key) {
            return Ok(value);
        }
        let value = Arc::new(fetch().await?);
        self.keep(key, value.clone());
        Ok(value)
    }

    /// The kept value of `key`, while it is fresh.
    pub(crate) fn fresh(&self, key: &str) -> Option<Arc<T>> {
        // Nothing under the lock panics; were it poisoned anyway, fetching again is right.
        let entries = self.entries.lock().ok()?;
        let (at, value) = entries.get(key)?;
        (at.elapsed() < self.ttl).then(|| value.clone())
    }

    fn keep(&self, key: &str, value: Arc<T>) {
        // korsai-ignore[silent-error]: nothing under this lock panics (`retain`, `elapsed`, `insert`, `Arc::clone`), so it is never poisoned; were it, not keeping a value only means fetching it again
        if let Ok(mut entries) = self.entries.lock() {
            entries.retain(|_, (at, _)| at.elapsed() < self.ttl);
            entries.insert(key.to_string(), (Instant::now(), value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_values_until_they_are_stale() {
        let cache = Cache::new(Duration::from_secs(60));
        let first: Result<_, ()> = cache.get("a", || async { Ok(1) }).await;
        assert_eq!(*first.unwrap(), 1);
        let kept: Result<_, ()> = cache.get("a", || async { Ok(2) }).await;
        assert_eq!(*kept.unwrap(), 1);
        // Failures aren't kept.
        assert_eq!(cache.get("b", || async { Err("down") }).await, Err("down"));
        let fetched: Result<_, ()> = cache.get("b", || async { Ok(3) }).await;
        assert_eq!(*fetched.unwrap(), 3);

        let stale = Cache::new(Duration::ZERO);
        let _: Result<_, ()> = stale.get("a", || async { Ok(1) }).await;
        let again: Result<_, ()> = stale.get("a", || async { Ok(2) }).await;
        assert_eq!(*again.unwrap(), 2);
    }
}
