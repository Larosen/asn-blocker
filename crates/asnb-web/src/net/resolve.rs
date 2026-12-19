//! Name lookups with caches and a hard bound on concurrent work (H-3.6).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asnb_engine::env::Env;
use asnb_net::unmap;
use futures_core::future::BoxFuture;
use tokio::sync::{Semaphore, watch};

const TTL: f64 = 30.0;
const PTR_MAX: usize = 256;
const SHARED_SLOTS: usize = 8;
const LEARN_SLOTS: usize = 2;
const FORWARD_TIMEOUT: Duration = Duration::from_secs(2);

/// The DNS calls the web layer needs. The real one asks the system; tests use [`FakeResolver`].
pub trait Resolver: Send + Sync {
    /// Every address of `name`.
    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Vec<IpAddr>>;
    /// The PTR name of `ip`, as the resolver gives it.
    fn reverse<'a>(&'a self, ip: IpAddr) -> BoxFuture<'a, Option<String>>;
}

/// System resolver: `lookup_host` for names, `getnameinfo` on a blocking thread for PTR.
pub struct RealResolver;

impl Resolver for RealResolver {
    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Vec<IpAddr>> {
        Box::pin(async move {
            tokio::net::lookup_host((name, 0))
                .await
                .map(|it| it.map(|a| a.ip()).collect())
                .unwrap_or_default()
        })
    }

    fn reverse<'a>(&'a self, ip: IpAddr) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok())
                .await
                .ok()
                .flatten()
        })
    }
}

/// Which slots a reverse lookup uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pool {
    /// 8 slots for peer names on the sign-in and setup pages.
    Shared,
    /// 2 slots of their own for learning proxy names.
    Learn,
}

type Answer = Option<String>;

#[derive(Default)]
struct Reverse {
    cache: HashMap<IpAddr, (Answer, f64)>,
    inflight: HashMap<IpAddr, watch::Receiver<Option<Answer>>>,
}

pub struct DnsCache {
    resolver: Arc<dyn Resolver>,
    env: Env,
    forward: Mutex<HashMap<String, (f64, Vec<IpAddr>)>>,
    reverse: Arc<Mutex<Reverse>>,
    shared: Arc<Semaphore>,
    learn: Arc<Semaphore>,
}

impl DnsCache {
    pub fn new(resolver: Arc<dyn Resolver>, env: Env) -> DnsCache {
        DnsCache {
            resolver,
            env,
            forward: Mutex::new(HashMap::new()),
            reverse: Arc::new(Mutex::new(Reverse::default())),
            shared: Arc::new(Semaphore::new(SHARED_SLOTS)),
            learn: Arc::new(Semaphore::new(LEARN_SLOTS)),
        }
    }

    /// The addresses of a configured name, cached for 30 s. A name that does not resolve gives none (an answer that
    /// went stale is not kept).
    pub async fn resolve_name(&self, name: &str) -> Vec<IpAddr> {
        let now = self.env.now();
        if let Some((t, v)) = self.forward.lock().unwrap_or_else(PoisonError::into_inner).get(name)
            && now - t < TTL
        {
            return v.clone();
        }
        let found: Vec<IpAddr> = tokio::time::timeout(FORWARD_TIMEOUT, self.resolver.forward(name))
            .await
            .unwrap_or_default()
            .into_iter()
            .map(unmap)
            .collect();
        self.forward
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), (now, found.clone()));
        found
    }

    /// The forward-confirmed PTR name of `ip`, or `None`. One lookup runs per address, and a new one needs a free
    /// slot: without one the answer is `None` and nothing is cached. After `timeout` the caller gives up and `None`
    /// is cached for 30 s.
    pub async fn reverse_name(&self, ip: IpAddr, timeout: Duration, pool: Pool) -> Option<String> {
        let ip = unmap(ip);
        let now = self.env.now();
        let mut rx = {
            let mut st = self.reverse.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((name, t)) = st.cache.get(&ip)
                && now - t < TTL
            {
                return name.clone();
            }
            if let Some(rx) = st.inflight.get(&ip) {
                rx.clone()
            } else {
                let slots = match pool {
                    Pool::Shared => &self.shared,
                    Pool::Learn => &self.learn,
                };
                let permit = Arc::clone(slots).try_acquire_owned().ok()?;
                let (tx, rx) = watch::channel(None);
                st.inflight.insert(ip, rx.clone());
                let resolver = Arc::clone(&self.resolver);
                let state = Arc::clone(&self.reverse);
                let env = self.env.clone();
                tokio::spawn(async move {
                    let name = confirmed(&*resolver, ip).await;
                    {
                        let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
                        if st.cache.len() >= PTR_MAX {
                            st.cache.clear();
                        }
                        st.cache.insert(ip, (name.clone(), env.now()));
                        st.inflight.remove(&ip);
                    }
                    drop(permit);
                    let _ = tx.send(Some(name));
                });
                rx
            }
        };
        let waited = tokio::time::timeout(timeout, rx.wait_for(Option::is_some)).await;
        if let Ok(Ok(v)) = waited {
            return v.clone().flatten();
        }
        let mut st = self.reverse.lock().unwrap_or_else(PoisonError::into_inner);
        if st.cache.len() >= PTR_MAX {
            st.cache.clear();
        }
        st.cache.insert(ip, (None, self.env.now()));
        None
    }

    /// How many PTR answers are cached.
    pub fn ptr_cached(&self) -> usize {
        self.reverse.lock().unwrap_or_else(PoisonError::into_inner).cache.len()
    }
}

/// The PTR name of `ip`, only when it looks like a host name and resolves back to `ip`.
async fn confirmed(resolver: &dyn Resolver, ip: IpAddr) -> Option<String> {
    let raw = resolver.reverse(ip).await?;
    let name = raw.trim_end_matches('.').to_ascii_lowercase();
    super::proxies::normalize_proxy(&name)
        .ok()
        .filter(|n| *n == name && n.parse::<IpAddr>().is_err())?;
    let back = tokio::time::timeout(FORWARD_TIMEOUT, resolver.forward(&name))
        .await
        .ok()?;
    back.into_iter().map(unmap).any(|a| a == ip).then_some(name)
}

/// A resolver with answers set by the test. PTR lookups can be held back with [`FakeResolver::hold_ptr`].
#[cfg(any(test, feature = "test-support"))]
pub struct FakeResolver {
    forward: Mutex<HashMap<String, Vec<IpAddr>>>,
    ptr: Mutex<HashMap<IpAddr, String>>,
    gate: Mutex<Option<Arc<Semaphore>>>,
    ptr_calls: Mutex<usize>,
}

#[cfg(any(test, feature = "test-support"))]
impl FakeResolver {
    pub fn new() -> Arc<FakeResolver> {
        Arc::new(FakeResolver {
            forward: Mutex::new(HashMap::new()),
            ptr: Mutex::new(HashMap::new()),
            gate: Mutex::new(None),
            ptr_calls: Mutex::new(0),
        })
    }

    pub fn set_forward(&self, name: &str, addrs: &[IpAddr]) {
        self.forward
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), addrs.to_vec());
    }

    /// The name stops resolving.
    pub fn remove_forward(&self, name: &str) {
        self.forward.lock().unwrap_or_else(PoisonError::into_inner).remove(name);
    }

    pub fn set_ptr(&self, ip: IpAddr, name: &str) {
        self.ptr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ip, name.to_owned());
    }

    /// From now on PTR lookups wait until [`FakeResolver::release_ptr`].
    pub fn hold_ptr(&self) {
        *self.gate.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(Semaphore::new(0)));
    }

    /// Lets `n` held PTR lookups finish.
    pub fn release_ptr(&self, n: usize) {
        if let Some(g) = self.gate.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            g.add_permits(n);
        }
    }

    /// PTR lookups started so far.
    pub fn ptr_calls(&self) -> usize {
        *self.ptr_calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Resolver for FakeResolver {
    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Vec<IpAddr>> {
        let v = self
            .forward
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { v })
    }

    fn reverse<'a>(&'a self, ip: IpAddr) -> BoxFuture<'a, Option<String>> {
        *self.ptr_calls.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        let gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let v = self
            .ptr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .cloned();
        Box::pin(async move {
            if let Some(g) = gate
                && let Ok(p) = g.acquire().await
            {
                p.forget();
            }
            v
        })
    }
}
