use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};

use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::api::{Account, ProtocolUser, ServerInfo};
use crate::cloud::{Providers, RealProviders, Timings};
use crate::nodes::{self, Connector, NodeConn, NodeError};
use crate::state::{AccountRecord, NodeRecord, State};

use super::error::{ApiErr, ApiResult, OrNotFound};
struct Loaded {
    state: State,
    /// Modification time of the state file when it was last read or written, to pick up
    /// changes `vpn-server init` makes while the server runs.
    modified: Option<SystemTime>,
}

pub struct Server {
    state_path: PathBuf,
    public_url: Option<String>,
    loaded: Mutex<Loaded>,
    pub(crate) connector: Box<dyn Connector>,
    /// Operations on one node run one at a time: each reads, changes and writes its config.
    node_locks: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    pub(crate) providers: Box<dyn Providers>,
    pub(crate) cloud_timings: Timings,
    /// Removes the server from its machine once it moved away.
    pub(crate) self_removal: Arc<dyn crate::migration::SelfRemoval>,
    /// Installs new vpn-server releases and restarts into them.
    pub(crate) updater: Arc<dyn crate::update::Updater>,
    pub(crate) update: StdMutex<crate::update::Runtime>,
    /// Reads the protocol users' byte counters from the nodes.
    pub(crate) traffic: Box<dyn crate::traffic::TrafficMeter>,
    /// Checks domains and addresses against the block lists and from this machine's network.
    block_checker: Arc<vpn_blockcheck::BlockChecker>,
    /// Whether a pool's address is blocked, by `block_checker`; tests put in a fake.
    blocks: Box<dyn crate::pool::AddressCheck>,
    /// Pools whose steps run now (see [`crate::pool::spawn_step`]), with whether to run again.
    // korsai-ignore[field-leak]: the pool module's own bookkeeping of which pools run a step: no other field of `Server` depends on it or constrains it
    pub(crate) pool_runs: Mutex<HashMap<String, bool>>,
}

pub type Shared = Arc<Server>;

/// The data directory of the state file at `state_path`: its directory.
fn data_dir_of(state_path: &std::path::Path) -> PathBuf {
    state_path
        .parent()
        .map_or_else(|| PathBuf::from("."), std::path::Path::to_path_buf)
}

fn mtime(path: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

impl Server {
    // korsai-ignore[stringly-error]: the message (the state file's path and the I/O or JSON error) goes from `daemon::serve` to the `vpn-server` CLI, which prints it; tests unwrap it; no caller tells failures apart
    pub fn new(
        state_path: PathBuf,
        public_url: Option<String>,
        connector: Box<dyn Connector>,
    ) -> Result<Self, String> {
        let mut state = State::load(&state_path)?;
        // Subscriptions from before direct connectors get theirs, once; a server that moved
        // away changes nothing.
        // Without a state file there is nothing to add: the next change writes the mark.
        if state.migration.is_none() && state.add_direct_connectors() && state_path.exists() {
            state.save(&state_path)?;
        }
        let block_checker = Arc::new(vpn_blockcheck::BlockChecker::new(
            data_dir_of(&state_path).join("blocklists"),
        ));
        let blocks = Box::new(crate::pool::BlockLists(block_checker.clone()));
        Ok(Self {
            loaded: Mutex::new(Loaded {
                state,
                modified: mtime(&state_path),
            }),
            state_path,
            public_url,
            connector,
            node_locks: StdMutex::new(HashMap::new()),
            providers: Box::new(RealProviders),
            cloud_timings: Timings::default(),
            self_removal: Arc::new(crate::migration::SystemdSelfRemoval),
            updater: crate::update::real(),
            update: StdMutex::default(),
            traffic: Box::new(crate::traffic::BackendMeter),
            block_checker,
            blocks,
            pool_runs: Mutex::default(),
        })
    }

    /// Tell blocked addresses with `blocks`: tests put in a fake.
    #[cfg(test)]
    pub(crate) fn with_address_check(mut self, blocks: Box<dyn crate::pool::AddressCheck>) -> Self {
        self.blocks = blocks;
        self
    }

    /// Whether `ip` is blocked, as this server sees it: by the block lists and from its own
    /// network (see [`crate::pool::AddressCheck`]).
    pub(crate) async fn check_address(
        &self,
        ip: &str,
    ) -> Result<crate::pool::AddressVerdict, String> {
        self.blocks.check(ip).await
    }

    /// Install updates with `updater`: tests put in a fake.
    #[cfg(test)]
    pub(crate) fn with_updater(mut self, updater: Arc<dyn crate::update::Updater>) -> Self {
        self.updater = updater;
        self
    }

    /// Run `f` while nothing writes the state file.
    pub(crate) async fn with_state_at_rest<T>(&self, f: impl FnOnce() -> T) -> T {
        let _loaded = self.loaded.lock().await;
        f()
    }

    /// Remove the server from its machine with `removal`: tests put in a fake.
    #[cfg(test)]
    pub(crate) fn with_self_removal(
        mut self,
        removal: Arc<dyn crate::migration::SelfRemoval>,
    ) -> Self {
        self.self_removal = removal;
        self
    }

    /// The data directory: where the state file is.
    pub(crate) fn data_dir(&self) -> PathBuf {
        data_dir_of(&self.state_path)
    }

    /// Bring the block lists up to date if older than `max_age` (see [`crate::blockcheck`]),
    /// and when they were downloaded.
    pub(crate) async fn refresh_block_lists(
        &self,
        max_age: Duration,
    ) -> Result<Option<SystemTime>, String> {
        self.block_checker.refresh(max_age).await?;
        Ok(self.block_checker.lists_updated())
    }

    /// Use `providers` for cloud providers, waiting as `timings` say: tests put in fakes.
    #[cfg(test)]
    pub(crate) fn with_providers(
        mut self,
        providers: Box<dyn Providers>,
        timings: Timings,
    ) -> Self {
        self.providers = providers;
        self.cloud_timings = timings;
        self
    }

    fn reload_if_changed(&self, loaded: &mut Loaded) -> ApiResult<()> {
        let modified = mtime(&self.state_path);
        if modified != loaded.modified {
            loaded.state = State::load(&self.state_path).map_err(ApiErr::internal)?;
            loaded.modified = modified;
        }
        Ok(())
    }

    // korsai-ignore[blocking-in-async]: the only blocking call is `mtime`, one `stat` of the local state file (re-reading it only when `vpn-server init` changed it)
    pub(crate) async fn read<T>(&self, f: impl FnOnce(&State) -> T) -> ApiResult<T> {
        let mut loaded = self.loaded.lock().await;
        self.reload_if_changed(&mut loaded)?;
        Ok(f(&loaded.state))
    }

    /// Change the state and save it; nothing changes if `f` fails or saving does. Local
    /// connectors and pools lose what `f` removed (see [`State::prune_local_connectors`] and
    /// [`State::prune_pools`]), whatever it was.
    // korsai-ignore[blocking-in-async]: the reported blocking call is `mtime`, one `stat` of the local state file the change was just saved to
    pub(crate) async fn mutate<T>(
        &self,
        f: impl FnOnce(&mut State) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let mut loaded = self.loaded.lock().await;
        self.reload_if_changed(&mut loaded)?;
        let mut next = loaded.state.clone();
        let out = f(&mut next)?;
        next.prune_local_connectors();
        next.prune_pools();
        next.save(&self.state_path).map_err(ApiErr::internal)?;
        loaded.modified = mtime(&self.state_path);
        loaded.state = next;
        Ok(out)
    }

    /// Everything [`lock_node`](Self::lock_node) has locked so far.
    pub(crate) fn lock_keys(&self) -> Vec<String> {
        self.node_locks.lock().unwrap().keys().cloned().collect()
    }

    pub(crate) async fn lock_node(&self, id: &str) -> OwnedMutexGuard<()> {
        let lock = self
            .node_locks
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    pub(crate) async fn connect(&self, node: &NodeRecord) -> ApiResult<NodeConn> {
        self.connector
            .connect(node)
            .await
            .map_err(|e| ApiErr::node(node, e))
    }

    pub(crate) async fn info(&self) -> ApiResult<ServerInfo> {
        Ok(ServerInfo {
            version: env!("CARGO_PKG_VERSION").into(),
            public_url: self.public_url.clone(),
            migration: self.read(|st| st.migration.clone()).await?,
        })
    }

    pub(crate) fn account_view(&self, account: &AccountRecord) -> Account {
        account.view(self.public_url.as_deref())
    }

    pub(crate) async fn node_record(&self, id: &str) -> ApiResult<NodeRecord> {
        self.read(|s| s.node(id).cloned()).await?.or_404("node")
    }

    /// Lock node `id`, then read it: what operations on one node start with.
    pub(crate) async fn locked_node(
        &self,
        id: &str,
    ) -> ApiResult<(OwnedMutexGuard<()>, NodeRecord)> {
        let guard = self.lock_node(id).await;
        Ok((guard, self.node_record(id).await?))
    }

    /// Connect to `node`, run `op` and close the connection, whatever `op` returned.
    pub(crate) async fn with_conn<T>(
        &self,
        node: &NodeRecord,
        op: impl AsyncFnOnce(&NodeConn) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let conn = self.connect(node).await?;
        let result = op(&conn).await;
        conn.close().await;
        result
    }

    /// [`with_conn`](Self::with_conn) for one operation on the node.
    pub(crate) async fn on_node<T>(
        &self,
        node: &NodeRecord,
        op: impl AsyncFnOnce(&NodeConn) -> Result<T, NodeError>,
    ) -> ApiResult<T> {
        self.with_conn(node, async |conn| {
            op(conn).await.map_err(|e| ApiErr::node(node, e))
        })
        .await
    }

    /// Remove `users` from their nodes, forgetting each one that is gone. Stops at the first
    /// failure.
    pub(crate) async fn revoke(&self, users: Vec<ProtocolUser>) -> ApiResult<()> {
        let mut by_node: Vec<(String, Vec<ProtocolUser>)> = Vec::new();
        for user in users {
            match by_node.iter_mut().find(|(n, _)| *n == user.node) {
                Some((_, list)) => list.push(user),
                None => by_node.push((user.node.clone(), vec![user])),
            }
        }
        for (node_id, users) in by_node {
            let Some(node) = self.read(|s| s.node(&node_id).cloned()).await? else {
                continue;
            };
            let _guard = self.lock_node(&node.id).await;
            self.with_conn(&node, async |conn| {
                for user in &users {
                    let Some(protocol) = node.protocol(&user.protocol) else {
                        continue;
                    };
                    nodes::remove_user(conn, &node, protocol, &user.name)
                        .await
                        .map_err(|e| ApiErr::node(&node, e))?;
                    self.mutate(|s| {
                        s.forget_user(&user.id);
                        Ok(())
                    })
                    .await?;
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    /// Revoke `users`, then run `finish` on the state. It either completes the change, or
    /// returns the subscriptions added meanwhile: those are revoked in the next round.
    pub(crate) async fn revoke_then<T>(
        &self,
        mut users: Vec<ProtocolUser>,
        mut finish: impl FnMut(&mut State) -> ApiResult<Result<T, Vec<ProtocolUser>>>,
    ) -> ApiResult<T> {
        for _ in 0..REVOKE_ROUNDS {
            self.revoke(users).await?;
            match self.mutate(&mut finish).await? {
                Ok(done) => return Ok(done),
                Err(remaining) => users = remaining,
            }
        }
        Err(ApiErr::conflict(vpn_i18n::tr!(
            "the account keeps getting new subscriptions; try again",
        )))
    }
}

/// How often account changes revoke subscriptions added meanwhile before giving up.
const REVOKE_ROUNDS: usize = 5;
