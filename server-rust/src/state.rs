use std::{
    sync::{atomic::AtomicBool, Arc},
    time::Instant,
};

use sqlx::PgPool;

use crate::{
    auth::{Limiter, PermCache},
    config::Config,
    realtime::Realtime,
};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub cfg: Arc<Config>,
    pub realtime: Realtime,
    pub limiter: Arc<Limiter>,
    pub perm_cache: Arc<PermCache>,
    pub v2_ready: Arc<AtomicBool>,
    pub started: Instant,
}
