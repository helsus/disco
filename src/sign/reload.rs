//! The live signer and its reload. The state lock is never held across an `.await` or a
//! file read.

use std::collections::VecDeque;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::budget::{Budget, DAY, HOUR, Limits, Spend, due, secs_up};
use super::{Files, Late, SignError, Signer, lock, now};

/// Blocking signing threads; one stuck in a hung device keeps its permit until a restart.
pub(super) const PERMITS: usize = 4;
const WAIT: Duration = Duration::from_secs(2);
/// Profiles signed for one address each, oldest dropped first.
const OWN_CACHE: usize = 1024;
const RELOAD_EVERY: Duration = Duration::from_secs(60);
/// So a flood cannot spend the budget on a failed device.
const FAILED_PAUSE: Duration = RELOAD_EVERY;
const RETRY_SECS: u64 = RELOAD_EVERY.as_secs();
const DEVICE_WAIT: Duration = RELOAD_EVERY;
/// Under the server's request timeout, so a slow signature gets 503, not 408.
pub(crate) const REQUEST_WAIT: Duration = Duration::from_secs(8);

/// A reload past this is left running and later ticks skip: never two blocking reloads.
pub(super) const RELOAD_TIMEOUT: Duration = Duration::from_secs(30);

type Signature = JoinHandle<Result<Vec<u8>, SignError>>;

/// ctime, length and inode per file; `None` if unreadable. ctime also moves on chmod and
/// rename.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Stamp(Vec<Option<FileStamp>>);

/// Without lengths: that of a PIN or auth file is the secret's.
impl fmt::Debug for Stamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Stamp({} files)", self.0.len())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    changed: (i64, i64),
    len: u64,
    inode: u64,
}

impl Stamp {
    pub(super) fn of(paths: &[&Path]) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self(
            paths
                .iter()
                .map(|p| {
                    let m = std::fs::metadata(p).ok()?;
                    Some(FileStamp {
                        changed: (m.ctime(), m.ctime_nsec()),
                        len: m.len(),
                        inode: m.ino(),
                    })
                })
                .collect(),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Attempt {
    Loaded,
    /// Retried with backoff: a device may come back, or a certificate become valid.
    Failed(String),
    /// Wrong PIN or authValue, mismatched or unusable key: retried only when a file
    /// changes, as a retry risks a lockout, costs a signature, or cannot help.
    Rejected(String),
}

impl Attempt {
    pub(super) fn of(e: &SignError) -> Self {
        if e.locks_out()
            || matches!(
                e,
                SignError::Mismatch | SignError::CertKey | SignError::RsaSize(_)
            )
        {
            Self::Rejected(e.to_string())
        } else {
            Self::Failed(e.to_string())
        }
    }

    fn message(&self) -> Option<&str> {
        match self {
            Self::Loaded => None,
            Self::Failed(m) | Self::Rejected(m) => Some(m),
        }
    }
}

/// Transitions do no I/O, so all are tested directly.
#[derive(Debug)]
pub(super) struct State {
    /// `None` until a pair loads: a startup failure leaves signing off, not a restart loop
    /// that retries a wrong PIN.
    signer: Option<Arc<Signer>>,
    stamp: Stamp,
    attempt: Attempt,
    /// Consecutive failures with unchanged files; each retry may log in or spend a billed
    /// test signature.
    failures: u32,
    retry_at: Option<Instant>,
    unsigned_logged: bool,
    /// The device refused the PIN on a request: unused until a file changes, as each try
    /// counts towards a lockout.
    locked: bool,
    /// Counts loads, so a late failure of the old signer cannot lock the new one.
    pub(super) generation: u64,
    /// Changed files that failed to load: their retries may still go past the limits.
    pub(super) renewal: bool,
    /// Signed profiles by provider: a request never costs its own signature, so none can
    /// spend the budget.
    shared: Vec<(Box<str>, Arc<[u8]>)>,
    /// Signed profiles by address, each of which cost a signature.
    own: VecDeque<(Box<str>, Arc<[u8]>)>,
    down_at: Option<Instant>,
    /// Kept across loads: a new pair does not refill it.
    pub(super) budget: Budget,
    busy_logged: Option<Instant>,
}

impl State {
    pub(super) fn new(signer: Result<Signer, SignError>, stamp: Stamp, limits: Limits) -> Self {
        let (signer, attempt) = match signer {
            Ok(signer) => (Some(Arc::new(signer)), Attempt::Loaded),
            Err(e) => (None, Attempt::of(&e)),
        };
        Self {
            signer,
            stamp,
            attempt,
            failures: 0,
            retry_at: None,
            unsigned_logged: false,
            locked: false,
            generation: 0,
            renewal: false,
            shared: Vec::new(),
            own: VecDeque::new(),
            down_at: None,
            budget: Budget::new(limits),
            busy_logged: None,
        }
    }

    /// Load when a file changed, or when a failure that may pass by itself is due a retry.
    pub(super) fn wants_load(&self, stamp: &Stamp, now: Instant) -> bool {
        self.stamp != *stamp
            || matches!(self.attempt, Attempt::Failed(_))
                && self.retry_at.is_none_or(|at| now >= at)
    }

    /// Resets all but the generation and budget. Returns the old signer to drop after the
    /// lock: a device may block on close.
    #[must_use]
    pub(super) fn loaded(&mut self, signer: Signer, stamp: Stamp) -> Option<Arc<Signer>> {
        let fresh = Self::new(Ok(signer), stamp, self.budget.limits());
        let old = std::mem::replace(self, fresh);
        self.generation = old.generation.wrapping_add(1);
        self.budget = old.budget;
        self.busy_logged = old.busy_logged;
        old.signer
    }

    /// The signer of `generation` was refused; true if that locks it now.
    pub(super) fn lock_out(&mut self, generation: u64) -> bool {
        let now = generation == self.generation && !self.locked;
        self.locked |= now;
        now
    }

    /// Keeps the old signer. True if the error is new, so a retry loop logs it once.
    /// Retries of unchanged files back off from one tick to an hour.
    pub(super) fn failed(&mut self, stamp: Stamp, attempt: Attempt, now: Instant) -> bool {
        let new = self.attempt.message() != attempt.message();
        let again = self.stamp == stamp && matches!(self.attempt, Attempt::Failed(_));
        self.renewal =
            (self.renewal || self.stamp != stamp) && matches!(attempt, Attempt::Failed(_));
        self.failures = if again {
            self.failures.saturating_add(1)
        } else {
            0
        };
        let wait = RELOAD_EVERY
            .saturating_mul(1 << self.failures.min(6))
            .min(HOUR);
        // Half a tick early, so the tick that falls due is not skipped.
        self.retry_at = Some(now + wait - RELOAD_EVERY / 2);
        self.stamp = stamp;
        self.attempt = attempt;
        new
    }

    /// True once per signer, so "serving unsigned" logs once.
    pub(super) fn unsigned(&mut self) -> bool {
        !std::mem::replace(&mut self.unsigned_logged, true)
    }

    /// The pair is valid: logs it once if it was not, and a later expiry is a new line.
    fn valid(&mut self) {
        if std::mem::replace(&mut self.unsigned_logged, false) {
            tracing::info!("profile signing on: the pair is valid now");
        }
    }

    /// The signer, if it may sign at `now`; else the refusal, with the error to log the
    /// first time the pair is found not valid.
    pub(super) fn ready(
        &mut self,
        now: Duration,
    ) -> Result<Arc<Signer>, (Refused, Option<SignError>)> {
        let signer = match (&self.signer, self.locked) {
            (Some(signer), false) => Arc::clone(signer),
            (None, _) | (Some(_), true) => return Err((Refused::Locked, None)),
        };
        let Err(invalid) = signer.valid_at(now) else {
            self.valid();
            return Ok(signer);
        };
        Err((Refused::NotValid, self.unsigned().then_some(invalid)))
    }

    fn paused(&self) -> Result<(), Refused> {
        match (self.down_at)
            .and_then(|at| FAILED_PAUSE.checked_sub(at.elapsed()))
            .filter(|wait| !wait.is_zero())
        {
            Some(wait) => Err(Refused::Down(secs_up(wait))),
            None => Ok(()),
        }
    }

    /// The device of `generation` failed; true if that pauses the loaded signer.
    pub(super) fn down(&mut self, generation: u64) -> bool {
        let now = generation == self.generation;
        if now {
            self.down_at = Some(Instant::now());
        }
        now
    }

    /// The device of `generation` signed; true if that ends a pause.
    pub(super) fn resumed(&mut self, generation: u64) -> bool {
        generation == self.generation && self.down_at.take().is_some()
    }
}

/// Logs the first "serving unsigned", outside the state lock.
fn refuse((refused, first): (Refused, Option<SignError>)) -> Refused {
    if let Some(e) = first {
        log_unsigned(&e);
    }
    refused
}

fn log_unsigned(e: &SignError) {
    tracing::error!(error = %e, "serving Apple profiles unsigned while the pair is not valid");
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reload {
    Done,
    TimedOut,
    Skipped,
}

pub(crate) struct Signing {
    files: Files,
    state: Mutex<State>,
    pub(super) permits: Arc<Semaphore>,
    /// A reload that outlived `RELOAD_TIMEOUT`.
    stuck: Mutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    pub(super) fault: Arc<Mutex<Fault>>,
    /// One shared signing at a time.
    gate: Arc<tokio::sync::Mutex<()>>,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(super) struct Fault {
    pub(super) delay: Duration,
    /// Before a reload reads the pair, as a hung device holds its test signature.
    pub(super) reload_delay: Duration,
    pub(super) fail: bool,
    pub(super) signed: usize,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Refused {
    #[error("all signing permits are taken")]
    Busy,
    /// The profile goes out unsigned.
    #[error("signing certificate not valid now")]
    NotValid,
    #[error(transparent)]
    Failed(#[from] SignError),
    #[error("signing task: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("the signing key did not answer within {} s", DEVICE_WAIT.as_secs())]
    TimedOut,
    #[error(
        "signing is off: the key was refused or has not loaded; waiting for a changed [sign] file or a retry"
    )]
    Locked,
    /// Seconds until the next, rounded up.
    #[error("signature limit reached; next in {0} s")]
    Limited(u64),
    #[error("the signing device failed; next try in {0} s")]
    Down(u64),
}

impl Refused {
    /// Whether the device, not the budget or the pair, refused.
    pub(super) fn is_device_down(&self) -> bool {
        match self {
            // Not the device: a bug, refused before it, or a lockout, which logs its own.
            Self::Failed(SignError::Encode(_))
            | Self::Join(_)
            | Self::Busy
            | Self::NotValid
            | Self::Locked
            | Self::Limited(_)
            | Self::Down(_) => false,
            Self::Failed(e) => !e.locks_out(),
            Self::TimedOut => true,
        }
    }

    /// `Retry-After` for a refusal a later try may pass (503), or `None` for a bug (500).
    pub(crate) fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Limited(secs) | Self::Down(secs) => Some(*secs),
            // `NotValid` is answered unsigned before this.
            Self::Failed(SignError::Encode(_)) | Self::Join(_) | Self::NotValid => None,
            // Busy, off or paused: worth a try after the next reload. `Signing` logs these.
            Self::Busy | Self::Locked | Self::TimedOut | Self::Failed(_) => Some(RETRY_SECS),
        }
    }
}

impl Signing {
    /// `stamp` is of the files as they were before `signer` was read from them. With an
    /// error, profiles get 503 until a reload succeeds.
    pub(crate) fn new(
        files: Files,
        signer: Result<Signer, SignError>,
        stamp: Stamp,
        limits: Limits,
    ) -> Self {
        Self {
            files,
            state: Mutex::new(State::new(signer, stamp, limits)),
            permits: Arc::new(Semaphore::new(PERMITS)),
            stuck: Mutex::new(None),
            #[cfg(test)]
            fault: Arc::default(),
            gate: Arc::default(),
        }
    }

    /// Applies a startup load that outran its deadline once it ends. Runs as a stuck
    /// reload, so reloads skip until then: never two loads in the device at once.
    pub(crate) fn adopt(self: &Arc<Self>, late: Late) {
        let this = Arc::clone(self);
        let task = tokio::task::spawn_blocking(move || match late.recv() {
            Ok(Ok(signer)) => {
                this.install(signer, None, "signing device answered; certificate loaded");
            }
            Ok(Err(e)) => {
                let attempt = Attempt::of(&e);
                let retried = matches!(attempt, Attempt::Failed(_));
                let mut state = this.state();
                let stamp = state.stamp.clone();
                state.failed(stamp, attempt, Instant::now());
                drop(state);
                if retried {
                    tracing::error!(error = %e, "signing device answered late with an error; retrying");
                } else {
                    tracing::error!(
                        error = %e,
                        "signing device answered late with a refusal; signing off until a [sign] file changes"
                    );
                }
            }
            Err(_) => {}
        });
        *lock(&self.stuck) = Some(task);
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    #[cfg(test)]
    pub(super) fn current(&self) -> Option<Arc<Signer>> {
        self.state().signer.clone()
    }

    /// Logs the startup state; a pair not valid is not logged again by the first request.
    /// INFO when off: the config report has warned already.
    pub(crate) fn announce(&self) {
        let now = now();
        let mut state = self.state();
        let limits = state.budget.limits();
        let Some(signer) = state.signer.clone() else {
            drop(state);
            tracing::info!("profile signing off until the key loads");
            return;
        };
        if let Err(e) = signer.valid_at(now) {
            state.unsigned();
            drop(state);
            tracing::info!(error = %e, "profile signing off while the certificate is not valid");
            return;
        }
        drop(state);
        tracing::info!(
            signer = %signer,
            days = signer.days_left(now),
            max_per_hour = limits.per_hour,
            max_per_day = limits.per_day,
            "profile signing on"
        );
    }

    /// The cached profile for `key` while the pair is valid, even if locked out: sending
    /// costs nothing.
    pub(crate) fn shared(&self, key: &str) -> Option<Arc<[u8]>> {
        let now = now();
        let mut state = self.state();
        let invalid = state.signer.as_ref()?.valid_at(now).err();
        let Some(e) = invalid else {
            state.valid();
            return (state.shared.iter())
                .find(|(k, _)| &**k == key)
                .map(|(_, body)| Arc::clone(body));
        };
        // Locked out, the request gets 503, not an unsigned profile.
        let first = !state.locked && state.unsigned();
        drop(state);
        if first {
            log_unsigned(&e);
        }
        None
    }

    /// Signs `content` as the profile for `key`, kept until another pair loads.
    pub(crate) async fn sign_shared(
        self: &Arc<Self>,
        key: &str,
        content: Vec<u8>,
    ) -> Result<Arc<[u8]>, Refused> {
        let deadline = Instant::now() + REQUEST_WAIT;
        // Before the gate, so a device that hangs there still lets these through.
        let checked = {
            let mut state = self.state();
            (state.ready(now()).map(drop)).and_then(|()| state.paused().map_err(|r| (r, None)))
        };
        checked.map_err(refuse)?;
        // One signing at a time: waiters find the first one's profile, so concurrent
        // first downloads sign once.
        let gate = Arc::clone(&self.gate).lock_owned();
        let gate = tokio::time::timeout_at(deadline, gate)
            .await
            .map_err(|_| Refused::Busy)?;
        if let Some(body) = self.shared(key) {
            return Ok(body);
        }
        self.state().paused()?;
        let started = tokio::time::timeout_at(deadline, self.start(content, Spend::Request)).await;
        let (task, generation) = started.map_err(|_| Refused::Busy)??;
        // Detached once the signature is spent: a request dropped or out of time must not
        // waste it, and the gate stays held until it is kept.
        let this = Arc::clone(self);
        let key: Box<str> = key.into();
        let signing = tokio::spawn(async move {
            let _gate = gate;
            this.keep_signed(&key, task, generation, Spend::Request)
                .await
        });
        match tokio::time::timeout_at(deadline, signing).await {
            Ok(joined) => joined?,
            Err(_) => Err(Refused::Busy),
        }
    }

    /// The profile signed for one address as `key`, while the pair is valid.
    pub(crate) fn own(&self, key: &str) -> Option<Arc<[u8]>> {
        let state = self.state();
        state.signer.as_ref()?.valid_at(now()).ok()?;
        (state.own.iter())
            .find(|(k, _)| &**k == key)
            .map(|(_, body)| Arc::clone(body))
    }

    /// Signs `content` as the profile for one address, while the budget has more than its
    /// reserve. Not gated: concurrent downloads of one address may each spend.
    pub(crate) async fn sign_own(
        self: &Arc<Self>,
        key: &str,
        content: Vec<u8>,
    ) -> Result<Arc<[u8]>, Refused> {
        let deadline = Instant::now() + REQUEST_WAIT;
        let checked = {
            let mut state = self.state();
            (state.ready(now()).map(drop)).and_then(|()| state.paused().map_err(|r| (r, None)))
        };
        checked.map_err(refuse)?;
        let started = tokio::time::timeout_at(deadline, self.start(content, Spend::Own)).await;
        let (task, generation) = started.map_err(|_| Refused::Busy)??;
        let this = Arc::clone(self);
        let key: Box<str> = key.into();
        let signing =
            tokio::spawn(async move { this.keep_signed(&key, task, generation, Spend::Own).await });
        match tokio::time::timeout_at(deadline, signing).await {
            Ok(joined) => joined?,
            Err(_) => Err(Refused::Busy),
        }
    }

    /// Waits for the device past the request's wait, as the signature is spent either
    /// way, then caches it or pauses the device.
    async fn keep_signed(
        &self,
        key: &str,
        task: Signature,
        generation: u64,
        spend: Spend,
    ) -> Result<Arc<[u8]>, Refused> {
        let signed = match tokio::time::timeout(DEVICE_WAIT, task).await {
            Ok(joined) => self.finish(joined, generation),
            Err(_) => Err(Refused::TimedOut),
        };
        match signed {
            Ok(body) => {
                let body: Arc<[u8]> = body.into();
                if spend == Spend::Own {
                    self.keep_own(key, generation, &body);
                } else {
                    self.keep(key, generation, &body);
                }
                if self.state().resumed(generation) {
                    tracing::info!("signing resumed");
                }
                Ok(body)
            }
            Err(e) => {
                // Logged here, once per pause: the request may have given up already.
                if e.is_device_down() && self.state().down(generation) {
                    tracing::error!(error = %e, "signing profile failed; profiles get 503 for {} s", FAILED_PAUSE.as_secs());
                }
                Err(e)
            }
        }
    }

    /// Caches `body` for `key`, unless a reload replaced the pair of `generation`.
    pub(super) fn keep(&self, key: &str, generation: u64, body: &Arc<[u8]>) {
        let mut state = self.state();
        if generation == state.generation {
            state.shared.retain(|(k, _)| &**k != key);
            state.shared.push((key.into(), Arc::clone(body)));
        }
    }

    fn keep_own(&self, key: &str, generation: u64, body: &Arc<[u8]>) {
        let mut state = self.state();
        if generation == state.generation {
            state.own.retain(|(k, _)| &**k != key);
            if state.own.len() >= OWN_CACHE {
                state.own.pop_front();
            }
            state.own.push_back((key.into(), Arc::clone(body)));
        }
    }

    /// Signs off the runtime threads; waits up to `WAIT` for a permit, then refuses.
    #[cfg(test)]
    pub(super) async fn sign(&self, content: Vec<u8>) -> Result<Vec<u8>, Refused> {
        let (task, generation) = self.start(content, Spend::Request).await?;
        let joined = tokio::time::timeout(DEVICE_WAIT, task)
            .await
            .map_err(|_| Refused::TimedOut)?;
        self.finish(joined, generation)
    }

    /// Takes a permit and a signature from the budget, then signs on a blocking thread;
    /// with the generation of the pair that signs.
    async fn start(&self, content: Vec<u8>, spend: Spend) -> Result<(Signature, u64), Refused> {
        // Permit first: the signer is cloned only to move it to a blocking thread, so a
        // reload never leaves its last reference, and a device close, on a runtime thread.
        let Ok(Ok(permit)) =
            tokio::time::timeout(WAIT, Arc::clone(&self.permits).acquire_owned()).await
        else {
            self.log_busy();
            return Err(Refused::Busy);
        };
        let now = now();
        let started = {
            let mut state = self.state();
            state.ready(now).map(|signer| {
                // Under the lock that readied it, so a refused clone drops while the state
                // still holds the signer: not `spend`, which takes the lock again.
                let taken = (state.budget)
                    .take(Instant::now(), spend)
                    .map(|took| (signer, took));
                (state.generation, state.budget.limits(), taken)
            })
        };
        let (generation, limits, taken) = started.map_err(refuse)?;
        let signer = (limits.log(taken)).map_err(|wait| Refused::Limited(secs_up(wait)))?;
        #[cfg(test)]
        let fault = Arc::clone(&self.fault);
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            {
                let delay = lock(&fault).delay;
                std::thread::sleep(delay);
                let mut fault = lock(&fault);
                fault.signed += 1;
                if fault.fail {
                    return Err(SignError::Device("test fault".into()));
                }
            }
            signer.valid_at(now)?.sign(&content)
        });
        Ok((task, generation))
    }

    /// The result of `start`'s signature; a refused key locks signing out.
    fn finish(
        &self,
        joined: Result<Result<Vec<u8>, SignError>, tokio::task::JoinError>,
        generation: u64,
    ) -> Result<Vec<u8>, Refused> {
        match joined? {
            Ok(profile) => Ok(profile),
            Err(e) => {
                if e.locks_out() && self.state().lock_out(generation) {
                    tracing::error!(error = %e, "signing key refused; not used until a [sign] file changes");
                }
                Err(e.into())
            }
        }
    }

    /// Reloads when a `[sign]` file changed or a failure is due a retry; a bad pair keeps the old.
    pub(super) async fn reload_within(self: &Arc<Self>, deadline: Duration) -> Reload {
        let mut task = {
            let mut stuck = lock(&self.stuck);
            if stuck.as_ref().is_some_and(|t| !t.is_finished()) {
                return Reload::Skipped;
            }
            *stuck = None;
            let this = Arc::clone(self);
            tokio::task::spawn_blocking(move || this.reload())
        };
        match tokio::time::timeout(deadline, &mut task).await {
            Ok(Ok(())) => Reload::Done,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "signing reload task");
                Reload::Done
            }
            Err(_) => {
                tracing::error!(
                    "signing reload still running after {} s; skipping reloads until it ends",
                    deadline.as_secs()
                );
                *lock(&self.stuck) = Some(task);
                Reload::TimedOut
            }
        }
    }

    /// Blocking: the files are read without the lock held.
    fn reload(&self) {
        #[cfg(test)]
        std::thread::sleep(lock(&self.fault).reload_delay);
        let stamp = self.files.stamp();
        let now = now();
        let (spend, serving, limits) = {
            let state = self.state();
            if !state.wants_load(&stamp, Instant::now()) {
                return;
            }
            let spend = if state.stamp != stamp || state.renewal {
                Spend::Renewal
            } else {
                Spend::Request
            };
            (spend, state.signer.is_some(), state.budget.limits())
        };
        // A device's test signature counts. A renewal's may go past the limits, so a spent
        // budget cannot hold it off.
        let budget = || self.spend(spend).map_err(SignError::Budget);
        // An expired pair never replaces a serving one; with none, it loads as at startup
        // and profiles go out unsigned, not 503.
        match Signer::read(&self.files, serving.then_some(now), budget) {
            Ok(signer) => self.install(signer, Some(stamp), "signing certificate loaded"),
            Err(e) => {
                let new = {
                    let mut state = self.state();
                    let new = state.failed(stamp, Attempt::of(&e), Instant::now());
                    // A retry with no budget left is due when it may go again.
                    if let SignError::Budget(wait) = e {
                        state.retry_at = Some(Instant::now() + wait);
                    }
                    new
                };
                if new && matches!(e, SignError::Budget(_)) {
                    tracing::info!(
                        max_per_hour = limits.per_hour,
                        max_per_day = limits.per_day,
                        "signing reload waits for the signature budget"
                    );
                } else if new {
                    tracing::error!(error = %e, "signing reload failed; keeping the old pair");
                }
            }
        }
    }

    fn spend(&self, spend: Spend) -> Result<(), Duration> {
        let (limits, taken) = {
            let mut state = self.state();
            (
                state.budget.limits(),
                state.budget.take(Instant::now(), spend),
            )
        };
        limits.log(taken.map(|took| ((), took)))
    }

    /// Swaps in a loaded pair; `None` keeps the stamp it was read under. The old signer
    /// drops after the lock: a device may block on close.
    fn install(&self, signer: Signer, stamp: Option<Stamp>, msg: &str) {
        tracing::info!(signer = %signer, "{msg}");
        warn_lifetime(&signer);
        let old = {
            let mut state = self.state();
            let stamp = stamp.unwrap_or_else(|| state.stamp.clone());
            state.loaded(signer, stamp)
        };
        drop(old);
    }

    pub(crate) async fn watch(self: Arc<Self>) {
        let mut tick = tokio::time::interval(RELOAD_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut checked = Instant::now();
        loop {
            tick.tick().await;
            self.reload_within(RELOAD_TIMEOUT).await;
            // A pair that stays loaded for months still warns before it expires.
            if checked.elapsed() >= DAY {
                checked = Instant::now();
                // Under the lock, without a clone: a last reference must not drop here.
                if let Some(signer) = &self.state().signer {
                    warn_lifetime(signer);
                }
            }
        }
    }

    /// At most once a minute: requests past `WAIT` get 503 quietly otherwise, and permits
    /// held by signatures a device never answered come back only with a restart.
    fn log_busy(&self) {
        if due(&mut self.state().busy_logged, Instant::now(), RELOAD_EVERY) {
            tracing::warn!(
                permits = PERMITS,
                "signing permits all busy; Apple profiles get 503 (a device that never answers needs a restart)"
            );
        }
    }
}

impl fmt::Debug for Signing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signing")
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

fn warn_lifetime(signer: &Signer) {
    for w in signer.warnings(now()) {
        tracing::warn!("{w}");
    }
}
