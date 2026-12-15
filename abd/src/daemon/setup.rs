// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use abd_engine::apps::PER_USER_RANGE;
use abd_engine::{ca, exclusions, filter, live, mitm, pins, relay, state, tls};
use anyhow::{Context as _, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, watch as tokio_watch};
use tokio::task::JoinHandle;

use super::capture_rules::CaptureRules;
use crate::paths::Paths;
use crate::processes::cgroup::default_roots;
use crate::{capture, dns, mounts, rules, sockdiag, system_roots, trust, watch, xtbpf};

pub(super) struct Signals {
    pub(super) term: Signal,
    pub(super) int: Signal,
    pub(super) hup: Signal,
}

pub(super) struct Setup {
    pub(super) ctx: Arc<mitm::Ctx>,
    pub(super) mounts: Arc<mounts::Mounts>,
    pub(super) rules: CaptureRules,
    pub(super) accepting: JoinHandle<Result<()>>,
    pub(super) starts_watcher: JoinHandle<()>,
    pub(super) event: mpsc::UnboundedReceiver<mitm::Event>,
    pub(super) signals: Signals,
}

pub(super) fn open(paths: &Paths, bpf: Option<xtbpf::XtBpf>) -> Result<Setup> {
    state::started();
    let verbose = std::env::var_os("ABD_VERBOSE").is_some();
    // Made here, with the mode of everything else, rather than by whoever
    // first puts a file in them.
    for dir in [paths.lists(), paths.rules()] {
        std::fs::create_dir_all(dir)?;
    }
    // Before anything that takes time: the pid file is there already, and
    // a signal with nobody to take it would end us.
    let term = signal(SignalKind::terminate())?;
    let int = signal(SignalKind::interrupt())?;
    let hup = signal(SignalKind::hangup())?;
    let (events, event) = mpsc::unbounded_channel();
    if let Err(error) = abd_engine::backup::recover_pending(paths) {
        eprintln!("backup: pending restore recovery failed: {error:#}");
    }
    let (ctx, mounts) = context(paths, verbose, events)?;

    // Found out now, not by the first connection handed on.
    relay::kernel_splices();
    let (v4, v6, port) = capture::listeners()?;

    let rules = CaptureRules::new(
        rules::Rules::start(port, bpf.clone())?,
        dns::Dns::start(&ctx, bpf),
    );

    // Packet filter tools can wait for xtables. Keep accepting captures
    // while the serialized configuration task waits for them.
    let connection_ctx = ctx.clone();
    let connection_mounts = mounts.clone();
    let slots = Arc::new(Semaphore::new(ctx.services.limits.capacity()));
    let accepting = tokio::spawn(accept_connections(v4, v6, move |stream| {
        let ctx = connection_ctx.clone();
        let mounts = connection_mounts.clone();
        if !dispatch(&slots, stream, move |stream| {
            handle_connection(ctx, mounts, stream)
        }) {
            connection_ctx
                .services
                .stats
                .count(None, abd_engine::stats::Counter::Refused);
        }
    }));
    let starts_watcher = tokio::spawn(run_starts_watcher(
        default_roots(),
        mounts.subscribe_wanted(),
        mounts.clone(),
    ));
    Ok(Setup {
        ctx,
        mounts,
        rules,
        accepting,
        starts_watcher,
        event,
        signals: Signals { term, int, hup },
    })
}

fn dispatch<F>(
    slots: &Arc<Semaphore>,
    stream: TcpStream,
    handle: impl FnOnce(TcpStream) -> F + Send + 'static,
) -> bool
where
    F: Future<Output = ()> + Send,
{
    let Ok(slot) = slots.clone().try_acquire_owned() else {
        // Match mitm's reset for refused connections. If setting linger
        // fails, dropping the stream still closes it.
        let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
        return false;
    };
    tokio::spawn(async move {
        let _slot = slot;
        handle(stream).await;
    });
    true
}

async fn handle_connection(ctx: Arc<mitm::Ctx>, mounts: Arc<mounts::Mounts>, stream: TcpStream) {
    let origin = delivered(&stream);
    if let Some(origin) = &origin
        && origin.uid() < PER_USER_RANGE
        && origin.dst().port() != 80
    {
        // Observe TLS-port connections before MITM so mount commits know
        // whether a connection was already present. Plaintext port 80 does not
        // call `Hooks::trusted`; port-80 TLS is observed inside `Hooks::trusted`.
        mounts.observe_connection(origin.uid());
    }
    let verbose = ctx.hooks.verbose;
    if let Err(error) = mitm::handle(ctx, stream, origin).await
        && verbose
    {
        eprintln!("error   {error:#}");
    }
}

fn context(
    paths: &Paths,
    verbose: bool,
    events: mpsc::UnboundedSender<mitm::Event>,
) -> Result<(Arc<mitm::Ctx>, Arc<mounts::Mounts>)> {
    let records = mitm::Records::open(paths);
    // Asked while no daemon ran.
    if let Err(error) = pins::take_requests(&records.policy, &paths.forget()) {
        eprintln!("pins: pending removals could not be applied: {error}");
    }
    // The copies of the stores, for the apps' processes to be given.
    let authority = ca::Authority::open(&paths.ca())?;
    tokio::task::block_in_place(|| trust::prepare(paths))?;
    // A process given the mounts may try once more the hosts its app pins.
    let policy = records.policy.clone();
    let mounts =
        Arc::new(mounts::Mounts::new()?.telling(move |package| policy.process_started(package)));
    let tls = tls::Tls::new(authority, system_roots::read(paths)?);
    let lists = mitm::Lists::open(load_filters(paths, verbose)?, load_exclusions(paths));
    let ctx = Arc::new(mitm::Ctx::open(
        lists,
        tls,
        records,
        mitm::Hooks {
            dns_stream: None,
            verbose,
            dial: Box::new(|origin| {
                Box::pin(capture::connect_as(
                    origin.dst(),
                    origin.mark(),
                    origin.uid(),
                ))
            }),
            server_spoke: None,
            trusted: {
                let mounts = mounts.clone();
                Box::new(move |uid| {
                    let mounts = mounts.clone();
                    Box::pin(async move {
                        if uid < PER_USER_RANGE {
                            mounts.observe_connection(uid);
                            mounts.ensure(uid).await
                        } else {
                            // Managed apps are never mounted into. The engine
                            // checks that this profile has provisioned trust.
                            mitm::Trusting::Yes
                        }
                    })
                })
            },
        },
        mitm::InitialTrust::Available,
        mitm::Ipv6Health::new(events),
    ));
    let controller = ctx.clone();
    if let Err(e) = live::listen(
        &paths.watch(),
        ctx.services.live.clone(),
        Arc::new(move |command| controller.temporary(command)),
    ) {
        eprintln!("watch and temporary commands unavailable ({e})");
    }
    ctx.keep_written(paths);

    Ok((ctx, mounts))
}

async fn run_starts_watcher(
    roots: Vec<PathBuf>,
    mut wanted_rx: tokio_watch::Receiver<Arc<BTreeSet<u32>>>,
    mounts: Arc<mounts::Mounts>,
) {
    const RECOVERY_DELAYS: [Duration; 3] = [
        Duration::from_millis(200),
        Duration::from_secs(1),
        Duration::from_secs(5),
    ];
    let mut logged_unavailable = false;
    let mut recovery_step = 0usize;

    loop {
        match watch::Starts::watch(roots.clone()) {
            Ok(mut starts) => {
                logged_unavailable = false;
                recovery_step = 0;
                let wanted = wanted_rx.borrow_and_update().clone();
                starts.set(&wanted);
                mounts.set_watcher_healthy(starts.is_healthy());
                if !drive_starts(&mut starts, &mut wanted_rx, &mounts).await {
                    return;
                }
                mounts.set_watcher_healthy(false);
            }
            Err(_) => {
                mounts.set_watcher_healthy(false);
                if !logged_unavailable {
                    eprintln!(
                        "processes: not watched; an app is made to trust us at its first connection"
                    );
                    logged_unavailable = true;
                }
            }
        }

        if let Some(&delay) = RECOVERY_DELAYS.get(recovery_step) {
            recovery_step += 1;
            tokio::select! {
                changed = wanted_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep(delay) => {}
            }
        } else if wanted_rx.changed().await.is_err() {
            // No periodic timer while idle: retry only when selection changes.
            return;
        } else {
            recovery_step = 0;
        }
    }
}

/// Returns `true` if the watcher should attempt recovery, `false` on shutdown.
async fn drive_starts(
    starts: &mut watch::Starts,
    wanted_rx: &mut tokio_watch::Receiver<Arc<BTreeSet<u32>>>,
    mounts: &Arc<mounts::Mounts>,
) -> bool {
    loop {
        tokio::select! {
            changed = wanted_rx.changed() => {
                if changed.is_err() {
                    return false;
                }
                let wanted = wanted_rx.borrow_and_update().clone();
                starts.set(&wanted);
                mounts.set_watcher_healthy(starts.is_healthy());
            }
            event = starts.next_event() => match event {
                Ok(watch::WatchEvent::Started(start)) => {
                    mounts.set_watcher_healthy(starts.is_healthy());
                    mounts.notify_started(start.uid, start.pid);
                }
                Ok(watch::WatchEvent::Existing(uid)) => {
                    mounts.set_watcher_healthy(starts.is_healthy());
                    mounts.notify_existing(uid);
                }
                Ok(watch::WatchEvent::UidGone(uid)) => {
                    mounts.set_watcher_healthy(starts.is_healthy());
                    mounts.on_uid_gone(uid);
                }
                Ok(watch::WatchEvent::Overflow) => {
                    mounts.set_watcher_healthy(starts.is_healthy());
                    mounts.on_watcher_overflow().await;
                }
                Ok(watch::WatchEvent::HealthChanged(healthy)) => {
                    mounts.set_watcher_healthy(healthy);
                }
                Err(error) => {
                    eprintln!("processes: watch stopped: {error}");
                    return true;
                }
            }
        }
    }
}

pub(super) fn load_filters(paths: &Paths, verbose: bool) -> Result<filter::Filters> {
    let started = Instant::now();
    let dirs = [paths.lists(), paths.rules()];
    let dirs = [dirs[0].as_path(), dirs[1].as_path()];
    // The engine that names the rule that matched holds the text of every
    // rule: not the one that is kept.
    let f = if verbose {
        filter::Filters::load(&dirs, true)?
    } else {
        filter::Filters::load_cached(&dirs, &paths.cache())?
    };
    eprintln!(
        "lists: {} lines, {} of them whole-host rules, read in {:?}",
        f.rules,
        f.host_rules,
        started.elapsed()
    );
    if f.rules == 0 {
        eprintln!("lists: none yet; run `abd update`");
    }
    Ok(f)
}

fn load_exclusions(paths: &Paths) -> exclusions::Exclusions {
    let e = exclusions::Exclusions::load(&paths.exclusions());
    eprintln!("exclusions: {} hosts never decrypted", e.len());
    e
}

/// What a connection TPROXY delivered is: its local address is the server
/// the app was connecting to. None for one that came any other way.
fn delivered(app: &tokio::net::TcpStream) -> Option<mitm::Origin> {
    let dst = app.local_addr().ok()?;
    let uid = sockdiag::uid_of(app.peer_addr().ok()?, dst);
    capture::admitted(dst, capture::mark_of(app), uid)
}

pub(super) async fn accept_connections(
    v4: TcpListener,
    v6: TcpListener,
    dispatch: impl Fn(TcpStream),
) -> Result<()> {
    loop {
        let accepted = tokio::select! {
            result = v4.accept() => result,
            result = v6.accept() => result,
        };
        match accepted {
            Ok((stream, _)) => dispatch(stream),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK)
                ) =>
            {
                return Err(error).context("accepting captured connections");
            }
            // Out of descriptors, most likely: let some connections end.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    #[tokio::test]
    async fn a_connection_without_a_dispatch_slot_is_reset_before_spawning() {
        let slots = Arc::new(Semaphore::new(1));
        let held = slots.acquire().await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut app = TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        assert!(!dispatch(&slots, stream, |_| async {
            panic!("at capacity")
        }));
        let read = tokio::time::timeout(Duration::from_secs(1), app.read_u8())
            .await
            .unwrap();
        assert_eq!(
            read.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );

        drop(held);
        let _app = TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (send, recv) = tokio::sync::oneshot::channel();
        assert!(dispatch(&slots, stream, |_| async {
            send.send(()).unwrap()
        }));
        recv.await.unwrap();
        let _reused = slots.acquire().await.unwrap();
    }
}
