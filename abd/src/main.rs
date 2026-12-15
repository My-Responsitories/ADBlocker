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

//! The filtering daemon and the commands that go with it.
//!
//!   abd run                    filter the traffic of the chosen apps
//!   abd trust remove           stop every app trusting the authority
//!   abd trust mount <pid> <uid> [start_ticks]   run by the daemon: see trust.rs
//!   abd trust unmount <pid> <uid> [start_ticks] likewise
//!   abd unhook                 remove the packet filter and routing rules
//!   abd module-stop            stop the supervisor and the daemon
//!   abd reload                 have the daemon read its lists and apps again
//!
//! and the commands of `cli.rs` (`cli::USAGE`): what the app, the module's
//! scripts and the user run.
//!
//! The data is in /data/adb/adblocker, or in $ABD_DATA. Rules of your own go
//! in `rules/*.txt` there, in the syntax of the lists.

mod abx;
mod android;
mod capture;
mod cleanup;
mod cli;
mod daemon;
mod dns;
mod handoff;
mod lifecycle;
mod mounts;
mod paths;
mod processes;
mod properties;

mod rules;
mod sockdiag;
mod system_roots;
mod system_tools;
#[cfg(test)]
mod test_forks;
mod trust;
mod watch;
mod xtbpf;

use std::path::Path;

use abd_engine::malformed::Malformed;
use anyhow::{Context as _, Result, bail};

use paths::Paths;

/// What `abd trust remove` exits with when the copy of the certificate
/// store had to be left on disk (see `trust::remove`).
const EXIT_STORE_KEPT: i32 = 3;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Whoever starts us, and with whatever umask: nothing written here is
    // for anyone but root. The directory holds the authority's key and
    // what the apps talk to.
    // SAFETY: sets the file mode mask of this process; cannot fail.
    #[allow(unsafe_code, reason = "umask")]
    unsafe {
        libc::umask(0o077);
    }
    // Network cleanup must work even if the data directory is inaccessible.
    if args == ["unhook"] {
        std::process::exit(cleanup::report(unhook_steps()));
    }
    // Use only the system's locale and time zone settings for regional
    // defaults. No permission, network lookup, logging or storage of
    // these settings or the regions they indicate is needed.
    abd_engine::catalog::set_device_locale(
        properties::locale().as_deref(),
        properties::time_zone().as_deref().unwrap_or_default(),
    );
    // So must leaving the user's store as Android has it, which every app
    // reads: first at each start, and last on uninstall, after which
    // nothing of ours runs. Filtering goes on whatever becomes of it.
    if (args == ["run"] || args == ["trust", "remove"])
        && let Err(error) = trust::repair_user_store()
    {
        eprintln!("trust: the user's store: {error:#}");
    }
    let data = std::env::var("ABD_DATA").unwrap_or_else(|_| paths::DATA.to_owned());
    let paths = Paths::new(Path::new(&data));
    // Stopping only needs the pid files. It must still work when the
    // directory cannot be created or its permissions cannot be changed.
    if args == ["module-stop"] {
        return module_stop(&paths);
    }
    make_private_data_dir(&data)?;

    let done = dispatch_command(paths, &args);
    if let Err(e) = &done
        && let Some(malformed) = e.downcast_ref::<Malformed>()
    {
        eprintln!("abd: {malformed}\n\n{}", cli::USAGE);
        std::process::exit(2);
    }
    done
}

fn dispatch_command(paths: Paths, args: &[&str]) -> Result<()> {
    match args {
        ["run"] => {
            if std::env::var_os("ABD_EXPECT_PID").is_some() {
                lifecycle::await_pid(&paths)?;
            }
            let bpf = init_xtbpf();
            abd_engine::runtime::build()?.block_on(daemon::run(paths, bpf))
        }
        // Before any thread is started: see trust.rs.
        ["trust", "mount", rest @ ..] if matches!(rest.len(), 2 | 3) => {
            let (pid, uid, start) = parse_trust_target(rest)?;
            match trust::mount_in(&paths, pid, uid, start)? {
                trust::Mounting::Mounted => Ok(()),
                trust::Mounting::Had => std::process::exit(trust::EXIT_HAD),
                trust::Mounting::Gone => std::process::exit(trust::EXIT_GONE),
            }
        }
        // As above: before any thread is started.
        ["trust", "unmount", rest @ ..] if matches!(rest.len(), 2 | 3) => {
            let (pid, uid, start) = parse_trust_target(rest)?;
            match trust::unmount_from(&paths, pid, uid, start)? {
                trust::Unmounted::Absent => Ok(()),
                trust::Unmounted::Gone => std::process::exit(trust::EXIT_GONE),
                trust::Unmounted::StillMounted => {
                    bail!("the stores are still mounted in process {pid}")
                }
            }
        }
        ["trust", "remove"] => {
            // What the uninstaller goes by: the data may all be removed
            // only if the copy of the store is mounted nowhere any more.
            let keep = std::env::var_os("ABD_KEEP_TRUST_STORES").is_some();
            if !trust::remove(&paths, keep)? {
                std::process::exit(EXIT_STORE_KEPT);
            }
            Ok(())
        }
        ["reload"] => {
            lifecycle::reload(&paths);
            Ok(())
        }
        _ => cli::run(&paths, args),
    }
}

fn parse_trust_target(args: &[&str]) -> Result<(i32, u32, Option<u64>)> {
    let pid: i32 = args[0]
        .parse()
        .map_err(|_| Malformed(format!("invalid pid: {}", args[0])))?;
    let uid: u32 = args[1]
        .parse()
        .map_err(|_| Malformed(format!("invalid uid: {}", args[1])))?;
    let start = args
        .get(2)
        .map(|s| {
            s.parse()
                .map_err(|_| Malformed(format!("invalid start_ticks: {s}")))
        })
        .transpose()?;
    Ok((pid, uid, start))
}

fn module_stop(paths: &Paths) -> Result<()> {
    let mut report = String::new();
    let result = lifecycle::stop(paths, &mut report);
    if result.is_err() && std::env::var("ABD_STOP_REPORT").as_deref() == Ok("1") {
        use std::io::Write as _;
        // stop.sh captures only this summary. A closed pipe must not replace
        // the original failure, which the CLI reports on stderr.
        let _ = writeln!(std::io::stdout().lock(), "{report}");
    }
    result
}

fn init_xtbpf() -> Option<xtbpf::XtBpf> {
    if xtbpf::has_pins()
        && let Err(error) = unhook()
    {
        eprintln!("rules: could not clear stale xt_bpf pins ({error:#}); using owner rules");
        return None;
    }
    if xtbpf::has_pins() {
        return None;
    }
    match xtbpf::open() {
        Ok(bpf) => {
            eprintln!("rules: using xt_bpf UID map");
            Some(bpf)
        }
        Err(error) => {
            eprintln!("rules: xt_bpf unavailable ({error:#}); using owner rules");
            None
        }
    }
}

/// Removes the rules of both captures from any state, with no daemon
/// running. The lookup rules need no lock and go first, with the TCP
/// routes, before anything waits for the packet filter's.
fn unhook_steps() -> [Result<()>; 3] {
    let steps = [dns::withdraw(), rules::unhook(), dns::clear()];
    if steps[1].is_ok() && steps[2].is_ok() {
        xtbpf::remove_pins();
    }
    steps
}

fn unhook() -> Result<()> {
    cleanup::finish(unhook_steps())
}

fn make_private_data_dir(data: &str) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data)
        .with_context(|| format!("create {data}"))?;
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}
