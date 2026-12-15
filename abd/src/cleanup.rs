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

//! Errors from independent cleanup steps. A permanent error anywhere in
//! a step takes precedence over a temporary one, even in the other family.

use std::io::{Error, ErrorKind};

use anyhow::Result;

// The tens digit tells stop.sh whether and why to retry.
const FAILED: i32 = 70;
const MISSING: i32 = 80;
const BUSY: i32 = 90;

fn reason(error: &anyhow::Error) -> i32 {
    match error.downcast_ref::<Error>().map(Error::kind) {
        Some(ErrorKind::NotFound) => MISSING,
        Some(ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::ResourceBusy) => BUSY,
        _ => FAILED,
    }
}

/// Callers run every operation before passing its result here.
pub(crate) fn finish<const N: usize>(steps: [Result<()>; N]) -> Result<()> {
    let errors = steps.into_iter().filter_map(Result::err);
    match errors.reduce(|first, next| {
        if reason(&first) != FAILED && reason(&next) == FAILED {
            next.context(format!("also failed: {first:#}"))
        } else {
            first.context(format!("also failed: {next:#}"))
        }
    }) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// The units digit identifies DNS withdrawal, TCP cleanup or DNS cleanup.
/// Keep the tool output out of the service log.
pub(crate) fn report(steps: [Result<()>; 3]) -> i32 {
    let mut status = 0;
    for (stage, result) in [0, 1, 2].into_iter().zip(steps) {
        if let Err(error) = result {
            eprintln!("unhook: {error:#}");
            if status == 0 || (status >= MISSING && reason(&error) == FAILED) {
                status = reason(&error) + stage;
            }
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;

    #[test]
    fn cleanup_reports_the_stage_and_retries_only_temporary_failures() {
        let missing =
            || Err(Error::from(ErrorKind::NotFound)).context("reading policy routing rules");
        let busy = || Err(Error::from(ErrorKind::WouldBlock).into());
        let denied = || Err(Error::from(ErrorKind::PermissionDenied).into());
        assert_eq!(report([Ok(()), Ok(()), Ok(())]), 0);
        assert_eq!(report([Ok(()), missing(), Ok(())]), 81);
        assert_eq!(report([busy(), Ok(()), Ok(())]), 90);
        assert_eq!(report([Ok(()), Ok(()), busy()]), 92);
        assert_eq!(report([denied(), busy(), Ok(())]), 70);
        assert_eq!(report([Ok(()), denied(), Ok(())]), 71);
        assert_eq!(report([Ok(()), missing(), denied()]), 72);
        assert_eq!(report([Ok(()), finish([busy(), denied()]), Ok(())]), 71);
        assert_eq!(report([Ok(()), finish([denied(), missing()]), Ok(())]), 71);
    }
}
