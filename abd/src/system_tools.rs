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

//! System commands with a deadline. Use only Android's own executables.

use std::path::Path;
use std::process::Command;

const BIN: &str = "/system/bin";

// Android normally installs timeout as a link to Toybox. If only the
// link is missing, the same applet can still enforce the deadline.
fn timeout(bin: &Path) -> Command {
    let link = bin.join("timeout");
    if matches!(link.try_exists(), Ok(false)) {
        let mut command = Command::new(bin.join("toybox"));
        command.arg("timeout");
        command
    } else {
        Command::new(link)
    }
}

pub(crate) fn available(name: &str) -> bool {
    let bin = Path::new(BIN);
    match name {
        "timeout" => Path::new(timeout(bin).get_program()).is_file(),
        _ => bin.join(name).is_file(),
    }
}

pub(crate) fn command(tool: &str) -> Command {
    bounded(Path::new(BIN), tool)
}

fn bounded(bin: &Path, tool: &str) -> Command {
    let seconds = match tool {
        "ip" => "2",
        "cmd" => "5",
        _ => "8",
    };
    let mut command = timeout(bin);
    command.args(["-k", "1", seconds]).arg(bin.join(tool));
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_timeout_link_keeps_the_deadline_and_the_absolute_tool_path() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path();
        for (tool, seconds) in [
            ("ip", "2"),
            ("cmd", "5"),
            ("iptables", "8"),
            ("restorecon", "8"),
        ] {
            let command = bounded(bin, tool);
            assert_eq!(command.get_program(), bin.join("toybox"));
            assert!(command.get_args().eq([
                "timeout",
                "-k",
                "1",
                seconds,
                bin.join(tool).to_str().unwrap()
            ]));
        }
        std::fs::write(bin.join("timeout"), []).unwrap();
        let command = bounded(bin, "ip");
        assert_eq!(command.get_program(), bin.join("timeout"));
        assert!(
            command
                .get_args()
                .eq(["-k", "1", "2", bin.join("ip").to_str().unwrap()])
        );
    }
}
