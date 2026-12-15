#!/system/bin/sh
#
# Copyright (C) 2026 Mercury Li
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3 as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

# service.sh sources this file. The installer and device checks also
# run it directly. In both cases the script and abd are installed together.
case "$0" in
*/*) MODDIR=${0%/*} ;;
*) MODDIR=. ;;
esac
if ! command -v abd_stop_log >/dev/null 2>&1; then
    abd_stop_log() { printf '%s\n' "$*" >&2 || :; }
fi

# cleanup::report identifies the stage even for a temporary failure.
report_cleanup() {
    case "$1" in
    70 | 80 | 90) step="withdrawing DNS rules" ;;
    71 | 81 | 91) step="removing TCP capture" ;;
    72 | 82 | 92) step="removing DNS capture" ;;
    *) step="cleanup" ;;
    esac
    case "$1" in
    80 | 81 | 82) step="$step, resource not found" ;;
    90 | 91 | 92) step="$step, resource busy or interrupted" ;;
    esac
    abd_stop_log "unhook failed (exit $1, $step)$2"
}

# Always withdraw the rules, even when a process could not be stopped.
# Retry only the cleanup, never the stop or the whole service script.
abd_stopped=0
abd_unhooked=0
"$MODDIR/bin/abd" module-stop || abd_stopped=$?
"$MODDIR/bin/abd" unhook || abd_unhooked=$?
case "$abd_unhooked" in
80 | 81 | 82 | 90 | 91 | 92)
    report_cleanup "$abd_unhooked" ", retrying once"
    if sleep 1; then
        abd_unhooked=0
        "$MODDIR/bin/abd" unhook || abd_unhooked=$?
    fi
    ;;
esac

# RootModuleRepository maps these service exit codes to user messages.
if [ "$abd_stopped" -ne 0 ]; then
    abd_stop_log "module-stop failed (exit $abd_stopped)"
fi
if [ "$abd_unhooked" -ne 0 ]; then
    report_cleanup "$abd_unhooked" ""
    [ "$abd_stopped" -eq 0 ] || exit 32
    exit 31
fi
[ "$abd_stopped" -eq 0 ] || exit 30
