#!/bin/sh
# tmux against the e2e stack's ISOLATED server, safe from any shell — including one that itself
# runs inside tmux. TMUX_TMPDIR alone is not enough there: when $TMUX is set, tmux resolves the
# socket from it and silently ignores TMUX_TMPDIR, so a bare `tmux kill-server` meant for the
# stack kills the developer's personal server instead (2026-09-09 on ava: every session, and
# every agent inside them, gone). `-S` beats both variables, so the socket is named explicitly.
#
#   scripts/e2e-tmux.sh ls
#   scripts/e2e-tmux.sh kill-server      # tear down every stack session, nothing else
set -eu
ROOT=/tmp/tmx-e2e
exec tmux -S "$ROOT/tmux/tmux-$(id -u)/default" "$@"
