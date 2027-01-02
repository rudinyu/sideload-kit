#!/bin/sh
# One-click install of sideload-kit (`slk`) on macOS or Linux.
#
#   curl -LsSf https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.sh | sh
#   sh install.sh                # from a checkout: installs that checkout
#
# Steps: 1. install uv if it is missing (Homebrew when present, else uv's own installer)
#        2. uv tool install sideload-kit in its own environment, and put `slk` on PATH
#        3. install the AI-agent guide into ~/.agents/skills (and ~/.claude/skills if that folder exists)
# Nothing here runs a sample. Environment: SLK_SOURCE=<git url or folder> picks what to install
# (default: this checkout when run from one, else the GitHub repository); SLK_NO_SKILL=1 skips step 3.
set -eu

REPO='git+https://github.com/rudinyu/sideload-kit'
say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# --- 1. uv -----------------------------------------------------------------------------------
if ! command -v uv >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
        say '== installing uv with Homebrew'
        brew install uv
    else
        say '== installing uv (https://astral.sh/uv)'
        command -v curl >/dev/null 2>&1 || die 'need curl to download uv; install curl or uv first'
        curl -LsSf https://astral.sh/uv/install.sh | sh
    fi
    # uv's installer puts the binary in ~/.local/bin; this shell does not have it on PATH yet
    PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"; export PATH
    command -v uv >/dev/null 2>&1 || die 'uv was installed but is not on PATH; open a new terminal and run this script again'
fi
say "== uv $(uv --version | awk '{print $2}')"

# --- 2. slk ----------------------------------------------------------------------------------
src="${SLK_SOURCE:-}"
if [ -z "$src" ]; then
    here=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)
    if [ -n "$here" ] && [ -f "$here/pyproject.toml" ] && grep -q '^name = "sideload-kit"' "$here/pyproject.toml"; then
        src="$here"               # run from a checkout: install that checkout
    else
        src="$REPO"
    fi
fi
say "== installing sideload-kit from $src"
uv tool install --force --python '>=3.11' "$src"
uv tool update-shell >/dev/null 2>&1 || true
bindir=$(uv tool dir --bin 2>/dev/null || printf '%s' "$HOME/.local/bin")
PATH="$bindir:$PATH"; export PATH
command -v slk >/dev/null 2>&1 || die "slk is installed in $bindir but not on PATH; open a new terminal"
say "== $(slk --version)"

# --- 3. agent skill --------------------------------------------------------------------------
if [ "${SLK_NO_SKILL:-0}" != 1 ]; then
    say '== installing the agent guide'
    slk skill --install --force
    if [ -d "$HOME/.claude/skills" ]; then slk skill --install "$HOME/.claude/skills" --force; fi
fi

say ''
say "Done. Try:  slk analyze suspicious.img"
say "If a new terminal cannot find slk, run:  uv tool update-shell   and open another terminal."
