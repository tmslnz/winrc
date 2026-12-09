# winrc.ps1

A single-file PowerShell profile/environment bootstrap script, dot-sourced into your
PowerShell profile. It tunes the terminal experience, writes idempotent `SHELLRC`
fenced config blocks for the tools you use, and can self-update from this repo.

## Quick start

Paste this into a PowerShell window (PowerShell 7 or Windows PowerShell 5.1, no admin
needed):

```powershell
$dir = Join-Path $env:LOCALAPPDATA 'winrc'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/tmslnz/winrc/main/winrc.ps1' -OutFile "$dir\winrc.ps1"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; . "$dir\winrc.ps1"
```

This puts the script at `%LOCALAPPDATA%\winrc\winrc.ps1`, next to winrc's own state
files. That is the Windows location for per-user, machine-local data: it needs no admin
rights, it never roams, and OneDrive does not sync it (unlike `Documents`, which
OneDrive often redirects). The self-updater then keeps the file current in place.

If you want to edit winrc or track it with git, clone the repo instead, e.g. to
`~\.winrc` alongside `~\.ssh` and `~\.gitconfig`, and run the last line from that
folder:

```powershell
git clone https://github.com/tmslnz/winrc.git "$HOME\.winrc"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; . "$HOME\.winrc\winrc.ps1"
```

The `Bypass` applies to that one PowerShell window only. A plain `. .\winrc.ps1`
fails on a fresh Windows install: the default `Restricted` policy blocks all scripts,
and `RemoteSigned` (what the Windows "Developer" settings toggle sets) blocks any
unsigned file a browser downloaded, because the browser tags it with the Mark of the
Web. On that first run winrc sets `RemoteSigned` for your user (unless group policy
controls it) and unblocks its own file, so the profile loads it normally in every new
shell.

The first run calls `Main`, which installs/updates your PowerShell profile (backing up
an existing one), applies PSReadLine tuning, and writes the fenced config sections
described below. Running it again is safe: every step is idempotent, and the config
sections are only re-applied when `winrc.ps1` changes
(see [When config sections are applied](#when-config-sections-are-applied)).

The profile points at wherever `winrc.ps1` was when you ran it. To move it later,
move the file and dot-source it once from the new path.

Once installed, your `$PROFILE` contains a `BEGIN_SHELLRC`/`END_SHELLRC` fenced block that
dot-sources `winrc.ps1` on every new terminal, so the functions below are available in
every session.

## Terminal experience

The `prompt` function is a colorful, informative prompt that shows:

- a **last-exit-code indicator** — green `✔` on success, red `✘ <code>` after a failed command,
- **user@host** and the current working directory (with `~` substitution and long-path collapsing),
- a **lazy git segment** — `(branch)` or `(branch *)` when the directory is a git work tree;
  results are cached per directory so it only spawns `git` when you change folders.

`Set-ConfigPowershell` configures PSReadLine:
reverse/forward history search on the arrow keys and Tab completion.

When `zoxide` is installed, the per-session zoxide hook wires `cd`/`cdi` straight into
zoxide: `cd` still behaves like `Set-Location` for real paths, but a keyword jumps to the
matching frecency-ranked directory.

When `mise` is installed, the per-session mise hook runs `mise activate pwsh`, so each
project's tools and `[env]` variables follow you as you move between directories. On
Windows PowerShell 5.1 mise updates at the next prompt rather than on `cd`; winrc sets
`MISE_PWSH_CHPWD_WARNING=0` to silence mise's startup warning about it, unless you have
already set that variable.

When `carapace` is installed (scoop package `carapace-bin`), Tab completes the flags and
subcommands of external programs too, with a description beside each entry: `wget <Tab>`
lists its options and `wget --rec<Tab>` completes `--recursive`. Tab switches to a menu
(`MenuComplete`) so those descriptions show. carapace loads on the first Tab press of a
session, which adds roughly 0.3 s to that one press and nothing to shell startup. Each
later Tab runs the carapace binary once. On Windows PowerShell 5.1, `wget` and `curl` are
aliases for `Invoke-WebRequest`, so Tab after them completes that cmdlet's parameters
instead.

## The `winrc` command

Every user-facing function is also reachable through one entry point, so you can find
commands with Tab instead of remembering function names:

```powershell
winrc                       # list the commands (same as `winrc help`)
winrc <Tab>                 # cycle through the commands
winrc update -CheckOnly     # same as Update-Winrc -CheckOnly
winrc update -<Tab>         # the command's own options complete too
winrc version
```

Each command maps to one function and accepts exactly that function's parameters;
`winrc help` shows the mapping. The functions remain callable directly. To expose a new
function, add a row to the table in `Get-WinrcCommands`.

## Self-update

`Update-Winrc` (or `winrc update`) pulls the latest `winrc.ps1` from GitHub and, when it differs, atomically
replaces the file on disk and reloads it into the current session — no shell restart.
The reload re-defines every winrc function (including `prompt`) globally, whether you call
`Update-Winrc` directly or from inside another function. Functions that the new version
no longer defines stay available until the shell exits.

```powershell
Update-Winrc                # update to latest (release preferred, raw fallback)
Update-Winrc -CheckOnly     # report whether an update is available, apply nothing
Update-Winrc -Force         # force re-download + reload even if unchanged
Update-Winrc -Source raw    # update straight from the branch file (skip release lookup)
```

Update sources (controlled by `$script:WinrcUpdateSource`, default `auto`):

- `auto` – try the **latest GitHub release** asset named `winrc.ps1`; if the repo has no
  release/asset, fall back to the **raw branch** file.
- `release` – release asset only.
- `raw` – raw branch file only (`https://raw.githubusercontent.com/tmslnz/winrc/main/winrc.ps1`).

A SHA-256 content hash decides whether an update is needed; the previous file is kept as
`winrc.ps1.bak`.

When `winrc.ps1` sits in a git checkout, the self-updater leaves it to git: the periodic
check is skipped, and `Update-Winrc` only warns and returns, so it never discards
uncommitted edits or local commits. Update a clone with `git pull`. `-CheckOnly` still
works there, and `-Force` overwrites the working copy on purpose.

### Periodic auto-check

When enabled (default), winrc checks for updates **automatically** on shell start, at most
once every few days, in a **background runspace** inside the shell's own process — so it never delays prompt startup and never
interrupts a running command. When an update is found it is staged to disk; the next new
shell loads it and prints a one-line notice. Shells that were already open keep the old
code until you open a new one.

Configuration (edit `winrc.ps1` near the top):

```powershell
$script:WinrcAutoCheck             = $true   # set $false to disable
$script:WinrcAutoCheckIntervalDays = 3       # minimum days between checks
```

The last-check timestamp and the one-shot "staged update" notice are stored under
`%LOCALAPPDATA%\winrc\`.

## SHELLRC fenced config sections

`Set-ConfigSection -Path <file> -String <block>` (with a `BEGIN_SHELLRC`/`END_SHELLRC`
fence) is the core helper. It is idempotent:

- creates the file (and parent dirs) if missing,
- **replaces** the existing fenced block in place if the markers are present,
- otherwise **prepends** the block (`-Append` to append instead),

and returns `$true` only when the file actually changed. Fence lines may start with `#`,
`;`, or `/` so the same mechanism works for `.npmrc`, `git config`, `~/.ssh/config`, etc.

Built-in config setters currently cover **npm**, **git** (config/ignore/attributes),
**ssh**, and the **PowerShell profile** itself. Add more by writing a small function that
calls `Set-ConfigSection`.

`Set-ConfigRhinoceros` is the exception: it adds Rhino's `System` directory to the
persistent user `PATH` (so `yak` and friends resolve by name) rather than writing a config
file.

`Set-ConfigSunshine` appends `nvenc_realtime_hags = disabled` to
`%ProgramFiles%\Sunshine\config\sunshine.conf` and restarts `SunshineService` when the
file changed. Both steps need an elevated shell; a non-elevated configure pass only warns
when the setting is missing. Run `winrc config-sunshine` elevated to apply it on demand.

> Note: the old `New-ConfigSection` / `Update-ConfigSection` are kept as thin aliases of
> `Set-ConfigSection` so previously dot-sourced callers still work.

## When config sections are applied

The config setters are the repository of each tool's parameters, but they are **not**
run on every shell — that would make profile loading slow. Instead, `Main` calls
`Invoke-WinrcConfigureIfNeeded`, which hashes `winrc.ps1` (content plus its path) and
runs `Invoke-WinrcConfigure` only when the hash differs from the one stored in
`%LOCALAPPDATA%\winrc\winrc.state.json`. So the sections are re-applied exactly once
whenever `winrc.ps1` changes:

- `Update-Winrc` (interactive or the background updater),
- `git pull` in the dotfiles repo,
- or a manual edit of `winrc.ps1`.

Because the hash includes the script's path, moving or renaming the repo also triggers
a re-run, which re-points the profile loader at the new location.

Per-session-only work stays in `Main`: the PSReadLine tuning, the mise and zoxide hooks and the
carapace Tab handler are re-applied on every shell (they do not persist to disk).

To force a re-apply without editing the file:

```powershell
Invoke-WinrcConfigureIfNeeded -Force   # or Invoke-WinrcConfigure to run the setters
```

## Platform notes

- Fully supports **PowerShell 7+** and stays functional on **Windows PowerShell 5.1**
  (a lightweight `$PSStyle` shim is provided where the real one is unavailable).
- `Test-IsWindows` / `Test-IsLinux` / `Test-IsMacOS` are the modern guards used
  throughout for platform-specific steps.

## Roadmap

- [ ] Support configuring specific apps through ad-hoc functions on top of `Set-ConfigSection`.
- [ ] Allow gathering/exporting configurations through helper functions.