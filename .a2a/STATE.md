# A2A STATE — Rolling Snapshot

## Goal

Maintain `temper`, a Linux VPS provisioning and administration TUI/CLI
binary, cleanly toward upcoming `0.6.x` / `1.0.0` milestones.

## Stack

- Rust TUI (`ratatui`, `crossterm`), static musl release builds.
- Python 3 + Pillow + `tmux` headless screenshot pipeline
  (`JetBrainsMono Nerd Font Mono`, `fonts-dejavu-core`, `fonts-symbola`).
- GitHub Actions CI (`ci.yml`, `screenshots.yml`, `release.yml`), `shellcheck`.

## Active Key Decisions

- Headless screenshots run at `150x40` with `set -g status off`, two-pass
  rendering (backgrounds then glyphs), dynamic `cw` from
  `JetBrainsMonoNerdFontMono`, `BORDER`-colored leaders with semantic multi-span
  colors, and `FORBIDDEN` CI identity scrubbing.
- Preserve realistic non-default state indicators in `Setup` (`●1` dirty
  markers, checkboxes) to showcase real TUI states.
- `ci.yml` gates both `python3 -B -m unittest scripts/screenshots/test_render_shots.py`
  and `shellcheck -s bash scripts/screenshots/capture.sh scripts/screenshots/generate.sh`.
- Ignore `__pycache__/` and `*.pyc` in `.gitignore`; use
  `git pull --ff-only origin main` to sync CI-pushed screenshots locally.
- Keep `src/tui/` background spawns routed through `app::spawn_bg` /
  `App::start_runner` and avoid direct `Command::new` in `src/tui/views/`
  outside `system.rs`.
- Single global target user (`TEMPER_TARGET_USER`, legacy `TEMPER_ADMIN_USER`
  alias): removed `TEMPER_SSH_KEY_TARGET_USER`.
- Podman installs `podman`, then the official `docker-compose-plugin` from
  Docker's official repository, then `podman-docker`; removed the GitHub
  Compose binary path and `TEMPER_COMPOSE_SOURCE` / `TEMPER_COMPOSE_VERSION`.
- Packages `Repos` is full CRUD (`t`/`Space` toggle, `v` raw view, `a` add,
  `x` remove with protected system-repo guard, `/` filter, `o`/`O` sort).

## Files in Play

`src/config.rs`, `src/modules/{containers,packages,security,ssh}.rs`,
`src/{fail2ban,packages,uninstall}.rs`, `src/sys/http.rs`,
`src/tui/{meta,widgets}.rs`, `docs/configuration.md`, `AGENTS.md`, `README.md`,
`.a2a/STATE.md`, `scripts/screenshots/{capture.sh,generate.sh,ansi.py,render.py,render_shots.py,test_render_shots.py}`,
`.github/workflows/{ci.yml,release.yml,screenshots.yml}`, `Cargo.toml`.

## Current Baseline & Last 3-5 Changes

- `Cargo.toml` version: `0.6.0-pre.27`.
- Live `HEAD`: `main`; working tree clean.
- Latest tag: `v0.6.0-pre.27`.
- Last 5 commits (`git log -n 5 --oneline`, verbatim):
  - `🔖 chore(release): bump version to 0.6.0-pre.27`
  - `2ccfff0 ⚡ feat(tui,modules): fast scoped probes, bash-completion, Setup parity, and live-state sync`
  - `c603d13 🔖 chore(release): bump version to 0.6.0-pre.26`
  - `9ad24c3 ✨ feat(tui,manifest): separate module queue from persisted applied/failed state and add failure retry UX`
  - `a1ed120 📸 docs(screenshots): refresh for v0.6.0-pre.25 [skip ci]`
- New baseline highlights:
  - Scoped concurrent network/dashboard probes with cached tabs (no full-snapshot refetch on every tab).
  - `bash-completion` package deployed plus `temper` CLI bash completion script.
  - Setup parity for DNS, Firewall policy + ping, and SELinux/AppArmor MAC controls.
  - Setup and live-menu baseline synchronization keeps applied settings and live state in sync.

## Open Issues

- None.

## Next Steps

- Begin a `v1.0.0` readiness audit
  (major gate requires explicit PO approval before promoting to stable `1.0`).
