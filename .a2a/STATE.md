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
  `d` remove with protected system-repo guard, `/` filter, `o`/`O` sort).

## Files in Play

`src/config.rs`, `src/modules/{containers,packages,security,ssh}.rs`,
`src/{fail2ban,packages,uninstall}.rs`, `src/sys/http.rs`,
`src/tui/{meta,widgets}.rs`, `docs/configuration.md`, `AGENTS.md`, `README.md`,
`.a2a/STATE.md`, `scripts/screenshots/{capture.sh,generate.sh,ansi.py,render.py,render_shots.py,test_render_shots.py}`,
`.github/workflows/{ci.yml,release.yml,screenshots.yml}`, `Cargo.toml`.

## Current Baseline & Last 3-5 Changes

- `Cargo.toml` version: `0.6.0-pre.30`.
- Live `HEAD`: `main`; reviewed commit `c2bfda9` (hardened config, firewall,
  memory-management, package and storage safety guards).
- Latest tag: `v0.6.0-pre.30`.
- Last 5 commits (`git log -n 5 --oneline`, verbatim):
  - `c2bfda9 harden config, firewall, memory, packages, and storage safety guards`
  - `e1a4df3 ✨ feat(aliases): add transparent editable aliases modal and HTTPS ipp`
  - `3a375f1 🐛 fix(containers,packages): require native podman-docker, fix lsd config compatibility, and move lsd config into Packages picker`
  - `6c9777d 🔖 chore(release): bump version to 0.6.0-pre.29`
  - `4422be8 ✨ feat(tui): unify conflict-free global keybindings and align Packages modal hitmap`
- Baseline highlights (up to `c2bfda9`):
  - Hardened config, firewall, memory, packages and storage safety guards.
  - Editable aliases modal with transparent management and HTTPS `ip` probes.
  - Native `podman-docker` requirement and `lsd` configuration moved into the
    Packages picker for cross-distro compatibility.
  - Verified with the full `cargo test` suite (592 tests passing).

## Open Issues

- None.

## Next Steps

- Begin a `v1.0.0` readiness audit
  (major gate requires explicit PO approval before promoting to stable `1.0`).
