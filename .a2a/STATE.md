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

## Files in Play

`scripts/screenshots/{capture.sh,generate.sh,ansi.py,render.py,render_shots.py,test_render_shots.py}`,
`.github/workflows/{ci.yml,release.yml,screenshots.yml}`, `.gitignore`,
`docs/configuration.md`, `AGENTS.md`, `Cargo.toml`.

## Current Baseline & Last 3-5 Changes

- `Cargo.toml` version: `0.6.0-pre.24`.
- Live `HEAD`: `cfb67a1` (`main`, synced with `origin/main`, working tree clean).
- Latest tag: `v0.6.0-pre.24`.
- Last 5 commits (`git log -n 5 --oneline`, verbatim):
  - `cfb67a1 📸 docs(screenshots): refresh for manual [skip ci]`
  - `2b0b618 🎨 fix(screenshots): two-pass renderer, JetBrains Mono metrics and 150x40 capture`
  - `5acade9 📸 docs(screenshots): refresh for manual [skip ci]`
  - `aa38daf 🐛 fix(screenshots): fix CI telemetry sanitization and upgrade HiDPI renderer`
  - `1914e92 📝 chore(state): refresh .a2a/STATE.md rolling snapshot at 7ec7ed8`

## Open Issues

- `docs/configuration.md`: `Packages > Repos` still notes "read-only list"
  despite full CRUD (`toggle_repo`, `add_repo`, `remove_repo`) in
  `src/packages.rs`.
- `AGENTS.md`: section-count drift (states "eleven active cohesive multi-view
  sections" while listing 14).
- Optional: add the reusable automated TUI screenshot guidelines into
  `AGENTS.md`.

## Next Steps

- Start fresh Leader chat and run `a2a s`.
- Confirm whether to run a doc/polish pass (`docs/configuration.md` +
  `AGENTS.md` count and screenshot rules), cut `v0.6.0-pre.25`, or begin a
  `v1.0.0` readiness audit (major gate requires explicit PO approval before
  promoting to stable `1.0`).
