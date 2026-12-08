# Changelog

All notable changes to `awdit` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added
- `awdit --version` CLI flag reporting the package version.
- CLI and version-truth test suite (`tests/test_cli.py`) covering `append`,
  `verify` (clean, altered, truncated, missing-log exit code 2, and `--json`),
  `tail`, and `pyproject.toml` / `__version__` parity.
- `CHANGELOG.md` tracking release history.

### Changed
- Stabilized public API (`append`, `read`, `head`, `read_anchor`, `verify`,
  `Result`, `GENESIS`) and hash-chained record + anchor sidecar format for 1.0.0.

## [0.1.1] - 2026-11-26

### Added
- Constant-time anchor-backed head lookup (`_anchored_head`) in `awdit.log` so
  appending to a healthy log does not re-read the entire file, with automatic
  fallback to full-log reads whenever the anchor is missing, corrupt, stale, or
  the last record exceeds the tail window.
- Append-cost and anchor-fallback regression tests (`tests/test_append_cost.py`).

### Fixed
- Documentation constellation header overlap when canvas is hidden.

## [0.1.0] - 2026-11-24

### Added
- Initial public release of `awdit`: zero-dependency hash-chained append-only
  audit log with `.anchor` sidecar truncation detection (`ALTERED`, `REORDERED`,
  `TRUNCATED`), Python API, and `awdit` CLI (`append`, `verify`, `tail`, `doctor`).
