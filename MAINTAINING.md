# Maintaining this fork

This fork is a continuation hedge, not a scratch copy of upstream. `origin` is
`Astra123489/stambha`, `upstream` is `garvitsurana271/stambha`. Two branches of
work live here and they are kept apart on purpose.

## `main` — the daily driver

`main` is upstream plus this PC's own patches: the per-PE frame stack, the pack
preload, the scalar target features, the GPU work, and every hardware fix that
only matters on this machine. It is what gets built into `stela.efi` and
deployed to `D:\EFI\stela\`. It may carry code upstream has never seen, and it
is allowed to diverge.

Merge upstream into it on a `merge/upstream-YYYY-MM-DD` branch, check it
compiles, then fast-forward `main` and push.

## `pr/*` — everything offered upstream

**Every branch offered upstream is cut from `upstream/main` and contains
nothing from `main`.**

```sh
git fetch upstream
git checkout -b pr/<topic> upstream/main
```

Never `git checkout -b pr/<topic> main`, and never cherry-pick a `main`
commit that carries a fork-only change. A PR branch must be a patch upstream
can apply to its own tree and nothing else.

### Before pushing a `pr/*` branch

1. `git log --oneline upstream/main..HEAD` — every commit must be one this PR
   means to send. Nothing about frames, preload, the fork's build name, or
   this PC.
2. The branch compiles **standalone**: `cargo xtask boot build --release` on
   the branch itself, with no fork commits under it.
3. `cargo test` on every crate it touches, and `cargo clippy --locked
   --all-targets -- -D warnings` (CI runs it on `stela-cli`, which compiles the
   libraries but not every test — run it per crate too).
4. `cargo xtask boot run --image <the built image> --scenario system-kernel`
   passes. **Pass `--image`**: without it the run rebuilds the image without
   GPU features and overwrites the artefact being verified.
5. `cargo fmt --all --check`.
6. `git push -u origin pr/<topic>` — to the fork, never to upstream. The PR is
   opened from the fork's branch.

### One change per PR

Upstream's `CONTRIBUTING.md` asks for one change per PR: a feature and a bug
fix found while building it are two branches, two PRs. When a branch grew a
second change, split it:

```sh
git rebase --onto <before-the-other-change> <the-other-change> pr/<topic>
```

and cherry-pick the other change onto its own branch cut from `upstream/main`.

### What stays home

A fix belongs on `main` alone when it repairs code upstream does not have —
`BlockDevice::room_for`, the fork's `PIECE_BYTES`, the frame stack, the preload.
Check before writing the PR:

```sh
git grep -n '<the API the fix repairs>' upstream/main
```

No hit means the fix is ours and there is nothing to offer.

## This machine's build

`stela.efi` is built with `cargo xtask boot build --release` from PowerShell (Git
Bash's `link` shadows MSVC's) with LLVM's bin on `PATH`, and deployed to both
`D:\EFI\stela\stela.efi` and `D:\EFI\BOOT\BOOTX64.EFI`. Keep the previous image
as `C:\stambha\stela-backup-<name>.efi` before overwriting.

The boot log lives at `D:\EFI\stela\boot.log` and flushes every five seconds, so
a boot's result is readable without the guest finishing.
