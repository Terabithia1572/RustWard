# Release checklist

For every 1.1.x release. A tag is created only when every line in sections
1 to 5 is ticked with evidence in `TEST-RESULTS-V1.1.md`. Existing tags are
never moved or deleted; nothing is force-pushed.

## 0. Which commit a release is

- The **release source commit** is the commit the files were built from. Its
  full SHA is embedded in the executables and written in `BUILD-INFO.txt`,
  together with the state of the source tree (`clean` is required).
- The tag `v<version>` is placed on that commit, never on a later one.
- Test results and checksums are recorded in a later, documents-only commit
  on the same branch. A commit cannot contain the checksum of files built
  from itself.
- If anything other than those evidence documents changes after the build,
  the files are rebuilt and every test on them is repeated.
- Files from a superseded build are kept apart under a folder named after
  their commit and are never called final.

## 1. Source

- [ ] Work is on a release branch created from the previous tag.
- [ ] Version is the same in `Cargo.toml` (workspace), the desktop
      `Cargo.toml`, `tauri.conf.json`, `package.json` and
      `Build-RustWard.ps1`.
- [ ] No secrets, machine names, user paths, device serial numbers or
      screenshots with personal data in the commits being published.
- [ ] `git status` is clean; the build is made from a commit, and that
      commit's SHA is in `BUILD-INFO.txt`.

## 2. Automated checks (Linux or Windows)

- [ ] `scripts/verify-all.sh` — every line PASS.
- [ ] `RUSTWARD_WINDOWS_TARGET_CHECK=1` — Windows-target lint, link and
      import scan PASS.
- [ ] `npm audit --omit=dev` — 0 vulnerabilities in shipped dependencies.

## 3. Native Windows build

- [ ] `BUILD-RUSTWARD.cmd` on Windows x64 completes with exit code 0.
- [ ] MSI, application EXE, portable ZIP and `SHA256SUMS.txt` exist under
      `dist\v<version>\`.
- [ ] `BUILD-INFO.txt` shows the release source commit, source tree
      `clean`, and no local folder path.
- [ ] Checksums re-computed on a second machine match.
- [ ] The portable ZIP contains `README-PORTABLE.txt`, `config\`, `docs\`
      and `service\`.

## 4. Windows VM validation (Windows 10 Pro, snapshot taken first)

Each policy-changing step needs the owner's explicit authorization.

- [ ] Clean install of the MSI; service starts; first-run account created.
- [ ] After install: Windows policy unchanged; automatic application off.
- [ ] Upgrade from the previous version keeps settings and audit trail;
      automatic application is off after upgrade.
- [ ] Inventory matches Device Manager for the test devices; keyboard,
      mouse and internal disks are not listed as USB storage.
- [ ] Kingston-only regression, administrator-guided: prepare → apply by
      hand → verify application → device refused by Windows → verify by hand
      on a test stick → roll back by hand → verify rollback → device works.
- [ ] Lifecycle shown at each step matches the step.
- [ ] With automatic application off, *Apply to Windows* is refused and
      Windows is unchanged.
- [ ] (Only if automatic application is to be offered) the same regression
      through automatic application, including rollback.
- [ ] Internal-disk safety: with a second virtual SATA disk whose model
      string matches a denied brand, the plan leaves the matching identifier
      out and says so.
- [ ] Uninstall removes program and service; data folder kept.

## 5. Documents

- [ ] `TEST-RESULTS-V1.1.md` updated: passed, failed, skipped, blocked.
- [ ] `KNOWN-LIMITATIONS.md` and `SECURITY-REVIEW-V1.1.md` reflect the build.
- [ ] `README.md` and `README_TR.md` status block updated.

## 6. Publish

- [ ] Push the release branch without force; compare local and remote SHA.
- [ ] Create the tag `v<version>` on the built commit; push the tag.
- [ ] GitHub Release with MSI, application EXE, portable ZIP,
      `SHA256SUMS.txt` and notes that state: unsigned, VM-validated only,
      unknown brands not blocked.
- [ ] Download the published files and verify the checksums.

## Not part of a 1.1.x release

- Class-wide default deny (needs its own VM programme).
- Code signing.
- Windows 11 certification.
