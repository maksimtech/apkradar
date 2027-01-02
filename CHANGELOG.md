# Changelog

All notable changes to APKRadar are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses **CalVer, Apple style**: `YYYY.count[.fix]`, not SemVer.
`YYYY` is the generation, shared by the five Radar; the count belongs to each of
them and moves when its code moves; the third segment is for something urgent on
what has already shipped. The line above said `YYYY.MM.N` until 2026-09-29, which
no version in this file has ever matched — 40 is not a month, and
`tests/test_version_contract.py` has been enforcing the real form all along.

## [Unreleased]

### Security

- **`uv.lock` moves playwright from 1.66.0 to 1.66.1:** its driver has Node 26.15.1 instead of 26.15.0. The exception
  for CVE-2026-143945 stays: the scan reads the published image, which has the older version.

### Fixed

- **`audit --full` and `send` use less memory on large APKs:** about a third less at the peak on a 154 MiB app.
  The results are the same, and `audit` without `--full` uses as much as before.
- **`batch-excel` reads the package name from `Bundle Identifier`:** sheets with only that column came out empty.
  Thanks to @leofratu (#206).
- **`batch-excel` skips apps that are not for Android with their own reason,** read from a platform column and shown
  in the summary and in the report. Thanks to @DunDunDunbb (#208).
- **`batch-excel` also recognises iPhone, iPad, iOS/iPadOS, Mac, tvOS and Windows 11 as not Android,** and a row with a
  blank `Package Name` takes its `Bundle Identifier` instead of being left out.

## [2026.50.2] - 2026-12-30

### Security

- **mailradar 2026.49.1 or later is required, for GHSA-qv4j-hgc5-m844.** Upgrading apkradar left the old version in
  place. apkradar does not use the part with the flaw, but it also installs the `mailradar` command.

## [2026.50.1] - 2026-12-29

### Added

- **Opt-in tests against real apps, kept outside the repository.** `tests/test_realdata.py`
  reads the folder named by `APKRADAR_REALDATA`; each subfolder with an `expected.json` holds an
  app file and the results recorded for it earlier, from an independent run. The test checks the
  file's SHA-256, then audits it and compares package, version, score, grade, tracker packages,
  sensitive permissions and extra-EU entities in one record. Without the variable the tests are
  skipped, as in CI. Real app files and inventories are not committed: they are third-party
  binaries, and a list of installed apps says something about whoever installed them.

### Fixed

- **The README says that the Docker image cannot run the CookieRadar check of `--full`:** it has no browser, and the
  CookieRadar line reads `error`. The check works outside Docker, after `playwright install chromium`.
- **Renovate moves the Scout binary's commit and tag with docker/scout-action, in the same pull
  request.** The github-actions manager updates only the `uses: docker/scout-action@<sha> # vX.Y.Z`
  line; the commit and tag that `.github/scripts/fetch_scout_binary.sh` is called with, one step
  before it in `docker-scout.yml`, stayed at 1.29.0, and `tests/test_scout_binary.py` failed the
  Actions pull request (#184, 2026-12-10, 1.29.0 to 1.30.0). A regex manager in
  `.github/renovate.json` reads the call as the same dependency, from the same GitHub tags, and a
  rule puts it in the "GitHub Actions" group (`tests/test_renovate_config.py`), as in the other
  five Radar (maksimtech/mailradar#231, maksimtech/cookieradar#159, maksimtech/patchradar#178,
  maksimtech/exeradar#127, maksimtech/releaseradar#109).
- **The Docker image installs the versions in `uv.lock`, with their hashes.** The Dockerfile
  installed apkradar with `pip install`, which resolved the ranges in `pyproject.toml` on the day
  of the build: the image published for 2026.50 carries google-play-scraper 1.4.0, released on
  2026-12-07, while `uv.lock` held 1.2.7 under the 14-day rule, and the image was the one place
  where the rule did not hold. The build now runs `uv export --frozen --no-dev --no-emit-project`
  and installs that list with `pip install --require-hashes --only-binary :all:`; apkradar goes in
  after it with `--no-deps`, and `pip check` stops the build if the lock does not satisfy it. uv
  0.13.9 comes from its own image, pinned to its digest, as a bind mount: it is in no layer of the
  image, and Renovate moves it after the same 14 days. Built locally for amd64 and arm64, every
  one of the 62 dependencies in the image has the version `uv.lock` gives it, and the smoke test
  passes on both (`tests/test_docker_contract.py`).

### Security

- **On Windows, `observe-device` no longer runs an `adb` found in the current folder.** `adb` is taken only from the
  folders PATH names in full, and started by its full path; a path given in `--adb` is used as it is.
- **SQLite FTS5 CVE-2026-159452 is accepted: no apkradar command loads the library.** Debian has no fix in
  trixie. The entry names no scanner, so it covers both Docker Scout and Trivy. Review by 2027-03-31.
- **glibc CVE-2026-146838 is accepted: no locale in the image uses CP1255 or CP1258.** The flaw needs one of them
  to be selected; the image has only C, C.utf8 and POSIX. Debian has no fix in trixie. Review by 2027-03-31.
- **The 27 accepted findings due on 2026-12-31 were reviewed: 24 renewed and 3 deleted.** 20 were
  measured in the image, on amd64 and arm64, and 4 read again in the tests (`SECURITY-EXCEPTIONS.toml`).
- **`uv.lock` moves playwright from 1.63.0 to 1.66.0.** Its Node 26.15.0 has the fixes for the High CVEs of
  the 24.22.1, 24.22.3 and 24.24.0 security releases, which Node 24.21.0 lacks; pyee is no longer needed.
- **Node.js CVE-2026-143945 is accepted: Playwright's Node cannot start in the image**, on amd64 or arm64, because
  `libatomic.so.1` is missing. Playwright 1.66.1 has the fix (Node 26.15.1). Review by 2027-01-31.
- **Two SQLite FTS5 alerts of 2026-12-19 are accepted: apkradar never reaches FTS5.**
  CVE-2026-154739 and CVE-2026-154740 are heap overflows in SQLite's full-text search, and Debian
  has no fix in any suite. Unlike the base-image entries of 2026-12-17, the vulnerable library is
  installed, and androguard brings two packages that use it (IPython and SQLAlchemy), but apkradar
  never loads them: it uses only androguard's APK parser, and importing all of apkradar in the image
  loads no sqlite module. Trivy reports both; Docker Scout reported them on two other Radars that
  morning and stopped that evening, so only Trivy's are recorded. Review by 2027-03-31, with the
  other sqlite entries.
- **Four base-image alerts of 2026-12-17 are accepted: the code they are about is not in the
  image.** CVE-2026-151128 and CVE-2026-151129 are in Perl's Module::Load, which ships in
  `perl-modules-5.40`; the image has only `perl-base`. CVE-2026-91094 is in `dpkg-source`
  (`dpkg-dev`, `libdpkg-perl`), which unpacks source packages; the image has only `dpkg`.
  CVE-2026-119586 is in the SQLite shell (`sqlite3`); the image has only `libsqlite3-0`. Measured
  in the `latest` image, rebuilt from v2026.50 on 2026-12-17, on amd64 and arm64: none of those
  packages is installed and none of the vulnerable files exists. Debian has no fix for any of
  them in trixie. Review by 2027-06-30, and by 2027-02-28 for CVE-2026-91094.
- **shadow CVE-2026-150246 needed no entry.** Docker Scout reported it on 2026-12-17 against
  Debian's `shadow` 1:4.17.4-2+deb13u1; Debian fixed it in 1:4.17.5-0+deb13u1 (DSA-6714-1),
  and the `v2026.50` and `latest` images were rebuilt from scratch the same day by a dispatch of
  the image workflow, and carry it on both architectures.
- **CVE-2026-148636 is accepted: the Perl module it is about is not in the image.** Docker Scout
  reported it on 2026-12-10 against Debian's `perl` 5.40.1-6+deb13u1; the flaw is in
  CPAN::Meta::YAML, which ships in `perl-modules-5.40` and `libcpan-meta-yaml-perl`, and the image
  has only `perl-base`. Measured in the `latest` image on amd64 and arm64 on 2026-12-11: neither
  package is installed and no `CPAN/Meta/YAML.pm` exists. Debian lists it as open in trixie.
  Review by 2027-06-30, with the other perl entries.
- **glibc CVE-2026-84243 and CVE-2026-136270 needed no entry.** Docker Scout reported both on
  2026-12-09 against libc6 2.41-12+deb13u5; Debian fixed them in 2.41-12+deb13u6 (DSA-6693-1), and
  the `v2026.50` and `latest` images were rebuilt on 2026-12-11 by a dispatch of the image
  workflow, and carry it on both architectures.

- **The two glibc entries are deleted: the published image has Debian's fix.** CVE-2026-19499
  (`strfmon()`) and CVE-2026-5435 (the resolver printing functions) were accepted on 2026-11-21
  against glibc 2.41-12+deb13u4 in the image published for 2026.49, with review on 2026-12-08. The
  image published for 2026.50 carries libc6 2.41-12+deb13u5 on amd64 and arm64 (measured with
  `dpkg` in the pulled image), and Docker Scout closed both alerts at 2026-12-08T12:24:36Z.
- **The nine OpenSSL entries are deleted: the published image has DSA-6682-1.** CVE-2026-95691,
  CVE-2026-95692, CVE-2026-88823 and CVE-2026-107496 (advisory of 2026-11-10), CVE-2026-107493 and
  CVE-2026-124709 (2026-11-17), CVE-2026-84786, CVE-2026-121482 and CVE-2026-107494 (2026-11-24)
  were accepted against openssl 3.5.7-1~deb13u3 and 3.5.9-1~deb13u1, with review on 2026-12-15
  (#115). The image published for 2026.50 carries libssl3t64, openssl and openssl-provider-legacy
  3.5.10-1~deb13u1 on amd64 and arm64 (measured with `dpkg` in the pulled image). Docker Scout has
  read it three times since 2026-12-08T12:24:36Z with no finding, and closed its OpenSSL alerts;
  Trivy closed CVE-2026-124709 and CVE-2026-107494 at 2026-12-07T11:50:39Z and has not reported
  them since. The gate run on the alerts of 2026-12-08 is clean without them.
- **The zlib entry is deleted: Debian fixed it in trixie.** CVE-2026-85091 (`gz_write()` after a
  failed `write()`) was accepted on 2026-09-29 as open in every Debian suite, with review on
  2026-12-31. DSA-6613-1 (2026-11-07) fixed it in trixie at 1:1.3.dfsg+really1.3.1-1+deb13u1, which
  the image published for 2026.50 carries on amd64 and arm64 (measured with `dpkg` in the pulled
  image); Docker Scout closed its alert on 2026-11-09. The gate did not list the entry as unused
  because Docker Scout has no open alert at all, and an empty scanner is not read as a clean one.
  The perl and sqlite entries beside it stay: Debian still lists both as vulnerable in trixie
  (no-dsa), and Trivy still reports sqlite and CVE-2026-9538 in perl.

## [2026.50] - 2026-12-08

### Changed

- **The Pythons apkradar promises follow Python's own release cycle, read as data (#129).** The
  stable matrix, the `-dev` row, the classifiers and `requires-python` were typed by hand and checked
  only against each other: when a version went final or reached end of life, nothing turned red.
  - **The data:** `tools/python_release_cycle.json` is a copy of
    `https://peps.python.org/api/release-cycle.json` with the day it was read (2026-11-26).
    `python tools/python_cycle.py --refresh` renews it, and the tests never ask the network.
  - **The logic:** `expected_pythons(cycle, today)` takes the date as a parameter, and its tests use
    fixed dates.
  - **The check against the real date** (`tests/test_python_cycle.py`): an event is due 14 days after
    it happens, moved to the Monday after a Patch Tuesday week. After that, the matrix,
    `requires-python` and the `-dev` row must follow it. The failure names the event, the day it
    became due and what to change.
  - **The next two events:** 3.11's end of life (due 2027-10-18) and 3.16 final (due 2027-10-20).
  - **The image:** the Python it runs must still be supported. Which version it runs stays a
    decision, in `tests/test_docker_python.py`.
- **The CHANGELOG no longer reports a review that has not happened.** The Security entries gave
  the date an accepted finding is looked at again in the past tense, as if the review were done;
  it is the deadline, the same date as `review_by` in `SECURITY-EXCEPTIONS.toml`. 6 phrases (2 of them in released sections, which are corrected too: a CHANGELOG is read long after its release)
  now read "Review by DATE", or "due for review by DATE". `tests/test_changelog_dates.py` holds it:
  no review dated after today in `[Unreleased]` or after its release in a released section, and
  every "review by" in `[Unreleased]` equal to the `review_by` of the CVE it names. Wrapped
  phrases are found too, and `today` is a parameter (#131, #130).
- **Renovate's weekly batch can arrive at any hour of Thursday, not only before 6am.**
  On 2026-11-26 the batch arrived here at 00:27 (#139, #140) and merged once the required checks
  passed. It did not in releaseradar, exeradar, patchradar and mailradar: the Mend-hosted app runs
  a repository that has not merged a Renovate pull request yet once a day, at an hour it picks, and
  their run of the day fell outside the window. One that has, like this one, runs every four hours.
  A whole day holds a daily run whatever its hour, and the batch still lands the day before the
  Friday release. Written in cron (`* * * * 4`), which Renovate recommends over the words it used
  to parse (`tests/test_renovate_config.py`).
- **Every action's pin says which release it is, and a test holds every workflow to it.** apkradar
  pinned its actions to commits before the other Radars, but checked it only in the NIS2 evidence job
  and for scout-action. One pin was left commented with a branch: `pypa/gh-action-pypi-publish`, in
  the job that holds the PyPI token, said `# release/v1`. Its commit is v1.14.3, checked against the
  tag, and the comment now says so. `tests/test_actions_pinned.py`, mailradar's and now shared by the
  six Radars (alignment step 3), requires a full commit hash and a full `vX.Y.Z` on every `uses:`.

- **Python 3.15 is supported, and 3.16-dev is the row that may fail.** 3.15 has been final since
  2026-10-09. Every runtime dependency installs on it: all have a 3.15 wheel for Linux but mutf8
  (through androguard), whose C extension is optional and falls back to pure Python without a
  compiler. Of the dev tools only pyyaml builds from source.

- **Renovate replaces Dependabot's version updates.** One batch on Thursday, 14 days after a release,
  minor and patch merged on their own when the checks pass; security updates at once; lower bounds and
  the Python version stay a person's decision (`tests/test_renovate_config.py`).

- **uv enforces the 14-day rule, so no lock takes a release younger than that.** #81, titled
  pytest-asyncio 1.4.1.post1, locked 1.5.0, published seven days before: Renovate updates the lock with
  `uv lock --upgrade-package`, which takes the newest version the range allows. Renovate's own
  `renovate/artifacts` check failed, but it is not required and the auto-merge went ahead.
  `[tool.uv] exclude-newer = "14 days"` now applies the rule to every lock, and the lock is back on
  1.4.1.post1. mailradar and cookieradar are exempt in uv and in Renovate: they are ours and ship in
  the same release cycle (`tests/test_dependency_age.py`).

- **The benchmarks run on ubuntu-26.04, like every other job.** CodSpeed's job had stayed on 24.04
  since 2026-10-02, when CodSpeedHQ/action v5 failed on 26.04 with "Unsupported system"; CodSpeed's
  runner and action v5.5.0 (2026-10-14) added Ubuntu 26.04. `tests/test_runners.py` now holds every
  job to the same named image, never `ubuntu-latest`.
  Sources: [CodSpeed runner v5.5.0](https://github.com/CodSpeedHQ/runner/releases/tag/v5.5.0).

- **A Renovate pull request merges only when Renovate's own checks are green.** GitHub's auto-merge
  waits only for the required checks, and Renovate's statuses (`renovate/artifacts`,
  `renovate/stability-days`) are not required: that let #81 merge a lock Renovate had marked as failed.
  A new required check, "Renovate gate" (`.github/workflows/renovate-gate.yml`,
  `tools/renovate_gate.py`), reads them on the head commit of a Renovate pull request and fails when
  one is not green; any other pull request passes at once. `platformAutomerge: false` was the other
  way, and is not usable while the 3.16-dev row is red by choice (#83).

- **Actions are pinned to a commit and to their full version, so the 14-day wait works for them.**
  `helpers:pinGitHubActionDigests` pinned `@v4` as `@<sha> # v4`, and its updates carry no release
  timestamp: with Renovate's default `minimumReleaseAgeBehaviour: timestamp-required` they never pass
  the wait. The first Actions pull request (#111) stayed `renovate/stability-days: pending` on
  commits 14 to 125 days old, and the Renovate gate refused it. `helpers:pinGitHubActionDigestsToSemver`
  tracks full versions (`# v4.39.3`), which have dates; the pinning itself waits for nothing, since it
  changes no code that runs. Sources: Renovate's
  [`minimumReleaseAgeBehaviour`](https://docs.renovatebot.com/configuration-options/#minimumreleaseagebehaviour).

- **Every job has a time limit, so a hung job no longer holds a pull request for six hours.** No job
  but mutmut set `timeout-minutes`, and GitHub's default is 360 minutes; on a required check the pull
  request, and Renovate's auto-merge, waited that long. Each limit is about three times the job's
  longest run in its last 40 (ten minutes at least): 20 for the tests and SonarCloud, 25 for the
  benchmarks, 35 for the image. Two jobs wait on purpose and get more than their runs suggest, so
  they still say what they were waiting for: Security Posture 30, past the 20 minutes it waits for
  the scanners, and publishing 30, past the 15 minutes it waits for PyPI to show and install the
  new version; the test reads both waits from the workflows (`tests/test_job_timeouts.py`, #113).

- **Docker Scout no longer fails on GitHub's anonymous rate limit.** docker/scout-action downloads
  its ~190 MB binary from api.github.com without authentication, on the 60-an-hour budget of the
  runner's address, which GitHub-hosted runners share; when others have spent it the scan fails with
  "Unexpected HTTP response: 403" before looking at the image, and Security Posture after it is
  skipped. It happened in every Radar, five times on 2026-11-21 alone; a rerun passed each time.
  `.github/scripts/fetch_scout_binary.sh` now fetches the binary with the job's token first and puts
  it where the action uses a binary already in place, after checking that the release tag is the
  pinned commit and that the file has the SHA-256 GitHub publishes; a mismatch stops the job. Where
  the runner keeps actions is not documented, so if the place is not there the action downloads as
  before (`tests/test_scout_binary.py`). Sources:
  [docker/scout-action#116](https://github.com/docker/scout-action/issues/116).

- **Coverage is uploaded with OIDC, and the report file is named with an input the action reads.**
  The upload authenticated with a `CODECOV_TOKEN` secret, and Codecov files an upload under the project
  its token belongs to: three other Radars held exeradar's token, and their reports went there for at
  least a month. This one's was right, but nothing kept it so. The upload now uses OIDC
  (`use_oidc: true`, `id-token: write` on the test job): GitHub tells Codecov which repository the job
  runs in, and there is no secret left to mix up. The report was also given as `file:`, which
  codecov-action v7 does not read ("Unexpected input(s) 'file'" in every run, the upload working only
  because the action searched for coverage.xml itself); it is `files:` now
  (`tests/test_codecov_upload.py`). Same as maksimtech/mailradar#135 and the others.

- **MailRadar and CookieRadar 2026.49, and what MailRadar now asks the network (#88).**
  MailRadar's `analyze_domain` now looks up the domain's MX records and, for each MX, the TLSA
  record at `_25._tcp.<mx>` with the AD flag (DANE), through the system resolver. When every system
  resolver is on a private or local address and the domain shows no DMARC, SPF or DKIM, it also
  asks Cloudflare's public resolver, `1.1.1.1`, for the TXT records of the domain and of
  `_dmarc.<domain>`, to tell records that are really missing from an internal DNS view without them:
  the domain's name then reaches Cloudflare. `docs/nis2-compliance.md` declares both.
  `tests/test_nis2_evidence.py` read only host names in URLs, so the address passed it; it now
  reads a bare IP address as a host, and every DNS record type MailRadar asks for, from the
  installed library: the next one turns the document red. CookieRadar 2026.49 brings its own fixes
  to `--full` (consent banners inside iframes, more refusals and acceptances recognised, a bot
  challenge in any of the three visits an ERROR) and contacts no new host.

### Fixed

- **A nested Normattiva point no longer overwrites the point that holds it (#169).** Every
  `pointedList-rest-akn` at any depth in a paragraph was read as one of its points, so a list
  inside point `a)` whose first item is also `a)` was written over it: the cited `(1)(a)` would
  have carried the sub-point alone. Only the outermost lists are the paragraph's points now; a
  nested one stays in the text of its point. Latent: no recorded Normattiva page has nested lists.
- **An article fetched only to be cached no longer unverifies the cited ones (#167).** The GDPR
  articles in `ALSO_FETCH` (4, 5, 6, 7, 9, 13, 28, 46) were requested with the cited ones, and
  `parse_articles` raised for any article missing from the page: a page without art. 28, which no
  finding cites, made the act `unavailable` and took the hash of art. 46, on the page and intact,
  with it. Those articles are now optional: cached when the page has them, skipped when it does not.
  A cited article missing still makes the act unavailable.
- **A law page whose charset is no text encoding is a fetch error (#165).** httpx keeps any
  charset `codecs.lookup` knows, and `base64`, `hex`, `rot13` and `zlib` are codecs but no text
  encodings: decoding the body with one raised `LookupError`, which nothing caught. A 200 with
  `Content-Type: text/html; charset=base64` skipped the EUR-Lex fallback and the cache, and no
  provision was cited. It is now a `LawFetchError` that names the charset, and the fallback and the
  cache apply as for any other fetch error.
- **A bundle member named `CON`, `NUL`, `AUX`… is no longer extracted to the Windows device of that
  name (#147).** The extracted base APK keeps the member's own name when it is a plain file name,
  "so no path or device name out of the archive reaches open()", but the check let the device names
  through, and the base's name can come from the bundle's own `manifest.json`. On Windows 11 on
  2026-11-27 a base named `NUL` was written to the NUL device: 104 bytes in, 0 back, no file in the
  folder; `CON` would have written the APK to the console and then read the keyboard. A name whose
  stem is a device name (the stem, because Windows 10 reads `NUL.apk` the same way) now falls back
  to `base.apk`.
- **Google's ad network is named as Google (#155).** On the first `observe-device` run on a phone,
  on 2026-11-29, a children's app with AdMob contacted `pagead2.googlesyndication.com` and
  `tpc.googlesyndication.com`, which serves the ad creatives and was the largest flow of the capture
  (352,684 bytes), and both were under no vendor. The vendor table knew five of Google's domains. It now also knows
  `googlesyndication.com`, `googletagservices.com`, `googleusercontent.com` and the short links
  `goo.gl`, `goo.gle`, `g.co`. `appspot.com` stays out: it serves whoever deployed there. No score
  changes, because hosts never count toward it. The README example gains `goo.gle` under Google.
- **Normattiva's footnote references and omissis are not hashed as law text, and the law's own
  brackets are kept (#161).** Normattiva shows amended text as `((…))` in an `ins-akn` element, and
  uses the same element for `((57))`, a reference to a footnote, and `((...))`, where words were
  repealed. Every `((` and `))` was replaced by a space, so CdC 49(1)(g), cited by the audit, was
  hashed as "…del professionista; 57", and a `))` closing a nested reference ("lettera b))") was
  lost. The markers are now dropped and only Normattiva's brackets removed, on the page's tree.
  The hash of CdC 21 and 49 changes once, the law unchanged: each cached entry now records the
  version of the normalisation (`normalisation`, 2), and an entry from before is replaced without
  "the text … changed since the last audit". Its version date becomes the day it is fetched again.
- **A flow named by DNS takes the name its address had when it opened (#157).** A connection with
  no server name, which is QUIC mostly, was named by the last DNS answer of the whole capture for
  its address. Google answers many names with the same addresses. On 2026-11-29, a QUIC flow opened
  at 0.46 s to the address just answered for `googleads.g.doubleclick.net`. At 3.79 s
  `www.googletagservices.com` got the same addresses, and the report showed the ad request as that
  host. In a second capture, mostly QUIC, `googleads.g.doubleclick.net` was missing altogether. A
  flow now takes the last answer at or before it opened, or the first one after it when the address
  was resolved before the capture. Re-read this way, the captures of 2026-10-15 never contacted
  `www.googletagservices.com`: "five of eight hosts carried nowhere in the DEX", below, was four of
  seven.
- **A URL with the publisher's domain as `user:password` is not its privacy page (#159).**
  `https://example.com:x@attacker.net/privacy` corroborated example.com: the `:` after the domain
  passed for a port, and the host of that URL is attacker.net, with `example.com:x` as user name
  and password (RFC 3986 §3.2.1). The policy URL made the Play domain verified, and the letter's
  art. 32 statements with it. A policy URL now counts only when its host, read as a client reads
  it, is the domain or `www.` and the domain. A URL whose host cannot be read
  (`https://example.com:]`) no longer stops the search either: its error left `mentions_of`, and the
  policy page further on was never reached.
- **A ClientHello longer than one TCP segment keeps its server name (#163).** The name was read
  from each segment on its own. Cut inside the name, it came out as a prefix: `ads.stra` for
  `ads.straddle.example`, a host that does not exist, reported as contacted. Cut before the
  extension, there was no name, and the flow was named by DNS or by its address. The X25519MLKEM768
  key share makes 67 of the 172 ClientHellos in six real captures longer than 1,460 bytes.
  PCAPdroid's MTU near 10,000 hid it. Cut at the MSS of a 1,500-byte MTU, as tcpdump on an emulator
  writes them, 27 names were lost and 2 truncated. The client's segments are now put back in order
  by sequence number, at most 64 KiB of them, and the name is read only from the whole handshake
  message, over several TLS records if need be. A message cut short gives no name, never a prefix.
  The same 172, cut at MSS 1460, 1448, 1380 and 1240, all keep their names.
- **google-play-scraper 1.3.0 no longer switches TLS verification off, and the tests follow it.**
  Up to 1.2.7 its request module ran `ssl._create_default_https_context =
  ssl._create_unverified_context` on import, which `_import_play_scraper` undoes; 1.3.0 and 1.4.0,
  both released on 2026-12-07, dropped the line. Two tests took it for granted: the one that
  measures the import alone against a local TLS server, and the one holding the NIS2 paragraph.
  The CI installs without the lock, took 1.4.0 and turned both red on every Python, while the lock
  keeps 1.2.7 until 1.4.0 is 14 days old. The tests now read the installed version's source, expect
  the behaviour it implies, and check that the line went with 1.3.0; apkradar keeps verification
  on with either version, and the guard stays while `pyproject.toml` admits 1.2.7.
  `docs/nis2-compliance.md` says which versions do it.

### Security

- **One private reporting channel on GitHub, the same in every Radar (#153).** GitHub's private vulnerability reporting is open on this repository since 2026-11-28, next to
  <security@maksimtech.com> with its GPG key, and `SECURITY.md` links it
  (`https://github.com/maksimtech/apkradar/security/advisories/new`).
  Reports are acknowledged within 7 days, and a vulnerability is disclosed in coordination with the
  reporter, who is credited in the advisory and the CHANGELOG if they wish.
  `tests/test_security_policy.py`, the same in all six, holds the two channels, that line, and a
  report link that names this repository and no other.
- **A version from a tag or the dispatch form reaches a script as a string, and only if it is a
  release tag, in all six Radars (#151).**
  - 3affb4d fixed `docker.yml` here on 2026-10-07, and the fix stopped there. `publish.yml`'s verify
    still pasted the tag into Python code (`python3 -c "parts='${STRIPPED}'…"`), where a `'` ends
    the string and a git tag may hold one. `docker-build-check.yml` wrote the input out unchecked,
    and `docker.yml` decided the version after the Docker Hub login.
  - Every such step now refuses anything that is not a release tag before writing it anywhere, and
    the normalised version is computed after that, from an argument. `docker.yml` decides it before
    the login, reads `github.event_name` through `env:`, and prints a refused value with `%q`, so a
    newline in it adds no workflow command.
  - `tests/test_workflow_inputs.py`, the same in all six Radars, holds all of it. The test 3affb4d
    added looks only for `${{ }}`, and passed on the Python form.
- **The job PyPI trusts installs and runs nothing, as in the other four Radar so far.**
  `publish.yml`'s `build-and-publish` held `id-token: write` while it installed the newest `build`
  and `hatchling` of that minute, built in an isolated environment that fetched an unpinned
  hatchling again, signed with a GPG key from the repository secrets, and after the upload
  installed the release with all its runtime dependencies from PyPI. A package compromised like
  `agent-framework` on 2026-11-18, whose `.pth` file mints OIDC tokens at every Python start-up,
  could have published a release under this project's name from there (#135, #136). The workflow
  now has three jobs:
  - `build`, without the token: installs the build tools with `pip install --require-hashes` from
    `.github/requirements-build.txt` (compiled with `uv pip compile --universal` under the 14-day
    rule, kept by Renovate's pip-compile manager), builds with `--no-isolation`, and uploads `dist/`;
  - `publish`, the only job with `id-token: write`: downloads `dist/` and uploads it with
    `pypa/gh-action-pypi-publish`, with no checkout, no Python and no command of its own;
  - `verify`, without the token: the wait for the index and the install check, unchanged.

  `publish` and `verify` run on a `v*` tag only, so a dispatch from a branch is a dry run of the
  build. The GPG signature of the distributions is gone: PyPI drops it on upload ("silently
  ignored by the index", twine on releaseradar's v2026.8), the Sigstore attestation remains, and the
  private key no longer enters the job. `tests/test_publish_contract.py` holds the layout.
- **CVE-2026-107494 (OpenSSL, QUIC) is accepted until Debian ships a fix.** Trivy reports it since
  2026-11-23 against openssl 3.5.9-1~deb13u1 in the image. The fix for CVE-2026-84784 was
  incomplete, and a malicious QUIC peer can still exhaust the QUIC stack's memory with retransmitted
  NEW_CONNECTION_ID frames. OpenSSL's advisory of 2026-11-24 rates it Low and names 3.5.10 as the
  fix, released on 2026-12-01 and shipped by Debian in DSA-6682-1 on 2026-12-04 (see below).
  It is not reachable here, as checked in the image built from main on 2026-11-24 (`ldd` on every
  ELF file): the image's libssl is loaded only by Python's `_ssl`, apt and the `openssl` binary;
  Python's ssl exposes no QUIC; there is no curl and no QUIC or HTTP/3 library, and httpx has no
  HTTP/3. The entry has no `source`, since Docker Scout reads the same package. Review by 2026-12-15,
  with the other OpenSSL entries (#134).
- **The OpenSSL entries for CVE-2026-84786 (DANE) and CVE-2026-121482 (CRL distribution points) now
  state OpenSSL's advisory of 2026-11-24.** They said there was no advisory yet. `secadv/20261124.txt`
  rates both Low and names 3.5.10 as the fix, released on 2026-12-01 and shipped by Debian in
  DSA-6682-1 on 2026-12-04 (see below). The 84786 entry is wrapped again, since
  its lines had been joined into one.
- **CVE-2026-124709 (OpenSSL, QUIC) stays accepted now that Trivy reports it too.** Debian moved trixie
  to openssl 3.5.9-1~deb13u1, which a fresh build installs, and on 2026-11-21 Trivy reported the issue
  against it; the entry was written for Docker Scout alone and Security Posture failed. 3.5.9 does not
  fix it (it is fixed in 3.5.10), and it is still not reachable:
  Python's ssl exposes no QUIC. The entry now holds for any scanner. Review by 2026-12-15 with the
  other OpenSSL entries.

- **CVE-2026-84786 (OpenSSL, DANE) is accepted until Debian ships a fix.** Docker Scout started
  reporting it on 2026-11-20 against the base image's openssl 3.5.7-1~deb13u3, and Security Posture
  failed. A DANE-enabled TLS client may dereference a NULL pointer on unusual certificate and TLSA
  records; the fix is openssl/openssl#33634, in 3.5.10. It is not reachable here: Python's ssl exposes no DANE and apkradar reads no TLSA
  record. Review by 2026-12-15 with the other OpenSSL entries (#115, #116).

- **Two glibc issues Debian has already fixed are accepted for Docker Scout until this release is
  published.** On 2026-11-21 Docker Scout reported CVE-2026-19499 (`strfmon()`) and CVE-2026-5435 (the
  deprecated resolver printing functions) as high against glibc 2.41-12+deb13u4 in the image published
  for 2026.49. Debian fixed both for trixie in 2.41-12+deb13u5, which the image built from this source
  has (`apt-get upgrade`), and Trivy, which reads that image, does not report them. Neither is reached:
  nothing formats money, and nothing prints a DNS record. The entries are due for review by 2026-12-08 and
  are deleted once the new image is out (#121).

- **CVE-2026-121482 (OpenSSL, CRL distribution points) is accepted until Debian ships a fix.** Docker
  Scout reported it on 2026-11-21: a certificate with very many CRL distribution points, verified with
  CRL checking enabled, costs CPU time quadratic in their number (openssl/openssl#33546, fixed in
  3.5.10). It is not reachable here: Python's ssl enables no CRL checking and
  apkradar sets none. Review by 2026-12-15 with the other OpenSSL entries (#124).

- **The OpenSSL entries record Debian's fix (DSA-6682-1).** OpenSSL released 3.5.10 on 2026-12-01,
  and Debian shipped it to trixie-security on 2026-12-04 (3.5.10-1~deb13u1), fixing every OpenSSL
  issue accepted here. The nine entries still said Debian had no fixed package, and that the entry
  would fail the build as unused once it arrived; an entry whose alert is closed is listed as not
  reported any more, which does not fail. They now state the fix, that the image published for
  2026.49 (built on 2026-11-18, openssl 3.5.7-1~deb13u3) predates it, and that they hold only until
  the scanners have read this release's image; they are deleted once that holds. Review by
  2026-12-15, unchanged.

## [2026.49] - 2026-11-18

### Fixed

- **The DPO letter no longer clears the publisher when the checks did not run.** Section 4 said "Non
  sono state rilevate criticità nelle misure tecniche del publisher" whenever no issue had been found,
  including when MailRadar produced no score (domain not found, MailRadar missing) and the SSL check
  ended in an error or a timeout: `send --dry-run` on a domain DNS does not know printed it. The
  sentence now needs a MailRadar score and an SSL result (valid, or one of the issues the letter
  states); otherwise the letter names the check that produced no result and says the technical
  measures were not verified in full, which is not a finding of compliance.

- **`audit --full` cites GDPR art. 7 only for the publisher's own site.** Any domain analysed with a
  CookieRadar violation set the consent finding, SDK and deep-link domains included: an app whose
  publisher's site was clean was cited under art. 7 because doubleclick.net kept Google Analytics
  after rejection on its own website. Only the publisher's candidate domains count now, and the
  evidence line names the domain ("example.com: trackers still active after rejection
  (CookieRadar)"). The other domains are still analysed and shown.

- **Health Connect permissions are reported, and cited under art. 9.** `law_checker` has matched
  `android.permission.health.*` as data concerning health since 2026-09-30, but the scanner reported a
  permission as sensitive only if it was in `SENSITIVE_PERMISSIONS`, where none of them is: Fitbit's
  app declares about eighty (sexual activity, menstruation, medical records among them) and the
  report listed none, so that art. 9 branch could never be reached. Every
  `android.permission.health.READ_*` and `WRITE_*` is now a sensitive permission, described by its
  record ("Health Connect: sexual activity (read)"), listed in the report, the letter and `diff`, and
  cited under art. 9. In the score they are one group: all of them together cost what one sensitive
  permission costs (5 points), however many the app declares, and the arithmetic says so —
  `− 5 (Health Connect (80 permissions, counted once))`. Health Connect has a permission per kind of
  record, so at 5 points each Fitbit's eighty would have cost 400 points for one capability.

- **A policy link is a whole path segment.** The content check that corroborates the publisher's
  domain took `/privacy`, `/terms`, `/legal`, `/tos` and the rest as substrings of the URL, so
  `https://example.com/tostring.js`, `/legalese` or `?next=/privacy` counted as the app pointing at
  its policy page: one such string made the Play domain "verified", and the DPO letter then stated
  its art. 32 findings about that domain. The word must now be a segment of the path, on its own,
  followed by more words after `-` or `_` (`terms-of-service`, `privacy_policy`), or by an extension
  (`privacy.html`).

- **A bundle is audited on its base APK, and a split is never scored as the app.** The extractor took
  the first member of an XAPK or APKM not named `split_*` or `config.*`, so a dynamic-feature split
  named freely (`feature_ads.apk`) listed before the base was scanned instead: no code, no
  permissions, and 100/100 — GOOD for an app with Google Ads in its base. The base is now the one
  `manifest.json` names (`"id": "base"` under `split_apks`), then `<package>.apk` or `base.apk`; a
  base named there but missing from the archive is an error, not a guess. And any APK whose manifest
  declares `split="..."`, given in a bundle or on its own, ends the audit with an error rather than a
  score.

- **A corrupt law cache is an empty one.** A deeply nested `law_cache.json` made `json.loads` raise
  `RecursionError`, which is neither `OSError` nor `ValueError`, and the whole law check failed. It is
  now read as an empty cache, like any other unreadable file. Ported from MailRadar (#103), as are the
  other law fixes below.

- **A citation is "verified" only when the reference it cites is in the text downloaded now.** The
  check looked at the article: with article 5 of the GDPR parsed and point a) laid out as a paragraph
  instead of a label/text table, `5(1)(a)` was missing from the fresh text and fell back to the cache,
  old SHA-256 and date included, under "verified against Cellar"; with an empty cache the same label
  stood beside `SHA256: not available`. Every cited reference is now looked up in the text just
  parsed, and one that is missing makes the act a fetch failure: its citations come from the cache,
  labelled as such, or have no hash and say so.

- **A change in the law is reported even when the cache cannot be written.** The comparison with the
  previous text was made by the save, so with a read-only cache a law whose text changed was cited
  without the warning, and an unchanged wording was dated to the day of the audit. The merge is now
  `law_cache.merge`, made before the save and kept whether the save succeeds or not.

- **The audit says which source failed, and how.** A text from the cache or no text at all was always
  explained as "EUR-Lex unreachable", the act's publisher, even when Cellar had answered with a page
  that lacked the point cited. `ActStatus` now carries `tried` ("Cellar", "Normattiva", "Cellar and
  EUR-Lex") and `failure` ("unreachable", or "not_in_text"), with `reason` as the audit prints it:
  "GDPR: Cellar answered without the text cited, text from the cached copy", or "Cellar and EUR-Lex
  unreachable and nothing cached".

- **A failed download always reaches the EUR-Lex fallback and the cache.** Only `httpx.HTTPError` was
  turned into a fetch failure. A 303 to `http://xn--/DOC_1` makes httpx raise `idna.core.IDNAError`, a
  `ValueError`, which skipped the fallback and ended the whole law check even with the cache populated.
  `httpx.InvalidURL` and `ValueError` are now fetch failures too.

- **Redirects stay on the source's host.** Any `Location` was followed, so a text served by another
  host was labelled "verified against Cellar". Cellar may redirect only to publications.europa.eu,
  EUR-Lex only to eur-lex.europa.eu and Normattiva only to www.normattiva.it, on the default port; the
  http:// hop Cellar makes is still taken over HTTPS. Any other target ends the fetch before a request
  is sent to it, and the hosts in `docs/nis2-compliance.md` are now the only ones the law check can
  reach.

- **A page is read up to 32 MiB, and a fetch ends after 120 seconds.** The timeout bounded each read,
  not the whole: a server sending a byte every few seconds held the audit for as long as it liked, and
  nothing limited the size of the page. The body is now streamed, refused past `MAX_RESPONSE_BYTES`
  (32 MiB; the GDPR from Cellar is 823981 bytes) and abandoned past `FETCH_DEADLINE` (120 s, redirects
  included); either one is a fetch failure, so the fallbacks apply.

- **A missing article names the page it was missing from.** It always read "not found in the EUR-Lex
  page", for Normattiva and Cellar pages too. `LawFetchError` now carries `source` (the source tried,
  or "Cellar and EUR-Lex" when the fallback failed too) and `reached` (it answered, without the text).

- **Normattiva's "-bis" paragraphs can be cited.** Paragraph numbers were read as `\d+`, so paragraphs
  3-bis and 4-bis of art. 21 of the Consumer Code were part of the article's text and had no reference
  of their own. `21(3-bis)` and `21(4-bis)` now exist, as do -ter, -quater and the later Latin
  numbers (every one after quater ends in -ies), with their lettered points.

- **`observe-device` says when PCAPdroid asks to allow the stop, and what is left when nobody does.**
  PCAPdroid asks on the phone before it lets another app stop a capture, as it does before a start:
  seen on the moto g17 on 2026-11-17, every time. The run sent the stop request, waited 30 s in silence
  and ended with "PCAPdroid did not stop within 30 s: its capture would be cut short", leaving the
  capture and PCAPdroid's VPN running and the capture file on the phone without a word about either.
  The console now says "PCAPdroid asks on the phone to allow stopping the capture: tap Allow" and
  waits the same `--wait` seconds as for the start. If the stop is still not allowed, the error says
  that the capture and the VPN are still running, how to end them (allow the request, or stop the
  capture in PCAPdroid) and which files stay on the phone. PCAPdroid is not killed, and the file is
  not pulled while PCAPdroid may still be writing it: either would cut the capture short. When an app
  error ends the run first, the same is said beside it. A capture pulled is now removed from the
  phone even when the screenshot pull after it fails.

- **The test suite no longer reaches EUR-Lex or rewrites `~/.apkradar/law_cache.json`.** The
  isolation in `tests/conftest.py` was a function-scoped autouse fixture, and pytest sets up a
  module-scoped fixture before it: `tests/test_readme_example.py` ran `apkradar audit` in one, with
  the real home and the real network. Running the suite with HOME and USERPROFILE pointed at an empty
  folder left a `.apkradar/law_cache.json` in it, and that file alone wrote it. The same isolation
  (`APKRADAR_HOME` in pytest's temporary folder, the law fetcher disabled) is now also set for the
  whole session, before any fixture; `tests/test_isolation.py` holds it for a module-scoped fixture,
  and the run fails if anything under the real `~/.apkradar` changed while it ran.

### Security

- **Two OpenSSL issues of 2026-11-17 are accepted until Debian ships 3.5.10.** On 2026-11-18 Docker
  Scout reported CVE-2026-107493 and CVE-2026-124709 as high against the same openssl, and Security
  Posture failed again. OpenSSL rates both Low and fixes them in 3.5.10; Debian lists trixie and sid
  as vulnerable, with no fix. Neither is reachable here: one needs an application passing its own
  stack to `PEM_X509_INFO_read_bio_ex()`, which OpenSSL and Python's ssl never do, the other a QUIC
  server. The advisory's third issue, CVE-2026-35190, is not reported by any scanner yet and has no
  entry, since an unused one fails the gate. Review by 2026-12-15 with the four of 2026-11-10 below.

- **Four OpenSSL issues of 2026-11-10 are accepted until Debian ships 3.5.10.** At the scan of main
  on 2026-11-17 Docker Scout reported CVE-2026-95691, CVE-2026-95692, CVE-2026-88823 and
  CVE-2026-107496 as high against the base image's openssl 3.5.7-1~deb13u3, and Security Posture
  failed. OpenSSL rates all four Low and fixes them in 3.5.10; Debian has no trixie package with the
  fix yet. None is reachable here: they need the OpenSSL QUIC client, AES-GCM-SIV through EVP, or
  `CMS_encrypt()`. apkradar's own TLS is Python's ssl over TCP, which exposes none of them, and
  androguard reads APK signatures through wheels that carry their own OpenSSL. The entries are
  due for review by 2026-12-15; the rebuild that brings the DSA will make them fail the gate as unused.

- **A bundle's base APK is refused past 1 GiB, or past 100 times its compressed size.** `z.extract`
  wrote whatever the member unpacked to: in the 2026-11-17 bug hunt a 1 MiB `.xapk` wrote 1 GiB to
  the temporary folder in 1.5 s. The member's declared size and ratio are now checked before anything
  is written (`MAX_MEMBER_BYTES`, 1 GiB; `MAX_RATIO`, 100:1 for members over 1 MiB), and the copy
  stops at the size declared. The largest real base APK seen is Outlook's, 175 MB, and the real ones
  measured compress at most about 4:1. The audit ends with an error naming the member and the limit
  ("refused to extract 'main.apk' from the bundle: it unpacks to 67108864 bytes from 65232, more than
  100 times its size"), where it used to fail on whatever androguard made of the result.

- **The for-sale check asks only public addresses.** It fetched the candidate domain with
  `follow_redirects=True`, so a domain answering 302 to `http://127.0.0.1:<port>/router/admin` had
  APKRadar request that page: a blind GET into the network it runs from, made by `send` too, without
  `--full`, for a domain a Play listing or a package name supplies (bug hunt of 2026-11-17,
  `redirect_probe.py`). Redirects are now followed by hand, at most five (`MAX_REDIRECTS`), and every
  URL, the first one included, only to a host whose every address is public: loopback, private,
  link-local, shared (100.64/10), unspecified and reserved addresses are refused, numeric forms such
  as `127.1` and `2130706433` and IPv4-mapped IPv6 included. A refused candidate is read as "cannot
  tell", as an unreachable one always was, so it is kept. A name that resolves differently when httpx
  connects (DNS rebinding) is not caught.

## [2026.48.1] - 2026-11-17

### Changed

- **The image is built on Python 3.14.** It was built on `python:3.12-slim-trixie`; 3.12 has had
  security fixes only since April 2025 and 3.13 joined it in October 2026, while 3.14 gets bug fixes
  until October 2027 and security fixes until October 2030. 3.15, a month old, is too new for the
  wheels an image needs. The SBOM of a release's Python environment is resolved with the same
  interpreter, so the two SBOMs attached to a release describe one resolution;
  `tests/test_docker_python.py`, the same in every Radar, keeps them together. All six Radar are now
  built on 3.14. The test matrix (3.11 to 3.14) and the Python that runs the tools are unchanged.
  pip now leaves the image in the layer that installs apkradar, and the venv the source SBOM
  describes drops it too: the 3.14 base ships pip 26.2.2, whose vendored msgpack, urllib3 and
  setuptools Trivy reports as five high findings (`tests/test_docker_pip.py`, as in cookieradar).
  Measured on 2026-11-16: the image builds on 3.14.10, `--version` runs, pip is absent, and Trivy
  reports the same high findings as the published 3.12 image, all in Debian packages, none in
  Python.

- **The acl exception is reviewed, and runs to 2027-01-31.** CVE-2026-54369 was due on 2026-11-30,
  after which Security Posture would have failed on its own. Read again on 2026-11-17: still no-dsa
  for trixie (Debian bug 1141110), acl 2.4.0 only in forky and sid, nothing in
  trixie-proposed-updates, and the last point release still 13.7 of 2026-09-12. The new date falls
  after the 13.8 point release that is due.

### Fixed

- **A release no longer goes red because the index answered the check before it had caught up.**
  On 2026.48 the upload succeeded at 15:04:08, `wait_for_pypi.sh` saw the version at 15:04:30, and
  the install that checks the published wheel, three seconds later on the same runner, was told
  "from versions: … 2026.47": *Publish to PyPI* failed on a release that was fine. The workflow had
  given that install no retry on the ground that the job has a single resolver, the runner, and
  that one is not enough was what this release showed. The install now goes through
  `.github/scripts/install_from_pypi.sh`, which asks again (ten attempts, 30 s apart) until it
  succeeds or names the version it could not install. A longer grace would not have done it:
  ReleaseRadar lost the same race on v2026.4 with 45 s, and retries its install since. The script,
  and `tests/test_install_from_pypi.py` that runs it, are the same in all six Radar.

- **Security Posture gives no verdict on a failed Docker Scout scan.** It ran after every Scout run,
  failed ones included. On 2026-11-16 exeradar's Scout stopped on a 403 before scanning, and the
  gate went green on the previous scan's alerts. It now runs on a `workflow_run` only when the scan
  succeeded, as Scout itself does after the image workflow. Push, pull request, schedule and manual
  runs are unchanged.

- **Dependabot reads `uv.lock` for security updates.** patchradar's `uv.lock` held opentelemetry-api
  1.45.1 with a Dependabot alert on it from 2026-11-14, and no pull request came, because no entry
  of the configuration read `uv.lock`. A `uv` entry with `open-pull-requests-limit: 0` stops version
  updates for uv, so pip's remain the one weekly stream, and leaves security updates to arrive.

## [2026.48] - 2026-11-16

### Changed

- **The sqlite3 findings say what Debian decided, and Trivy's two new ones are recorded.** On
  2026-11-09 Trivy began reporting CVE-2026-119374 and CVE-2026-119379, which only Docker Scout had
  reported, and Security Posture failed on main. Both now have a Trivy entry beside the Scout one.
  The sqlite3 entries also said there was no fixed version anywhere and that they waited for Debian:
  Debian has since fixed the three CVEs in sid (3.54.1-1) and marked them no-dsa for trixie, so no
  trixie update will come. They stay accepted on the ground they already gave, that no code of the
  project reaches the flawed parts of SQLite, until 2026-12-31, when the question becomes a base
  image with a fixed sqlite3.

- **Dependabot proposes a release once it is 14 days old, and actions arrive as one pull request.**
  The Radar take a dependency at least 14 days after its release unless a known vulnerability makes the
  older version the risk; without a cooldown Dependabot opened twelve pull requests across the Radar on
  2026-10-29 and 2026-11-02 for releases two to thirteen days old. `.github/dependabot.yml` now sets a
  14-day cooldown on every ecosystem — Dependabot's security updates are not subject to it — and groups
  the GitHub Actions updates into one weekly pull request. `tests/test_dependabot_config.py` holds both.

### Added

- **`apkradar diff OLD NEW`: what changed between two releases of an app.** Store release notes say
  what the developer chose to say; `diff` compares what the two files declare and carry: version and
  SDK levels, permissions (sensitive ones marked), trackers and extra-EU transfers, deep-link hosts,
  servers named in the code, and the ABIs of the native code. `--json` prints the comparison alone,
  for scripts. Both files are read locally; the command contacts nothing, and
  `docs/nis2-compliance.md` says so. It answers a question release notes never do: Adobe Acrobat
  Reader stopped updating at 24.8.1 on a Galaxy Tab A SM-T515, which runs a 32-bit Android
  (armeabi-v7a) on a 64-bit CPU, because later releases ship native code for arm64-v8a only.
  `diff` flags an ABI a release drops as devices it leaves behind, unless the release drops native
  code altogether and so runs on every ABI.

- **The scan reads which ABIs a file ships native code for** (`ScanResult.native_abis`): the
  `lib/<abi>/` directories of the APK and, for `.apkm` and `.xapk` bundles, the ABI splits
  (`split_config.arm64_v8a.apk`, `config.armeabi_v7a.apk`) next to the base APK. Density and
  language splits are not ABIs and are skipped. Read from the zip directories; no library is opened.

### Changed

- **Trivy scans the image a pull request builds; Snyk is gone.** Of what `snyk.yml` ran, only the
  container scan worked: Snyk Open Source stopped on `SNYK-OS-PYTHON-0013` in all thirty runs from
  2026-10-17 to 2026-11-02, so its check on new dependency issues let everything through, and Snyk Code
  repeated CodeQL, Bandit and SonarCloud. `trivy.yml` now builds the image and scans it before merge,
  with no token and no monthly quota. The Snyk-sourced entries left `SECURITY-EXCEPTIONS.toml`, the gcc
  reasons moving into the Docker Scout entries; `tests/test_trivy_workflow.py` holds the image scan, and
  `tests/test_workflow_set.py` keeps `snyk.yml` retired.
  Its first run reported eight CVEs in the base image's Debian packages (util-linux ×4, ncurses, systemd,
  perl, sqlite3), all without a fix in trixie and none in code apkradar runs; they are recorded in
  `SECURITY-EXCEPTIONS.toml` to wait for Debian, review on 2026-12-31.
  Docker Scout's first scan of the published image then raised three of the sqlite3 issues
  (CVE-2026-119373, -119374, -119379), recorded the same way.

### Fixed

- **Security Posture reads every page of alerts.** The code scanning API returns at most a hundred
  alerts per call, and the gate read one page of each list. Found in cookieradar on 2026-11-13
  (cookieradar #70): a pull request with 123 open alerts and main with 142, three exceptions whose
  findings sat past the hundredth read as matching nothing, and the gate failed on a product whose every
  alert was explained; read the other way, an unexplained alert past the hundredth would not have been
  seen at all. This repository had 59 open on main on 2026-11-15, so its gate had not met the limit yet.
  Each of the four reads now goes through `gh api --paginate --slurp` and joins the pages; a failed read
  still fails, so an unreadable list is not taken for an empty one.
  `tests/test_security_posture_workflow.py` runs the step's own function against a stand-in `gh` that
  answers in two pages.

- **`--full` gives CookieRadar's verdict, not a narrower one of its own.** It counted only the trackers
  seen both before consent and after rejection, and printed a green "none persist" for a tracker new
  after rejection, a tracking cookie stored before any choice, a refusal that could not be clicked
  (UNVERIFIED) and an error page or bot challenge (ERROR). The first two were also kept from the law
  check, so GDPR art. 7 went uncited. The verdict now comes from `cookieradar.scanner.verdict`, public
  since CookieRadar 2026.47, which is now the lowest version accepted; an older CookieRadar is named as
  too old before the browser starts, not after a three-session run. The `--full` tests use CookieRadar's
  own result objects instead of a MagicMock, which is how the gap stayed invisible.

- **MailRadar does not grade a domain that does not exist.** A name answering NXDOMAIN came back as
  "0/100 — CRITICAL" (measured with MailRadar 2026.44), and through `send --publisher-domain` a typo put
  that grade in a letter to a DPO. APKRadar now asks `mailradar.checker.domain_exists` first, as
  MailRadar's `check` does, and says why there is no score: the domain was not found, the lookup failed,
  or MailRadar left the report ungraded. That needs MailRadar 2026.47, now the lowest version accepted:
  before 2026.45 `domain_exists` read a DNS timeout as a missing domain, and only 2026.47 leaves a
  report ungraded when lookups get no answer. The tests replace the resolver rather than ask the
  network. The colour of a grade now follows MailRadar's grades (a GOOD 78 was yellow, a MODERATE 55
  red); POOR stays red where MailRadar shows orange. `docs/nis2-compliance.md` lists the added DNS
  query.

- **Docker Scout no longer fails on its own base-image advice.** From 2026-10-24 every run of
  `docker-scout.yml` failed and GitHub mailed it on each push to main: the CVE scan worked, then the scout
  CLI crashed in the `recommendations` part (nil pointer in `recommendations/markdown.go`) on images built
  on python:3.12-slim-trixie. The scan is now a step of its own that writes the SARIF and fails the job if it
  fails; the recommendations are a second step with `continue-on-error`. `tests/test_scout_steps.py`
  holds the two apart. Same change as maksimtech/mailradar#76.

- **Docker Scout scans the image as soon as it is published, and Security Posture reads that scan.**
  The scan reads `latest` from Docker Hub but ran only on a push to main, weekly or by hand: after the
  certifi release the gate stayed red on the replaced image until both were dispatched by hand.
  `docker-scout.yml` now follows the image workflow (`workflow_run`, successful runs only) and
  `security-posture.yml` follows the scan. `docs/nis2-compliance.md` now says so, and `tests/test_scan_after_publish.py`
  holds them together.

### Security

- **dnspython 2.9.2 (CVE-2026-128089, GHSA-vvf4-9x63-8xvv).** dnspython reaches APKRadar through
  MailRadar, and every version before 2.9.2 can be made to use excessive memory and CPU by a DNS answer
  (CVSS 7.5, network, no privileges). Published on 2026-11-13; Trivy reported it on uv.lock on
  2026-11-15 and Security Posture stopped there. 2.9.2 is twelve days old, under the fourteen days a
  dependency waits here: it goes in early because the version it replaces has the known vulnerability,
  and 2.9.1 has it too. Only uv.lock changes. MailRadar took the same update in its #89.

## [2026.47] - 2026-10-23

### Security

- **certifi 2026.10.19** in `uv.lock`, from 2026.7.22. The older bundle trusts emSign root CAs whose
  intermediate CA keys were compromised (GHSA-6q48-6c7w-9gw2, critical, published 2026-10-20);
  2026.10.19 is the release the advisory names as fixed. The Security Posture gate stopped every pull
  request on it.

### Fixed

- **A verified text names the source it came from.** EU acts are downloaded from Cellar
  (publications.europa.eu), with EUR-Lex only as the fallback, but the report said "verified against
  EUR-Lex" whichever answered (open item of the 2026-10-17 audit). It now says Cellar, EUR-Lex or
  Normattiva, as the case was, and so does the README example; `law_checker.check` takes an optional
  HTTP client, so the path is tested on recorded answers.

## [2026.46] - 2026-10-17

### Fixed

- **The README called "real output" examples the tool no longer printed.** `audit` has listed the
  hosts in the code since 2026-10-02, and the example, rendered from findings without them, stopped
  before that section; the batch and Excel examples still gave Bitwarden `GOOD — 80/100 — 0
  trackers`, the score the audit example above them had corrected to 70 with Crashlytics. On
  2026-10-17 the three apps were run again with the code of this release — Bitwarden by the hash the
  README already gave, Wikipedia and Nextcloud from F-Droid, now named by version and hash too — and
  every example shows what they printed. `tests/test_readme_example.py` renders the hosts from the
  measured list and refuses Bitwarden's old batch line.
- **"Firebase Analytics" was reported on every app with AdMob.** abc 123 Tracing 1.8 holds, under
  `com.google.android.gms.measurement`, exactly the 14 classes of play-services-measurement-sdk-api —
  the interface Google Ads would use to talk to Analytics — and no AppMeasurement, none of its
  components, no traffic to app-measurement.com in 1,038 captured flows. The scan reported Firebase
  Analytics, took 10 points and put it in the letter. The `api`, `internal` and `sdk` sub-packages
  no longer count; Analytics' own entry point and components do.
- **The DPO letter stated transmissions and transfers that static analysis cannot establish.** It
  said the SDKs' presence "comporta la trasmissione di dati personali" and that "sono stati
  rilevati trasferimenti di dati" outside the EU, from code alone — the opposite of what the README
  says a detected SDK shows, and art. 44 GDPR is about transfers. Both sections now name what was
  found as code, say what it does not show, and ask, as the art. 9 section already did.
- **On a pull request, Security Posture called live exceptions unused.** CodeQL reports only what
  the change introduces on a pull request ref, so when it reported anything, an exception for a
  finding still open on main in an untouched file matched nothing and failed the gate
  (cookieradar #37, 2026-10-12). main's open alerts now count as history the record may match,
  like the closed ones; blocking is still decided on the pull request's own alerts. Simulated on
  #37's real alerts: the false "unused" goes, the real new alert stays.
- **Security Posture judged every pull request by main's alerts.** It listed the alerts without
  a `ref`, so GitHub answered for main, and its wait compared the scanners' runs with the merge
  commit, which none of them carries: on mailradar #39 it waited two seconds. It now waits for
  the runs of the branch head, Bandit included, and reads the open alerts of `refs/pull/N/merge`;
  the closed ones come from that ref and from main, so an exception main holds as settled is not
  called unused on a ref with no history. Checked against a recent pull request of each Radar
  with the real tool: the same verdict as main in all six.
- **The texts of the law arrived in clear.** Cellar answers its https:// URL with a 303 to an
  http:// one (recorded on 2026-10-11 for the GDPR), and `fetch_html` followed it, so the act
  travelled without TLS and the SHA-256 printed beside a citation described bytes nothing had
  protected. Redirects are now followed by hand and a hop to http:// is taken over https://,
  which serves the same document byte for byte; if that fails, the fallback to EUR-Lex applies.
  Checked live: the GDPR came back whole over two HTTPS requests. The test replays Cellar's
  recorded 303.
- **Importing google-play-scraper switched certificate checks off for the whole process.** Its
  request module (1.2.7) sets `ssl._create_default_https_context` to the unverified context on
  import, so every urllib request, the Play Store lookups included, accepted any certificate.
  ApkRadar's other requests use httpx and were not affected. `search_cmd` now puts the default
  back as soon as the import returns. Tested against a real TLS server on 127.0.0.1 with an
  untrusted certificate: refused by default, accepted after importing the library alone,
  refused again after importing it through ApkRadar. A live lookup of com.whatsapp still works.
- **The release evidence describes what ships, and says when a scan saw nothing.** The
  source SBOM listed the build venv's own pip, which the image removes, and, the version
  being dynamic, named the package without a version: both are fixed, and a tag that
  disagrees with the installed version is refused. An empty `trivy-fs` report, as at a tag
  with no lockfile, is now called what it is in the note and in the document. CodSpeed is
  listed among the checks of question 5.
- **The licence gate had never refused anything.** `pip-licenses --fail-on="GPL;AGPL;LGPL"`
  compares whole licence strings, and no package declares just "GPL": they declare "GNU
  Lesser General Public License v2 or later (LGPLv2+)" and the like — measured in mailradar
  on 2026-10-11, exit 0 without `--partial-match` and exit 1 with it, with chardet 5.2.0
  installed. The flag is there now; APKRadar's runtime dependencies, installed in a clean
  environment the same day, pass it.

### Added

- **`apkradar observe-device <package> --out <dir>`: the capture, taken on a phone over adb.**
  It pulls the app's APKs, has PCAPdroid capture that app alone through its CaptureCtrl requests,
  launches it, lets it run for `--seconds`, takes a screenshot, stops the capture, brings the files
  back, removes them from the phone and reports as `observe --capture` does. PCAPdroid asks the
  operator to allow the capture and APKRadar never taps the phone: if nobody allows it within
  `--wait` seconds, PCAPdroid is closed, so the request cannot be allowed later. A capture already
  running is refused. That case was seen on 2026-10-15: the run's request was dropped, the file it
  named never appeared, and the capture already running left a 0-byte file. The pull waits for the capture service to end, because three
  seconds after the stop request the file was still growing (836,839 to 837,511 bytes).
  `--clear-data` (`pm clear`) is opt-in, since it deletes the app's data on the phone. The package
  name is checked before it reaches `adb shell`. The tests run adb as a program that replays output
  recorded from a Motorola moto g17 with PCAPdroid 1.9.1.

- **`apkradar observe --decrypted <flows.har>`: what the app's ad requests asked for.** A capture
  names hosts; decrypted traffic exported as HAR (mitmproxy's `hardump`, HTTP Toolkit, Charles, a
  browser) says what was sent. `observe` reads the Google Mobile Ads requests (`/mads/gma`) for the
  parameters Google documents — `tfcd`, `tfua`, `npa`, whether the advertising ID (`rdid`) was sent,
  whether a consent string was attached, `max_ad_content_rating` — and flags `adtest=on`, which an
  emulator always carries. The advertising ID is reported as sent or not and never kept. `--capture`
  is now optional: either input, or both. Measured on 2026-10-15 on the same children's app on an
  Android 16 emulator behind mitmproxy: two interstitial requests, tagged `tfcd=1`, no advertising
  ID, no consent string, no content-rating cap, and both test requests. The recorded fixture holds
  those requests verbatim; a HAR exported by mitmproxy itself from the 1,038 flows of that run is read
  to the same two requests.

- **`apkradar observe <file> --capture <capture.pcap>`: the hosts an app contacted at runtime, against
  the hosts its code carries.** `audit` lists what the DEX can reach and says it is not traffic; this
  reads what the app did reach, from a classic pcap recorded while it ran (PCAPdroid on a phone,
  tcpdump on an emulator). Each host comes with its first contact, the bytes exchanged and whether the
  DEX carries it, and the consent platforms it knows are named on either side: contacted, or carried
  and never contacted. Connections are named by the TLS server name, the HTTP Host header or the DNS
  answer — nothing is decrypted and nothing is contacted; pcapng and unknown link types are refused by
  name. Measured on 2026-10-15 on a children's app at first launch with nobody touching the screen: an
  ad request to googleads.g.doubleclick.net within the first second, five of eight hosts carried
  nowhere in the DEX, and the consent platform of the SDK in the DEX never contacted. The recorded
  fixture keeps the DNS and ClientHello packets of that capture byte for byte;
  `docs/nis2-compliance.md` names the command among those that contact nothing.

- **`docs/nis2-compliance.md`: the answers to the seven questions a customer subject to NIS2
  asks a software supplier, with only what the repository can back.** Written in Italian, for
  customers under d.lgs. 138/2024. Where the answer is "no" it says no: there is no penetration
  test, no second reviewer and no access control, because a CLI has no users. It says what
  leaves the machine and which command sends it: the package name to Google Play and, when
  Play has no listing, to DuckDuckGo; the act cited to the Publications Office or EUR-Lex,
  and act and article to Normattiva, from every `audit` that has something to cite,
  `--offline` included; with `--full`, the publisher's domain and the known domains of every SDK found —
  all 38 of them listed — to MailRadar's DNS and keyserver lookups, a TLS handshake and
  CookieRadar's browser; and with `send`, the letter, whose contents are listed, to the SMTP
  server and the address given. `batch` without `--full` and `batch-excel` contact nothing.
  It also says that google-play-scraper turns off certificate verification for `urllib` when
  it is imported, so the Play lookup is not verified. `tests/test_nis2_evidence.py` compares
  the host tables with the hosts named in apkradar's network modules and in the modules of
  mailradar, cookieradar and google-play-scraper that apkradar's calls run, and holds the
  command table, the SDK list, the letter, the image user, the cache path, the release files
  and the scanners to what the document says. It refuses "NIS2-ready", "no data sent to third
  parties" and similar claims in the document, in `SECURITY.md` and in the README.
- **Every release carries SBOMs and dated scans** (`.github/workflows/sbom.yml`): CycloneDX 1.5
  of the image, Debian packages included (Syft), and of the Python environment
  (cyclonedx-py), plus Trivy reports of the image and of the repository at the tag, and a
  note saying which commit and image digest they describe and that a CVE scan is not a
  penetration test. It runs after the image of the tag has been pushed, and on demand for a
  release that is already out.
- **`SECURITY.md` says how vulnerabilities are found, how fast they are answered, how
  customers are told and how to roll back.** A fix ships with the next release; for CVSS 9.0
  or more, customers who gave a security contact hear within 48 hours. The table of supported
  versions named `2026.09.x`, a series that ended in September, and the paragraph on "Known
  Open CVEs", last reviewed on 2026-09-12, are gone: `SECURITY-EXCEPTIONS.toml` is where the
  accepted ones are, each with a review date.
- **`uv.lock`**, written with uv 0.12.18, and a Quality step that fails when it falls behind
  `pyproject.toml`.

### Changed

- **`release.sh` moves the README's stated version with the bump.** `tests/test_readme_example.py`
  holds the README to `__version__`, and the bump commit carried `__init__.py` alone: a README already
  stating the new version failed that test on main, one stating the old failed it in the script's own
  suite run, which on 2026-10-17 stopped this release. Every "APKRadar <old>" in the README now moves in
  the same commit; a longer version that only starts the same is left alone.
- **`SECURITY-EXCEPTIONS.toml`: the settled entries that stay now say why.** Docker Scout and Snyk
  stopped reporting the gcc-14 advisories (CVE-2026-102010 and CVE-2026-95619, and their Snyk ids)
  on 2026-10-07 and 2026-10-08, so the gate lists them as settled. `patchradar debian` on 2026-10-15
  still reports gcc-14 no-dsa in trixie at 14.2.0-19, with the fix only in sid, so the package is
  still unfixed and only the reporting changed. The entries are kept, and each now records when the
  scanner fell silent and what Debian said, as this file's CVE-2026-82560 entry already did.
  Deleting a flaw that is demonstrably present because a scanner fell silent is the one direction
  the file must not drift in.

- **The NIS2 document describes the branch rules as they are since 2026-10-12.** The ruleset on
  main lost the owner's bypass and requires a pull request for every change, the version bump
  included; the document said the maintainer could bypass the rules. A test holds the new
  wording and refuses the old.
- **`release.sh` falls back to a rebase merge** when the ruleset refuses a squash, as apkradar's
  does, and says to enable auto-merge when it cannot be turned on.
- **`release.sh` goes through a pull request.** main now takes pull requests only, the owner
  included, after a cloud session pushed straight to it with the owner's account. The script
  commits the bump on `release/vX` and pushes that branch only; with `gh` and a GitHub origin it
  opens the pull request with auto-merge, waits for the merge and tags the merge commit.
  `./release.sh --tag X` is that last step alone. The guarantees stay: nothing is committed when
  the suite fails, and the tag is made before anything is pushed. Ported from mailradar.

## [2026.45] - 2026-10-10

### Fixed

- **A manifest component whose class is not in the DEX is no longer a tracker, nor a
  transfer.** Fennec 157.0.0 as F-Droid builds it (`org.mozilla.fennec_fdroid` 1570020,
  SHA-256 `04a5f4d3…47a9`) declares `com.adjust.sdk.AdjustPreinstallReferrerReceiver`
  and holds no class under `com.adjust` in any of its three DEX files: the build is made
  without the Adjust SDK and the manifest keeps the receiver. The audit reported "Adjust"
  and a transfer to "Adjust GmbH (Germany) → USA", and the DPO letter would have put both
  in front of Mozilla — an allegation about code that is not in the file. Declared
  components are now confirmed against the DEX (`Lcom/adjust/sdk/Adjust…Receiver;`,
  the whole descriptor) before they count; an APK with no readable code is still read on
  the manifest's word, since "nothing to check against" is not "confirmed absent".
  `tests/test_declared_without_code.py` holds the manifest excerpt as a real APK.
- **`--full` no longer audits every deep-link host of an app that opens other sites'
  links.** OsmAnd~ 5.4.9 (`net.osmand.plus` 540903) declares 427 deep-link hosts —
  maps.google.com and some 200 Google country domains, map.baidu.com, maps.yandex.ru,
  here.com, maps.apple.com — because it opens links to other maps; NewPipe 0.29.1 declares
  56 for YouTube, SoundCloud, Bandcamp and PeerTube instances. Each was taken as "SDK or
  deep-link domain found in the APK" and queued for MailRadar, a TLS handshake and a
  headless browser: on OsmAnd about three and a half hours, at the ~30 s per domain
  measured on Mastodon the same day, of traffic to Google, Baidu and Yandex about an app
  that talks to none of them. Above `MAX_DEEP_LINK_DOMAINS` (10; the most a publisher was
  seen declaring for itself is F-Droid's four) no deep-link host is audited, the report
  says how many were set aside and why, and the hosts stay in `ScanResult.manifest_domains`
  as data. `tests/test_deep_links_cap.py` holds 24 of OsmAnd's hosts as a real APK.
- **Namespace URIs and RFC 2606 names are references, not endpoints — and not vendors.**
  Measured on 2026-10-09: ExoPlayer's PlayReady code carries
  `http://schemas.microsoft.com/DRM/2007/03/protocols/AcquireLicense`, the SOAPAction of a
  licence request, and the hosts block listed it under "a vendor this tool reports on" as
  *Microsoft Corporation (USA)* on Nextcloud 35.0.1, AntennaPod 3.12.2, NewPipe 0.29.1 and
  Fennec 157.0.0 alike — none of which talks to Microsoft, and a reader takes that table
  for a transfer. `ns.adobe.com` (the XMP namespace), `xml.org` and
  `javax.xml.XMLConstants` (parser feature names) and `spdx.org` (licence identifiers)
  join the reference list for the same reason. So do the names RFC 2606 reserves for
  documentation: F-Droid 2.0.1 carries `https://mirror.example.com/fdroid/repo` as a
  sample address, and example.com, example.net, example.org, three `mirror.example.*` and
  `dummy.example` were listed as endpoints the code can reach. They resolve to nothing and
  belong to nobody. All of them stay in the list, under "references", as the block has
  always done with a specification URI. `tests/test_hosts_identifiers.py` holds the
  literals as they appear in those DEX files.
- **A `batch-excel` row that was not analysed keeps its name and shows no counts.**
  Measured on 2026-10-09 with a registry of eleven F-Droid APKs and one row naming an app
  whose file was not there: the report wrote that row as `None | None | APK | … | N/A | 0 |
  0 | 0`. The name and package the registry gave it were gone — a scan that could not open
  the file knows neither, and the row was built from the result rather than from the
  registry — so the one line a reader most needs to identify was the one that could not
  be. "APK" was the dataclass default, not a reading of the file, and three zeros in the
  columns that get summed and charted said the file had been found to hold nothing, when
  it had not been found. The score cell was already blank for exactly that reason; the
  format and the counts now are too, in both the report and `--augment` mode, and the
  SKIPPED row (package name, no file) loses its zeros the same way.
  `tests/test_excel_not_measured.py` runs the command on a real registry.
- **`audit --output` refuses a target it cannot write before the scan, without a
  traceback.** Measured on 2026-10-09 in the published image, `docker run … -v
  apk:/data:ro … audit /data/fennec.apk --output /data/x.html` ran the whole audit, printed
  it, and ended in a Rich traceback through `console.save_html` — `OSError: [Errno 30]
  Read-only file system`. The target was checked for its extension and for its parent
  directory existing, and a read-only directory exists. So does a directory that happens
  to carry the report's name. Both are now refused up front with exit code 2 and one line,
  which is the point of checking the target before the APK is opened.
  `tests/test_report_target_writable.py`.
- **Report tables fold long identifiers instead of cutting them.** Measured on 2026-10-09:
  `audit fennec.apk --output report.html` through a pipe — how a report is saved from a
  script, and where Rich settles on 80 columns — wrote the tracker row as
  `com.google.android.gms.ads.identifi…`, and the saved HTML held `identifi…` and nowhere
  the string `ads.identifier`. Rich's default for a cell that does not fit is an ellipsis;
  the package column is the finding, and a report file does not know how wide the terminal
  was. The package, permission, prefix and host columns now fold onto the next line.
  `tests/test_report_identifiers_whole.py` renders at 80 and 56 columns.
- **The README's counts are the code's.** It said "43 SDKs", "24 Android permissions" and,
  in Known limitations, "43 trackers, 23 permissions": the code recognises 44 SDK names
  over 46 signatures and 28 permissions, and the permissions table left out the four
  advertising identifiers (`AD_ID` and the three Privacy Sandbox permissions) added on
  2026-09-25. `tests/test_readme_counts.py` now reads the numbers and the table from the
  README and compares them with `scanner.py`, so the next addition fails a test instead of
  ageing the document. The limitation also names what the list does not have, measured
  against εxodus (432 trackers on 2026-10-09): Glean and ACRA are the two found in the
  F-Droid apps audited that day.

### Changed

- **mailradar 2026.44 and cookieradar 2026.44 are now the floor.** Both carry the fixes their own real-world runs found — GPG credited only when the keyserver verifies the address, all 33 DKIM selectors asked; TrustArc and Usercentrics refusals clicked, an error page in any session reported as NOT MEASURED — and apkradar's audit leans on those checks. `pip install -U apkradar` brings them along.

## [2026.44.1] - 2026-10-09

### Changed

- **The suite also runs on Python 3.15-dev, as a row that may fail.** 3.15 goes final
  on 2026-10-09 (PEP 790). The classifiers and the stable matrix stay at 3.11-3.14 and
  `tests/test_ci_dependencies.py` now checks that they are the same list, with the
  experimental row being the version after the last one. A dependency without a wheel
  for 3.15 shows up as a yellow row before the release rather than as a red matrix
  after the classifier is added; mailradar and patchradar have had the row since
  3.14-dev.

### Security

- **The image no longer installs `gnupg` and `default-jre-headless`, which nothing in it
  ran.** Both stood in the Dockerfile from the first commit (2026-09-12; the JRE as
  `openjdk-17-jre-headless` until trixie stopped shipping it). No code in apkradar
  executes a system binary: the APK is read by androguard, which is pure Python; the DPO
  letter goes out over SMTP from this package's own sender; `mailradar.checker`, the one
  mailradar entry point apkradar calls, looks GPG keys up over HTTP through
  `mailradar.gpg`, and `cookieradar.scanner` runs no Java. The `gpg` binary is run by
  `mailradar.sender`, which apkradar never imports.

  What `gnupg` did bring in was dirmngr → libldap2 → libsasl2-2, and Docker Scout
  reported CVE-2026-107161 (high) in cyrus-sasl2 against it — "not fixed" in trixie, open
  in every Debian suite according to `patchradar debian`, so no rebuild would ever have
  closed it. `libsasl2-2` is not in `python:3.12-slim-trixie` itself, measured with
  `apt-get install -s gnupg` in the base image: it arrives only with `gnupg`, and leaves
  with it. The apt step is now `update && upgrade`, as in exeradar and patchradar.

  Measured on the two images: 913 MB → 612 MB (`docker images`, 301 MB less), 117 → 87
  Debian packages, and `docker scout cves --only-package cyrus-sasl2` goes from one high
  to no package at all. `tests/test_docker_contract.py` now parses the apt step and
  fails on any package it names, and `tests/docker/inspect.sh`, run against the built
  image in CI, fails if `libsasl2-2`, `gnupg` or `default-jre-headless` is installed or
  `gpg` or `java` is on PATH — the one judgement in a script that otherwise only reports.
  The smoke test, `--help`, `--version` and an `audit` of a real APK were run inside the
  new image before this was written down.

## [2026.44] - 2026-10-08

### Added

- **The files the build is told to include are checked to be there.** apkradar lost its
  `LICENSE` out of the working tree on 2026-10-04 and the loss reached `main`: pyproject
  names the file, so `python -m build` failed with `License file does not exist: LICENSE`,
  and the PyPI publish and the image went down with it. cookieradar lost its own a few
  hours later, during a run of the suite. Neither suite noticed, because neither looked.

  What removes them is still not known, and these cases do not explain it. They stop it
  reaching a commit, which is the part that can be fixed without knowing.

  The expectation is read out of the declarations rather than written down as `LICENSE`,
  because the five Radar do not declare it the same way: patchradar states its licence as
  text and only its Dockerfile names the file, the other four name it in pyproject, and of
  those apkradar and mailradar do not copy it into the image. So two cases — every file
  pyproject names, and every path the Dockerfile copies — and between them each repository
  is covered, three of them twice.

  Checked by moving the file aside in all five: it fails where it should and passes where
  the declaration genuinely does not name it, and pointing pyproject at a file that is not
  there fails too.

### Fixed

- **The OCI licence label is the key the standard names.** It read
  `org.opencontainers.image.license`, singular, which nothing reads — so a tool asking the
  image what it is licensed under got no answer, while the label looked right in the file.
  cookieradar's suite has rejected that spelling for a while; this one had not been asked.

- **Two defences in `release.sh` that the tests did not actually measure.** Found by
  mutating the script rather than by reading it.

  Replacing the existing-tag check's `fail` with an `echo` of the same words left every
  case green: the script carried on, bumped, **committed**, and only then did `git tag`
  refuse the tag that already existed. The release was still refused — one commit too
  late, which is the opposite of what the script promises, that a refusal leaves the
  version file modified and nothing else. The cases now check that it did not commit on
  its way to refusing.

  And `git push --atomic` was not measured at all; two separate pushes passed. With two
  pushes `main` arrives and the tag does not, so the repository carries a version bump
  that no release and no published artifact corresponds to — and the tag that would
  produce them cannot be pushed afterwards either, because the version it would be
  given is by then "already the current version". A `pre-receive` hook on the test
  remote now refuses tags, which is the way to make the second half fail on demand.

  Both mutations fail now, along with the three that already did.

- **The PyPI wait allows a margin once the index answers.** apkradar's Docker build
  failed on 2026-10-03 with `No matching distribution found` **fifteen seconds after**
  the wait had reported the version available — 16:31:21 against 16:31:36. The poll is
  not wrong and not enough: it establishes that the file is reachable from the runner,
  while the build container, multi-platform through buildx, resolves the index again
  and can reach an edge still serving the old one.

  This is not the `sleep 60` that stood in that step before polling and lost the race
  twice. That was a guess about how long publishing takes, made before knowing
  anything; this waits for the fact first and then allows a bounded margin for it to
  propagate, and says so in the log when it uses one.

  It narrows the window; it does not close it. What closes it is not asking the index
  during the build at all — which is what exeradar's Dockerfile already does, with
  `pip install /app/src`, and why exeradar has no wait script and did not hit this.
  cookieradar and patchradar are one word from that (`_SOURCE=local`); apkradar and
  mailradar would need the build argument added. That follow-up is the first entry
  under Changed, below.

  Three cases hold the margin, and they were needed twice over. The two cases that
  already drove this script pass the retry interval as zero so they stay fast, and the
  new default made every success wait 45 seconds past their timeout — so the suite was
  red in all four repositories until those two were told to ask for no grace. Telling
  them that alone would have left the margin itself unmeasured, which is the shape of
  defect this script was written to fix in the first place. So: one case times a
  two-second grace and checks the log says why it waited, one checks that no grace
  waits for nothing and claims nothing, and one measures the *default* without the
  suite paying 45 seconds for it — started with no grace argument, the script must
  still be running three seconds after the index answered. All four ways of undoing
  the margin were checked against them: the default set to zero, the wait removed
  while the log still claims it, the log removed while the wait still happens, and the
  guard removed so zero waits anyway.

- **Deep links from the manifest are read on real APKs.** androguard 4 returns the
  manifest as bytes, the search for `android:host` was a str pattern, and the TypeError
  went into an `except Exception: pass` — so `manifest_domains` was empty on every APK,
  and a host like `where.areu.lombardia.it` never reached `audit --full` or
  `batch --full`. The suite did not notice because its mocks returned a str, which is
  what they return no longer.

- **A deep-link host has to be a hostname, and so does what is sent to a proxy.** Only
  `localhost`, `127.0.0.1` and `192.*` were refused: `10.0.2.2` (the emulator's host),
  other private addresses, values with spaces and values with a CR/LF went on to
  MailRadar, the certificate check and the `CONNECT` line, which wrote the domain in
  unchecked — a header of the APK's choosing, sent to the proxy. Latent while the deep
  links were never read, which is why the two were fixed together. The DEX scan's
  hostname rules now apply to the manifest too, and `_open_tunnel` refuses anything
  outside `[A-Za-z0-9.-]` before connecting.

- **`batch-excel --augment` writes each result on the row it came from.** Blank rows
  were skipped when reading and not when writing, so one blank line moved every later
  score, grade and tracker list onto the app above — in the file being overwritten.
  Both sides now use the first sheet, as the README says, rather than whichever sheet
  the file was last saved on.

- **`batch-excel` no longer calls a failed scan GOOD.** Its own chain of ifs fell
  through to "🟢 GOOD — N/A — 0 trackers" for a file that was never opened; it prints
  `batch`'s line now, sensitive permissions included.

- **`batch --output` reports start empty.** A failed scan saves no report, but stopping
  the recording did not clear Rich's buffer, and its output opened the next APK's file.

- **Corroboration by the APK checks the whole host.** `example.com.br` counted as a
  mention of `example.com`, and `https://example.com.attacker.net/privacy` or
  `https://example.com@attacker.net/privacy` as its policy page — enough to make the
  domain verified and the letter state an art. 32 finding against it. And the commonest
  case could never corroborate: Play's `https://www.example.com` is normalised to
  `example.com`, and the same `www.` host in the APK was refused for the dot before it.
  `www.` is the one prefix taken as the same host.

- **The letter is in one language.** Only the Italian template exists, and with
  `--lang en` the art. 9 reasons and the TLP block were still written in English inside
  it. The language is now the template's. `--lang` is also matched against the
  templates that exist before it reaches a path: on Windows `/../..` used to load any
  `.txt` as a Jinja template.

- **Smaller ones.** `BODY_SENSORS_BACKGROUND` is a sensitive permission, so its art. 9
  reason, which law_checker always had, can be reached. A DEX with exactly 500 hosts
  is no longer reported as stopped at 500. `NO_PROXY=*` means no proxy, as it does to
  curl, requests and httpx. `tlp.subject` does not take `TLP:AMBER+STRICT` for
  `TLP:AMBER`. Report names in `batch` are compared casefolded, so `App.apk` and
  `app.apk` no longer overwrite each other on Windows and macOS. A failed extraction
  from an XAPK or APKM removes its temporary directory. `com.my_company.app` maps to
  `my-company.com`, not to a name with an underscore, and `domain_to_url` no longer
  takes `httpbin.org` for a URL. `python -m apkradar.cli batch-excel` exists: the
  `__main__` block ran before that command was defined.

- **docker.yml no longer pastes the dispatch input into a script.** The version typed
  into the form was substituted into bash, and from there into Python, in the job that
  holds the Docker Hub token. It arrives through `env:` now and has to look like a
  release tag; the unused `NORMALIZED` output went with it. A case reads every workflow
  for the pattern.

- **Shell scripts are LF on every clone.** With Git for Windows' `core.autocrlf=true`,
  `release.sh` came out as `set -euo pipefail\r` and bash refused it, which a bash on
  Linux reading that checkout reports as 23 failing release cases. `.gitattributes`
  now says `*.sh text eol=lf`, and a case asks git that it does.

### Changed

- **mailradar 2026.43 and cookieradar 2026.43 are now the floor.** The audit leans on their checks — SPF, DMARC and DKIM on the publisher's domain, the cookie sessions on its site — and both shipped the fixes from the same review today: a bare `all` read as `+all`, `redirect=` followed, the ten-lookup limit, TLS verified before the password is sent; `batch` surviving a 403, the accept selector no longer clicking "disagree". `pip install -U apkradar` brings them along.
- **The race with PyPI is closed rather than narrowed, and two stale defaults went with
  it.** This is the repository where the race was measured: on 2026-10-03 the Docker build
  failed with `No matching distribution found` at 16:31:36, **fifteen seconds after** the
  wait had reported the version available at 16:31:21. The poll runs on the runner; the
  multi-platform build resolves the index again, per platform, from whichever edge answers.
  Before the poll a fixed `sleep 60` lost the same race twice, on 2026-09-24 and
  2026-09-30. Nothing that waits can close it. Not asking does, so the image is built from
  the source the tag points at.

  The Dockerfile could not do that — it only knew how to install from the index — so it
  gained the `local`/`pypi` switch the other Radar have, with `local` as the default,
  `--only-binary :all:` on both branches, and the source copied in. Nothing is compiled
  while building this image: it is built for amd64 and arm64, and a dependency without an
  aarch64 wheel would be compiled under QEMU, which in a release means tens of minutes or
  an out-of-memory.

  Two defaults had rotted, and both published August's code without anything looking
  wrong: `ARG APKRADAR_VERSION=2026.9.1` in the Dockerfile, while this project was at
  2026.43, so `docker build .` built August; and `default: 'v2026.09.8'` on the rebuild
  dispatch, so the form arrived pre-filled with something that looked deliberate.

  The checkout now stands on the tag being built. That matters more here than in exeradar
  or cookieradar, where a smoke test compares the version in the image against the tag
  before anything is pushed: this workflow logs in, builds and pushes, so a checkout left
  on the default branch would have published `main`'s code under an old release's tag
  rather than failing.

  And the image is built on every push and pull request, not only when asked.
  `docker-build-check.yml` could not run on its own before — the Dockerfile needed a
  published version handed to it — so the only thing that built this image automatically
  was the workflow that publishes it, and the first attempt at a build was the one that
  released. Given a version it still reproduces that one from the index, which keeps
  `latest_pypi_version.py` in use rather than orphaned.

  That the file on PyPI can be installed, which the old arrangement proved by accident, is
  now checked on purpose in `publish.yml` after the upload — where a slow index delays a
  check instead of failing a build, and with no margin, because there is a single resolver
  there.

  Ten mutations hold all of this, and all ten fail: the image back on the index, the
  checkout off the tag, either stale default restored, the published file unchecked, a
  margin where there is one resolver, the build check no longer running on pull requests,
  the Dockerfile defaulting to `pypi`, the local branch compiling dependencies, and the
  licence label back to singular.

- **`release.sh` runs the suite after the bump, and refuses before committing.**
  The version is written as the script's first act, so a suite run *before* a
  release cannot see what the bump breaks. Twice — apkradar 2026.42 on 2026-10-03
  and 2026.43 on 2026-10-04 — `test_the_readme_states_the_version_it_was_captured_with`
  failed in CI, on `main`, with the tag already pushed, and was fixed by hand after
  the fact.

  The gate sits between writing the version and committing it, not after: a refusal
  then leaves the version file modified and nothing else touched, which is what
  somebody needs to see, and `git checkout` undoes it. A gate after the commit would
  have to undo a commit, and undoing is worse than not doing. A repository with no
  `tests/` is not held up by a suite it does not have.

  Three cases hold it, and the first was checked against the script without the gate:
  a failing suite stops the release with nothing committed, tagged or pushed; a
  passing one lets it through; and no `tests/` is not a failure.


## [2026.43] - 2026-10-04

### Changed

- **`release.sh` is cookieradar's, which is the one with tests.** This script had
  none, and that is why `git tag ${TAG}` with no message survived in it until it
  stopped the 2026.42 release on 2026-10-03: where `tag.gpgsign` is true a bare
  `git tag` is a signed tag, and a signed tag needs a message. cookieradar's suite
  would have caught it — it asserts `git cat-file -t <tag>` is `tag`, and a bare tag
  is lightweight, which resolves to `commit`.

  Porting those tests failed fourteen times and was right to. This script was 49
  lines against cookieradar's 88, and what it did not do is the point: **no CalVer
  validation at all** — its own usage line suggested `2026.09.4`, the month scheme
  abandoned on 2026-09-29, which under PEP 440 sorts *below* `2026.10`, and the
  script would have released it. No check of tags already on the remote, none of the
  branch, none that local main matches `origin/main`, and no refusal when the version
  asked for is the one already current.

  Two tests are new. The tag's message is asserted, not only that it is annotated.
  And a tag that cannot be made must leave the remote untouched — signing on with a
  signing program that does not exist, so `git tag -a` fails exactly where it failed
  in the incident. That one is the half that did the damage: main was pushed *before*
  the tag, so the bump reached the remote and the tag never did, leaving a version
  nothing pointed at and no workflow reacting, since they trigger on the tag. The tag
  is now made before anything is pushed and the push is atomic.

  Checked against the old order rather than assumed: three of the twenty-one fail.

## [2026.42] - 2026-10-03

### Removed

- **`CVE-2026-84782` out of `SECURITY-EXCEPTIONS.toml`; `CVE-2026-82560` kept on
  purpose.** The openssl entry was never an acceptance — it said so — but a
  rebuild: `patchradar debian CVE-2026-84782` reports it resolved in trixie at
  `3.5.7-1~deb13u3`, and the Dockerfile's `apt-get upgrade` picks that up at the
  next build. GitHub closed the alert at **2026-09-30T17:22:37Z**, this
  repository's republish, so the rebuild happened and the entry goes. Its return
  would mean the upgrade stopped taking, which is worth a build failing over.

  `CVE-2026-82560` is the counter-case and stays, which is not about how long it
  has been quiet — it has been quiet longer. Docker Scout stopped reporting it at
  2026-09-29T15:27:49Z, earlier and on its own, with nothing done to the image in
  between, while `patchradar debian CVE-2026-82560` on 2026-10-02 still reports
  perl no-dsa in trixie at `5.40.1-6+deb13u1`, no fix in any suite, Debian bug
  1148455. perl-base is still installed and still unfixed; only the reporting
  changed, and Scout has already changed its mind about this exact id once —
  which is why the gate reads closed alerts at all. The entry now says that.

  Checked by running `tools/security_exceptions.py` against this repository's live
  open and closed alerts rather than by inference: exit 0, with `CVE-2026-82560`
  the one settled entry it names. The same decision was taken in exeradar the same
  day, which is where the rule came from.

### Added

- **The hosts an APK carries in its code.** The domain list came from the package
  name, the Google Play listing and the manifest's deep links — none of which is
  where an application keeps the servers it talks to. Those are string literals in
  the DEX, and R8 leaves them alone: it renames classes and methods, so a release
  build says nothing about its dependencies, but the URLs survive verbatim.

  Auditing Breezy Weather 6.2.2 on 2026-10-02 is what prompted it. The manifest
  declared one deep link and the package name guessed one domain, while the DEX
  held 161 hosts — AccuWeather, NOAA, JMA, Baidu and Xiaomi among them. The report
  said "no extra-EU transfers", and it was right to: that check reads SDK
  packages, and a weather service reached over plain HTTP ships no SDK. The two
  builds of that release differ by this finding and by nothing else the tool
  measures — `standard` carries five hosts belonging to vendors APKRadar reports
  on, `freenet` carries none, and both score 80/100.

  `apkradar.hosts` reads the same DEX files the tracker search reads, in chunks so
  a large one never lands in memory whole, and `ScanResult` gains `dex_hosts` plus
  `dex_endpoints`, `dex_references` and `dex_vendor_hosts`.

  Three decisions hold the finding to what it can support:

  - **It changes no score.** A host in a literal is a host the code *can* reach,
    which is not traffic: an app offering fifty providers carries fifty endpoints
    and contacts the one configured, so a point per host would penalise choice.
    The report says "carried in the DEX — reachable by the code, not observed in
    traffic", and a test asserts the score is untouched by three endpoints
    including Xiaomi's.
  - **The hosts are not added to `get_all_domains`.** `--full` would otherwise run
    MailRadar, an SSL check and CookieRadar on 153 domains the app may never
    contact. A test pins that too, so it stays a decision rather than becoming a
    drift.
  - **Specification URIs are labelled, not dropped.** `www.w3.org` and
    `www.opengis.net` arrive as XML namespaces, which nothing dereferences. The
    reference set is a short one of standards bodies, licences and schemas;
    anything arguable stays an endpoint, because silently reclassifying an
    endpoint as documentation hides what the feature exists to show.

  Two ways of inventing a hostname are closed off, and they are the same mistake
  twice. A URL cut by a chunk boundary would yield its own prefix — `api.exam` out
  of `api.example.com`, which passes every DNS rule there is — so a match touching
  the end of a buffer is deferred to the next one, the last chunk's tail being read
  as final so nothing at the end of a DEX is lost. The host pattern also stops at
  the 253-character DNS limit, so a longer string left the regex holding a
  truncation of it, and a truncation that ends at a dot is a well-formed hostname
  that never existed: a match whose next byte could still belong to the host is
  refused. The second case was found by the test written for the first.

  Format strings (`https://%s/`), templates, single labels, IPv4 literals and
  malformed labels are refused; hosts are lowercased, deduplicated and sorted; the
  list stops at 500 and reports that it did.

- **The gate reads FIRST's forecast on the CVEs it already holds.** EPSS is indexed
  by CVE, and `SECURITY-EXCEPTIONS.toml` is the one surface in this repository that
  holds CVE ids: Docker Scout names its alerts by CVE, so every accepted finding
  already has an id, a written reason and a review date. The forecast is what those
  records lacked — "no fix in any suite" accepted until December is comfortable at
  an EPSS of 0.1% and is something else at 40%.

  The forecast changes no verdict. The gate fails on a blocking alert with no entry
  and on an entry past its date, and on nothing else: `exit_code` takes the
  forecasts and ignores them, so the signature says they were available and did not
  decide anything. Only ids that *are* CVE ids are looked up —
  `SNYK-DEBIAN13-GCC14-20386241` is CVE-2026-95619 and says so in its description,
  and reading prose is guessing. A CVE FIRST does not score prints "not scored by
  FIRST" rather than 0.0%, which is a real reading at the floor of the scale; FIRST
  unreachable prints nothing and the report is the one this script produced before.

  The accepted findings are listed on a **passing** run, worst first, because that
  is where somebody decides whether to renew a review date and nothing else prompts
  it.

  Ported from patchradar with its nineteen tests; `tools/security_exceptions.py` is
  shared by copy across the five, and all four copies were byte-identical before
  this.

- **The letter can carry its distribution terms: `apkradar send --tlp amber`.**
  The document goes to a company and describes an unpublished audit of its
  application; whether the recipient may forward it is the sender's decision, and
  until now there was no way to express one. TLP 2.0 is FIRST's standard for
  exactly that — the same body behind EPSS and the team directory — so
  `apkradar/tlp.py` is part of treating FIRST as a source these tools cite rather
  than consume.

  The label goes in two places, as FIRST's guidance for email asks: in front of
  the subject line, so it is read before the message is opened, and in a block at
  the top of the body saying what the recipient may do. The label is never
  translated — the letter is Italian and `TLP:AMBER+STRICT` stays as the standard
  writes it, because a recipient's mail rules match on the token — while the
  permission underneath it is in the language of the document.

  Four rules, and only the first is about spelling:

  - **`TLP:WHITE` is refused, not quietly mapped.** TLP 2.0 renamed WHITE to
    CLEAR in 2022; accepting it would put a label on a document that the current
    standard does not define. The refusal names the replacement, and it happens
    before the APK is opened — a typo is answerable without doing the work.
  - **AMBER and AMBER+STRICT say different things.** AMBER permits sharing with
    the recipient's clients, AMBER+STRICT stops at the organisation. They are the
    pair people conflate, and that difference is why +STRICT exists.
  - **An unmarked letter is unmarked, not CLEAR.** No `--tlp` means the sender
    said nothing about redistribution, and reading silence as unlimited permission
    would be the same mistake as reading an empty result list as "nothing is
    there". Verified by mutation: making `parse_optional(None)` return CLEAR fails
    three tests, two of them about the letter rather than the parser.
  - **The standard is cited with its version.** A label without one is a word:
    WHITE meant something in TLP 1.0 and AMBER+STRICT did not exist. The block
    names TLP 2.0 and links first.org, so the letter still reads correctly in five
    years.

  Forty-three tests, written before the code.

### Fixed

- **Mutation testing runs again: `also_copy` in `[tool.mutmut]`.** The Saturday
  run died in all five Radar on 2026-10-03, before a single mutant was tried, and
  the cause was the same one each time with a different victim — here, `tests/test_exceptions_epss.py` could not import `security_exceptions` from `tools/`.

  mutmut copies `source_paths` into `mutants/` and runs the suite from there,
  adding only `tests/`, `test/`, `setup.cfg`, `pyproject.toml` and `uv.lock` of its
  own accord. So every test that imports from `tools/` or `scripts/`, or reads a
  file at the repository root, found nothing — and since the stats phase runs the
  suite rather than merely collecting it, one such test killed the whole run.

  The list was verified rather than guessed. mutmut 3.8 refuses to run on Windows,
  so the `mutants/` tree was rebuilt by hand from mutmut's own copy rules —
  `configuration.py:184` and `utils/file_utils.py:66` — and the suite run inside it
  until it passed: **908 passed, 2 skipped, 52 subtests**.

  This is *not* the previous day's move to `ubuntu-26.04`: the failures are
  Python-level, inside a copied tree, and patchradar's instance dates from
  2026-09-26. The weekly cron is only what surfaced them all at once — the first
  firing since the tests that trip it were written.

- **The image Snyk scans has a fixed tag, so code scanning keeps one
  configuration for it.** It was built as `snyk-scan:${GITHUB_SHA}`, and Snyk
  Container writes its own automation id into the SARIF from the image reference it
  scanned — overriding the `category:` given to `upload-sarif`. So every commit
  minted a new code-scanning configuration that nothing could ever find again, and a
  pull request was told *"configurations present on refs/heads/main were not
  found"* and could no longer be shown which alerts it had introduced.

  Measured on 2026-10-02: apkradar had reached **32** such configurations and pull
  request #16 could not be diffed. The other four showed one each — the tag is
  identical in all five, and the difference is only that apkradar's image carries
  an extra target (`/usr/share/ca-certificates-java/1`) that Snyk reports under the
  image reference. The fix therefore goes in all five: the defect is there whether
  or not it has surfaced.

  The 32 already recorded stay listed until the stale configurations are deleted,
  which is a deletion of code-scanning data and not done here.

- **The gcc advisories are recorded, under each scanner's id.** CVE-2026-102010
  and CVE-2026-95619 reached this image on 2026-10-02. Snyk and Docker Scout give
  one flaw two ids and the gate matches by id, so one flaw needs two entries —
  zlib has been in that position since September. Both positions were read with
  `patchradar debian`: open in trixie for gcc-12 and gcc-14, no fix in any suite,
  no Debian bug.

  They were not written earlier in the day, when the same survey showed this
  repository with nothing missing: an entry that matches no alert fails the gate
  too, deliberately, so the record follows the scanners instead of anticipating
  them.

  `tests/docker/inspect.sh` now prints the gcc, g++, cpp, libgcc and libstdc++
  packages. The entries say libstdc++6 is what is installed and not the compiler,
  and that sentence had been asserted and never measured; a flaw in cc1 needs
  something to compile, and nothing in this image compiles anything.

- **A test was pinning Rich's output stream for every test that ran after it.**
  `test_the_console_is_flushed_even_when_the_body_raises` saved `cli.console.file`
  and assigned it back, which looks like a restore and is not: Rich's `file` is a
  property that falls back to `sys.stdout` when nothing was set, so writing the
  current value into it fixes that stream for good. Measured here on 2026-09-30:
  with the two files named explicitly in that order,
  `tests/test_hash_is_verifiable.py` asserted against an empty `result.output` —
  the whole report had gone to the terminal instead of the CliRunner's buffer. The
  suite was green only because of the order the files are collected in. The test
  builds a console of its own now and monkeypatches it in.

- **"App not found on Google Play" was three different answers.** `lookup()`
  wrapped the whole query in one `except Exception` and returned
  `available=False` for all of them: the store having no such listing, the store
  not answering at all — a timeout, a 429, a page that changed shape — and
  google-play-scraper not being installed. It then searched the web for
  "&lt;package&gt; removed banned Google Play Store" and printed the abstract as
  `removal_reason`, so a working app behind a slow connection could be reported
  as taken down, with a reason.

  `status` now says which of the three happened — `listed`, `not_listed`,
  `unknown` — the web abstract is fetched only when the store did answer "no",
  and it is printed as what it is: an unverified hint, from a search that will
  answer with a namesake or with Play policy in general if it has nothing better.
  `available` stays, as a property meaning `status == listed`.

  The store that answered is part of the answer, too.
  `google_play_scraper.app` defaults to `country="us", lang="en"`, which nothing
  said out loud, so an app published for Europe only answered "not found" from a
  shop it had never been in. The defaults are unchanged and now recorded in every
  result and printed with it, and `apkradar search --country it --lang it` asks
  another store.

  Measured rather than asserted: of the 147 rows in the app repository of
  2026-09-29, 21 were recorded as absent from Play, and all 21 are absent from the
  Italian store as well as the American one — every one of them the store
  answering `App not found(404).` rather than failing. So on that corpus the
  hidden locale changed nothing and the collapse hid nothing. The distinction is
  made because the code could not have told the difference if it were there, which
  is a different claim from having caught it doing so.

- **Reading the advertising ID is no longer reported as serving advertising.**
  `com.google.android.gms.ads.identifier.AdvertisingIdClient` is the call that
  reads the advertising ID. It ships in play-services-ads-identifier, which
  arrives with measurement, analytics, basement and a long list of libraries that
  have nothing to do with advertising — so the DEX search for
  `Lcom/google/android/gms/ads/` found it in applications that had never
  displayed an advertisement.

  The signature table had one entry for that whole prefix, named "Google Ads",
  and `SDK_DOMAINS` hung `googleadservices.com` and `doubleclick.net` on it. Those
  domains are audited and then named in the letter sent to the publisher, so the
  outcome was a written allegation that the app talks to DoubleClick, drawn from
  evidence that it can read an identifier. Understating a report is one kind of
  mistake; putting a false statement about somebody's traffic in a signed letter
  is another.

  `scanner.SIGNATURE_EXCEPTIONS` now narrows a signature against sub-packages
  that mean something else, in the manifest and in the DEX alike, and the
  identifier is reported under its own name — "Google advertising ID
  (AdvertisingIdClient)". The finding itself was never in doubt and keeps its
  place: the `AD_ID` permission is in `SENSITIVE_PERMISSIONS`, and an online
  identifier is what art. 4(1) and recital 30 are about. AdMob is still detected,
  from any of its hundreds of classes that are not under `ads/identifier/`.

  `extract_sdk_domains` also matched with `prefix in package`, a substring test
  on a package name, which is how `com.appsflyerish.sdk` would have collected
  AppsFlyer's domain. It is segment-aware now, the same rule the scanner uses.
  Eleven tests, including one that walks a class descriptor across the read
  boundary at forty-eight offsets: the word that says "identifier" is exactly the
  part that a short overlap would have cut off.

- **GDPR art. 9 is no longer cited for permissions that are not special
  categories.** Every one of the twenty-eight entries in
  `SENSITIVE_PERMISSIONS` was mapped to art. 9 — storage read, calendar, device
  accounts, the advertising identifier — and that citation went into the letter
  addressed to a data protection officer, in the heading of section 2:
  "PERMESSI SENSIBILI — art. 5(1)(c), 9 GDPR".

  Art. 9(1) is an exhaustive list: racial or ethnic origin, political opinions,
  religious or philosophical beliefs, trade union membership, genetic data,
  biometric data processed *for the purpose of uniquely identifying* a natural
  person, health, sex life and sexual orientation. A letter that cites it for a
  storage permission gives its reader something to dismiss in one line, ahead of
  the findings that hold — the trackers, the extra-EU transfers, the
  undisclosed permissions.

  Two of them were worth naming in the code, because they look like art. 9 and
  are not. **Location** can *reveal* a special category by inference, which is a
  property of a purpose and a pattern rather than of the permission, and this
  audit reads a manifest. **An on-device biometric unlock** — `USE_BIOMETRIC`,
  `USE_FINGERPRINT` — asks Android to authenticate: the matching happens in the
  operating system, the template never leaves the secure hardware, and the app
  receives a boolean, so there is no biometric data being processed to identify
  anybody.

  What is left is health data: `BODY_SENSORS`, `ACTIVITY_RECOGNITION`, and Health
  Connect records matched by their `android.permission.health.` prefix so that
  adding one later cannot quietly inherit the old behaviour. Sensitive
  permissions now cite art. 5(1)(c) and art. 6, which apply to all of them, and
  art. 9 appears as a separate finding — phrased as a question about the purpose,
  with the condition named, because the purpose is exactly what a manifest does
  not state.

  `BODY_SENSORS` was also described as "biometric sensors", which is what it
  reads like and not what it gives; it now says "vital signs (heart rate)". Ten
  tests were added, including one that reads the whole permission table and
  asserts which entries may cite art. 9.

- **The Docker build no longer races its own publish.** `docker.yml` and
  `publish.yml` both fire on the tag push, in parallel, and the Dockerfile
  installs `apkradar==<new version>` from PyPI. A fixed `sleep 60` stood in for
  the wait and lost that race twice: 2026.9.32 on 2026-09-24, two failures, and
  v2026.41 on 2026-09-30, one at `Dockerfile:24`.

  Both were reported as `No matching distribution found for apkradar==<version>`,
  listing versions up to the *previous* release — which reads as a failed
  publish, while PyPI already held the files and only the index had not caught
  up. Re-running the job alone was enough both times, and establishing that cost
  a detour on each occasion.

  `.github/scripts/wait_for_pypi.sh` now polls with pip itself, which is what the
  Dockerfile uses and what the index answers for, for up to ten minutes. It runs
  *after* the version is extracted rather than before, because the tag is
  `v2026.41` while the distribution is `2026.41` and `==v2026.41` is not a
  version pip can ever find — where the `sleep` sat, there was nothing to wait
  for by name. Ported from cookieradar, which has polled since 2026-09-24, with
  its tests: `tests/test_ci_scripts.py` drives the script with a fake pip and
  pins where the step sits, what version it is given, and that nothing in the
  workflow waits by sleeping again.

### Changed

- **The CI runners are pinned to `ubuntu-26.04`, and the benchmarks job is pinned
  to `ubuntu-24.04` because CodSpeed cannot run on 26.04.** `ubuntu-latest` was
  Ubuntu 24.04 — read off a live run on 2026-10-02, image `ubuntu24/20260927.320` —
  and GitHub moves that label on its own schedule, so the choice was between finding
  out what breaks on a branch or finding out later on `main` at a moment nobody
  picked.

  Something did break, which is the whole value of having asked: `CodSpeedHQ/action`
  v5 fails on 26.04 with `##[error]Unsupported system`. `mode: simulation` was
  already set and the action was pinned, so it is the image and nothing else. Every
  one of the five Radar runs CodSpeed, so every one of them would have broken the
  same way the day the label moved by itself.

  That job is pinned to **24.04 rather than left on `ubuntu-latest`**: left there it
  keeps working right up to the day the label moves and then fails on `main`. 24.04
  is supported until April 2029, and a comment beside it says to try 26.04 again now
  and then, because nothing here will notice when CodSpeed adds support.

  The risk surface was measured before anything changed — no `apt-get` and no `sudo`
  in any workflow, Python from `actions/setup-python` at explicit versions, no
  `container:` or `services:` jobs — and the Docker path was checked on its own by
  dispatching `docker-build-check.yml` against the branch, which succeeded on image
  `ubuntu26/20260927.149`.

  What pinning costs: nothing bumps it for you. Dependabot updates action versions,
  not `runs-on`.

- **ruff now lints `tools/` as well, because it never did.** Every one of the five
  Radar lints its package and its tests and stops there, which left
  `tools/security_exceptions.py` outside the check — the script that refuses a build
  over an unexplained alert had never been seen by the linter that gates the build.
  Found on 2026-10-02 by running ruff over the whole tree by hand while working on
  something else, which is not a way of finding things that scales.

- **The Italian comments are in English**, in `tests/test_shutdown_flush.py` — the
  subprocess script included — and `tests/test_hash_is_verifiable.py`.

## [2026.41] - 2026-09-29

### Fixed

- **The report no longer ends with a traceback.** Rich wraps `sys.stdout` in a
  `FileProxy` while a spinner runs and restores the stream without flushing it, so
  a partial line sat in that buffer until the proxy was garbage-collected — often
  during interpreter shutdown, where the message is
  `ImportError: sys.meta_path is None`. It appeared after a completed analysis, on
  a terminal only, and looked like the software failing at the worst possible
  moment. Every spinner now flushes both streams before it stops.

- **The SHA256 is shown whole, or it cannot be verified.** The digest was
  truncated in both the terminal report and the Excel export, including under
  `--full`. A hash that cannot be compared against another copy of the file is
  decoration: whoever reads an APK's digest is reading it in order to check it.
  The Excel column widens to 70 when a value reaches 64 characters.

- **Each domain is analysed once.** Two loops over the full-stack domains meant a
  domain could be reported twice in the same audit, which reads as two findings
  where there is one.

- **The publisher's domain is probed over https first.** `looks_parked` requested
  `http://domain` in cleartext, and the body of that response decides whether a
  report says a publisher's domain is for sale — on that path anyone can insert a
  for-sale marker. https first, http only after it fails: a real site is never
  asked over cleartext, and a parked domain with no certificate for its own name
  is still found, which is what the fallback is for. Measured against nine real
  domains on 2026-09-29: no verdict changed, and python.org, example.com and
  maksimtech.com moved to https with the same answer.

### Added

- **A CI gate that refuses.** Every other security workflow reports: `snyk.yml`
  carries `continue-on-error`, CodeQL and Docker Scout upload SARIF, and
  SonarCloud decides its quality gate after the job has already succeeded. On
  2026-09-29 all of them were green while twelve high-severity alerts were open.
  `security-posture.yml` reads what they published and fails when a blocking
  finding has nobody's name against it; `SECURITY-EXCEPTIONS.toml` records the
  accepted ones, each with a reason and a review date. `sonarcloud.yml` now waits
  for its own quality gate, without which a red gate is a green job.

### Changed

- The prose is in English throughout. The DPO letter and the quoted law stay in
  Italian, because that is the language they are read in.

## [2026.40] - 2026-09-26
### Changed

- **Baseline: the five Radar restart from a common number.** They had drifted to
  .32, .12, .11, .6 and .3 of the same generation, which left the shared part of
  the version meaning nothing at all. The highest count in the suite was taken,
  rounded up for headroom, and every Radar starts again from 2026.40 — a jump
  for most of them, and a number that means the same thing in all five.

  From here the count belongs to each Radar again, and something urgent gets a
  third segment on top: 2026.40.1 before 2026.41, the way a suite has always
  done it. 2026 is a settling year; from 2027 the count moves when the code
  moves.


### Added

- **The app itself is now a third witness on who publishes it.** Two sources
  named the publisher's domain and neither could check the other: the reverse-DNS
  of the package name and Play's `developerWebsite` are both written by whoever
  built the app, so when they agreed the report called the domain established on
  the strength of one party saying the same thing twice. The package is the one
  source that is not a declaration. `apkradar/content.py` asks it a single
  question about a single host — does this package name it, and does the mention
  look deliberate — and deliberately cannot answer with a domain of its own, so
  it can corroborate a candidate and never introduce one.

  Deliberate means the app points at a page of the host that describes the
  relationship (`/privacy`, `/informativa`, `/terms`, `/legal`) or names it at
  least three times. One bare occurrence stays a coincidence.

  Measured on three real apps: 112 Where ARE U names `where.areu.lombardia.it`
  nine times including the URL of its privacy notice, and `beta80group.it` — the
  software house that built it — not once, so the art. 32 letter now goes to the
  agency rather than to its supplier. On abc 123 Tracing neither candidate
  appears at all, which is the honest outcome for an app that says nothing about
  itself: nothing established, no letter.

  The corroboration never applies to the package-name guess. Corroborating that
  with the contents of the APK is the developer agreeing with themselves.

- `provenance` gains `corroborated`, printed as "from Google Play listing, and
  the app points at it". Nothing that was established before stops being
  established.

### Fixed

- **Seven audit defects, each reproduced on a real APK before being fixed.** Two
  of the three artifacts are byte-identical to the ones in the report and the
  Play listings were read live. Which domain belongs to the publisher: reversing
  the package name gives whoever *built* the app — `it.Beta80Group.whereareu`
  gives a software house for an app published by a regional health agency — and
  `developerWebsite` is not authoritative either, since for one app it is a
  Zendesk helpdesk tenant whose mail posture is Zendesk's. Both are consulted
  now, platform tenants are dropped, the listing wins over the guess, and at most
  one domain is ever analysed as the publisher's. A guess is never presented as a
  fact, and a domain that was set aside is not printed at all: it belongs to a
  third party.

- **A domain that is for sale is never audited.** `gameitech.com`, the
  reverse-DNS of a children's app, redirects to a for-sale lander; a score of
  0/100 there is the posture of a parking page, and anyone may buy the name after
  a report quoting it is written.

- **The README example renders the way a real terminal shows it.** The tables had
  square corners because the block was generated on a console reporting
  `legacy_windows=True`, which substitutes the box characters `box.ROUNDED` asks
  for. It is now rendered through a console the test declares — 80 columns, no
  colour, `legacy_windows=False` — so the same bytes come out on any machine.

## [2026.09.32] - 2026-09-24

### Fixed
- **`apkradar batch` reads its list of APKs as UTF-8.** It used a bare
  `open(file)`, so the locale chose the encoding: a UTF-8 list of paths was read
  correctly on Linux and wrongly on a Windows console — and the path that came
  back would not open, while the run reported it as though it had. Three more
  defects in the same four lines: a byte order mark, which Notepad writes by
  default, became part of the first path and that path then "did not exist"; an
  `OSError` that is not `FileNotFoundError` — a directory, a permission —
  escaped as a traceback instead of a message; and `#` was tested against the
  unstripped line, so an **indented comment was treated as an APK path**.
- **A peer that presents no TLS certificate is reported as such.**
  `getpeercert()` answers `None` in that case, and indexing it raised
  `TypeError`, which the bare `except` turned into `"error"`: the right outcome
  reached by the wrong road. The `verify_code` attribute is also validated
  before it is used as a dictionary key.
- **An unverifiable law now says what it costs.** The report warned that an act
  could not be fetched, and separately printed `SHA256: non disponibile` against
  each citation, with nothing joining the two — so a missing hash read as a
  defect in the hashing. It is not: with no verified text there is nothing to
  hash, and printing one anyway would assert a verification that never happened.
- **`APKRADAR_HOME` is no longer taken literally.** `~/cache` made a directory
  named `~`, a relative value followed the working directory so the cache
  stopped being one cache, and `"   "` became a directory name.
- The Excel export no longer builds a list of transfer entity names on every row
  of every sheet and discards it.

### Changed
- ruff, mypy, hypothesis and mutmut are development dependencies, with a
  `Quality` workflow running ruff and mypy on every push and pull request, and a
  weekly, non-blocking mutation run.
- The suite gains eleven properties checked against generated input, and a
  contract test that refuses any code letting the locale choose a text
  encoding.
- **Every string the tool writes itself is now in English**, which the
  CHANGELOG already was. The report's section is `Provisions applied` rather
  than `Norme applicate`, and finding titles, scope notes, evidence lines and
  the release script's messages follow. Two things stay Italian on purpose: a
  provision's quoted text, which is fetched from the official Italian version of
  each act and hashed — translating it would change every SHA-256 in every cache
  — and `templates/dpo_letter_it.txt`, a formal letter addressed to an Italian
  data protection officer.

## [2026.09.31] - 2026-09-19

### Added
- `audit` ends with a "Provisions applied" section: each finding cites the legal
  provisions it concerns, with the SHA-256 of the exact text applied and the
  date of that wording. The text is downloaded on every audit and cached in
  `~/.apkradar/law_cache.json` (`APKRADAR_HOME` moves the folder); a changed
  text is reported with its previous hash. Offline the cached copy is cited,
  or "SHA256: non disponibile". A failed law check never fails the audit.
  - GDPR (EUR-Lex): trackers → art. 5(1)(a) and 6; extra-EU transfers →
    art. 46; trackers persisting after rejection (`--full`) → art. 7;
    sensitive permissions → art. 9.
  - Directive (EU) 2019/770 on digital content (EUR-Lex): trackers →
    art. 8(1)(b), to be checked against the app's privacy policy.
  - Italian Consumer Code, D.Lgs. 206/2005 (Normattiva, text in force):
    sensitive permissions → art. 49, information for distance contracts, to be
    checked against the information the app gives before download.

## [2026.09.30] - 2026-09-18

### Added
- `apkradar --version` prints `APKRadar <version>` and exits with code 0.

### Fixed
- Firebase Crashlytics is now detected. Only the legacy Fabric package
  (`com.crashlytics`) was recognised, so apps using the current SDK
  (`com.google.firebase.crashlytics`) reported no Crashlytics tracker. Apps
  containing both are listed once.
- `batch-excel` without `--output` now writes the report next to the input as
  `<name>_report.xlsx`. Previously the file name was malformed
  (`registro.xlsx` → `registro_report_report.xlsxx`), a `.xls`/`.xlsx`
  sequence in a folder name was rewritten too, and an input with an uppercase
  extension (`REGISTRO.XLSX`) was overwritten by the report.

## [2026.09.29] - 2026-09-17

### Fixed
- **Tracker false negatives eliminated.** SDKs that declare no manifest
  component (Firebase Analytics, AppsFlyer, Facebook App Events) were never
  detected, because the scanner only inspected manifest components. The
  scanner now also searches the APK's DEX files for class descriptors
  (e.g. `Lcom/appsflyer/`), only for signatures the manifest did not already
  match. DEX files are streamed in 4 MB blocks with overlap, so a large DEX is
  never loaded into memory in full, and an unreadable DEX never fails the scan.
- Firebase Analytics is now also detected through
  `com.google.android.gms.measurement`.
- **Extra-EU transfers for SDKs found only in the code.** Extra-EU vendors were
  matched against manifest components only, so an SDK detected in the DEX files
  (e.g. AppsFlyer, Firebase Analytics) did not report its vendor. The vendor of
  every detected SDK is now reported as an extra-EU transfer.
- **One entry per SDK.** When several signatures identify the same SDK (Firebase
  Analytics via `com.google.firebase.analytics` and
  `com.google.android.gms.measurement`), it is listed once and counted once in
  the score, instead of once per matching signature.
- `batch-excel`: rows with a package name but no APK path are no longer counted
  as failed audits. They are marked `SKIPPED` with an empty score, reported in a
  summary line, and no longer cause exit code 1.

### Changed
- `render_letter()` no longer accepts the unused `ssl_expiry` parameter. The
  expiry date is still shown in the CLI output.

## [2026.09.28] - 2026-09-16

### Security
- Rich markup injection: all external data printed by the CLI (app names, file
  paths, domains, Play Store fields, CookieRadar errors, search queries, Excel
  rows) is now escaped, so crafted values can no longer inject console markup.
- Excel formula injection (CSV/formula injection, OWASP): string values written
  to Excel reports are always stored as text, and values starting with `=`,
  `+`, `-`, `@`, tab or carriage return also get Excel's quote prefix, so they
  stay text even after editing or CSV export.

### Changed
- CodSpeed benchmarks: action upgraded from v3 to v5, mode switched from
  `walltime` to `simulation`.

## [2026.09.27] - 2026-09-16

### Security
- SMTP delivery of DPO letters now verifies the server certificate and hostname
  (both SMTPS on port 465 and STARTTLS) before sending credentials.

### Fixed
- **Tracker false positives eliminated.** Components were truncated to 3-4
  package segments and matched with a bidirectional substring test, so a
  generic prefix such as `com.google.android` matched
  `com.google.android.gms.analytics` and reported trackers the app does not
  contain. Matching is now segment-aware: a component matches a signature only
  if it is that package or lives under it. The same fix applies to extra-EU
  transfer detection.
- A failed scan now scores 0 instead of being scored as a clean app. `audit`
  exits with code 1 on a failed scan; `batch` and `batch-excel` report how many
  scans failed and exit with code 1.
- `send` refuses to generate or send a DPO letter when the scan failed.
- SSL status is classified from the OpenSSL verification code: `expired`,
  `hostname_mismatch`, `self_signed`, `unknown_ca`, `invalid`, `timeout`,
  `error`. Previously any verification failure was reported as "expired", and
  `send` reported any other error as "valid".
- DPO letter, technical measures section: the MailRadar score is described as
  inadequate only when it is below 60; SSL is stated as an issue only for
  expired, self-signed or unknown-CA certificates (a hostname mismatch is
  excluded, since the publisher domain is inferred from the package name).

## [2026.09.26] - 2026-09-15

No functional changes (test coverage raised to 89%).

## [2026.09.25] - 2026-09-15

### Fixed
- Added the missing `openpyxl` runtime dependency required by the Excel
  features.

## [2026.09.24] - 2026-09-15

No functional changes (Excel module tests).

## [2026.09.23] - 2026-09-15

### Added
- Excel input/output and the `batch-excel` command.

## [2026.09.22] - 2026-09-15

### Fixed
- Added the missing `google-play-scraper` runtime dependency required by the
  `search` command.

## [2026.09.21] - 2026-09-15

No functional changes (search command tests).

## [2026.09.20] - 2026-09-15

### Changed
- Removed the old `search.py` module, replaced by `search_cmd.py`.

## [2026.09.19] - 2026-09-15

### Added
- `search` command.
- `--verbose` flag for full stack analysis.

### Changed
- CI: `SonarSource/sonarqube-scan-action` bumped from v5 to v6.

## [2026.09.18] - 2026-09-14

### Added
- Domain extraction from bundled SDKs and multi-domain full stack analysis.

### Fixed
- Removed `asyncio_mode` from the pytest configuration.

## [2026.09.17] - 2026-09-12

No functional changes.

## [2026.09.16] - 2026-09-12

No functional changes.

## [2026.09.15] - 2026-09-12

### Fixed
- Benchmarks rewritten as stable, instrumentation-friendly tests.

## [2026.09.14] - 2026-09-12

### Changed
- CI: `pytest-timeout` added to all workflows.

## [2026.09.13] - 2026-09-12

### Changed
- Default pytest timeout of 30 seconds.

## [2026.09.12] - 2026-09-12

### Security
- SSL certificate check enforces TLS 1.2 as the minimum protocol version
  (CodeQL `py/insecure-protocol`).

## [2026.09.11] - 2026-09-12

### Added
- `send`: NOYB support.

### Changed
- `send`: universal DPO letter template.

## [2026.09.10] - 2026-09-12

### Added
- `send`: SSL certificate check and MailRadar integration.

## [2026.09.9] - 2026-09-12

### Added
- `send` command to generate and deliver GDPR letters to the DPO.

## [2026.09.8] - 2026-09-12

### Fixed
- Release pipeline waits 60 seconds for PyPI propagation before the Docker
  build.

## [2026.09.7] - 2026-09-12

No functional changes (extractor and utils edge case tests).

## [2026.09.6] - 2026-09-12

### Changed
- `package_to_domain` detects generic package segments and extracts deep
  links.

## [2026.09.5] - 2026-09-12

### Added
- APK format shown in the audit output.

### Fixed
- Full stack analysis uses `total_score` and `grade` from MailRadar's
  `DomainReport`.

## [2026.09.4] - 2026-09-12

### Added
- XAPK (APKPure) and APKM (APKMirror) bundle support via the extractor module.

## [2026.09.3] - 2026-09-12

### Fixed
- Full stack analysis uses `analyze_domain` from MailRadar and `asyncio.run`
  for CookieRadar.

## [2026.09.2] - 2026-09-12

### Added
- `--full` flag: full stack analysis with MailRadar and CookieRadar.

### Fixed
- Benchmarks excluded from the default pytest run.

## [2026.09.1] - 2026-09-12

### Added
- Initial APKRadar CLI.
- Scanner with tracker detection, sensitive permissions analysis and extra-EU
  transfer detection.
- Dockerfile and `SECURITY.md`.
- CI/CD pipeline: tests, PyPI publish, Docker image, security scans,
  SonarCloud, Codecov and CodSpeed benchmarks.

### Changed
- GitHub Actions bumped: `actions/checkout` 4→7, `actions/setup-python` 5→7,
  `docker/login-action` 3→4, `docker/build-push-action` 6→7,
  `softprops/action-gh-release` 2→3.

### Fixed
- Docker image no longer depends on `openjdk`, which is not available on
  Debian Trixie.
- `.github` and `Dockerfile` excluded from SonarCloud analysis.

[Unreleased]: https://github.com/maksimtech/apkradar/compare/v2026.50.2...HEAD
[2026.50.2]: https://github.com/maksimtech/apkradar/compare/v2026.50.1...v2026.50.2
[2026.50.1]: https://github.com/maksimtech/apkradar/compare/v2026.50...v2026.50.1
[2026.50]: https://github.com/maksimtech/apkradar/compare/v2026.49...v2026.50
[2026.49]: https://github.com/maksimtech/apkradar/compare/v2026.48.1...v2026.49
[2026.48.1]: https://github.com/maksimtech/apkradar/compare/v2026.48...v2026.48.1
[2026.48]: https://github.com/maksimtech/apkradar/compare/v2026.47...v2026.48
[2026.47]: https://github.com/maksimtech/apkradar/compare/v2026.46...v2026.47
[2026.46]: https://github.com/maksimtech/apkradar/compare/v2026.45...v2026.46
[2026.45]: https://github.com/maksimtech/apkradar/compare/v2026.44.1...v2026.45
[2026.44.1]: https://github.com/maksimtech/apkradar/compare/v2026.44...v2026.44.1
[2026.44]: https://github.com/maksimtech/apkradar/compare/v2026.43...v2026.44
[2026.43]: https://github.com/maksimtech/apkradar/compare/v2026.42...v2026.43
[2026.42]: https://github.com/maksimtech/apkradar/compare/v2026.41...v2026.42
[2026.41]: https://github.com/maksimtech/apkradar/compare/v2026.40...v2026.41
[2026.40]: https://github.com/maksimtech/apkradar/compare/v2026.09.32...v2026.40
[2026.09.32]: https://github.com/maksimtech/apkradar/compare/v2026.09.31...v2026.09.32
[2026.09.31]: https://github.com/maksimtech/apkradar/compare/v2026.09.30...v2026.09.31
[2026.09.30]: https://github.com/maksimtech/apkradar/compare/v2026.09.29...v2026.09.30
[2026.09.29]: https://github.com/maksimtech/apkradar/compare/v2026.09.28...v2026.09.29
[2026.09.28]: https://github.com/maksimtech/apkradar/compare/v2026.09.27...v2026.09.28
[2026.09.27]: https://github.com/maksimtech/apkradar/compare/v2026.09.26...v2026.09.27
[2026.09.26]: https://github.com/maksimtech/apkradar/compare/v2026.09.25...v2026.09.26
[2026.09.25]: https://github.com/maksimtech/apkradar/compare/v2026.09.24...v2026.09.25
[2026.09.24]: https://github.com/maksimtech/apkradar/compare/v2026.09.23...v2026.09.24
[2026.09.23]: https://github.com/maksimtech/apkradar/compare/v2026.09.22...v2026.09.23
[2026.09.22]: https://github.com/maksimtech/apkradar/compare/v2026.09.21...v2026.09.22
[2026.09.21]: https://github.com/maksimtech/apkradar/compare/v2026.09.20...v2026.09.21
[2026.09.20]: https://github.com/maksimtech/apkradar/compare/v2026.09.19...v2026.09.20
[2026.09.19]: https://github.com/maksimtech/apkradar/compare/v2026.09.18...v2026.09.19
[2026.09.18]: https://github.com/maksimtech/apkradar/compare/v2026.09.17...v2026.09.18
[2026.09.17]: https://github.com/maksimtech/apkradar/compare/v2026.09.16...v2026.09.17
[2026.09.16]: https://github.com/maksimtech/apkradar/compare/v2026.09.15...v2026.09.16
[2026.09.15]: https://github.com/maksimtech/apkradar/compare/v2026.09.14...v2026.09.15
[2026.09.14]: https://github.com/maksimtech/apkradar/compare/v2026.09.13...v2026.09.14
[2026.09.13]: https://github.com/maksimtech/apkradar/compare/v2026.09.12...v2026.09.13
[2026.09.12]: https://github.com/maksimtech/apkradar/compare/v2026.09.11...v2026.09.12
[2026.09.11]: https://github.com/maksimtech/apkradar/compare/v2026.09.10...v2026.09.11
[2026.09.10]: https://github.com/maksimtech/apkradar/compare/v2026.09.9...v2026.09.10
[2026.09.9]: https://github.com/maksimtech/apkradar/compare/v2026.09.8...v2026.09.9
[2026.09.8]: https://github.com/maksimtech/apkradar/compare/v2026.09.7...v2026.09.8
[2026.09.7]: https://github.com/maksimtech/apkradar/compare/v2026.09.6...v2026.09.7
[2026.09.6]: https://github.com/maksimtech/apkradar/compare/v2026.09.5...v2026.09.6
[2026.09.5]: https://github.com/maksimtech/apkradar/compare/v2026.09.4...v2026.09.5
[2026.09.4]: https://github.com/maksimtech/apkradar/compare/v2026.09.3...v2026.09.4
[2026.09.3]: https://github.com/maksimtech/apkradar/compare/v2026.09.2...v2026.09.3
[2026.09.2]: https://github.com/maksimtech/apkradar/compare/v2026.09.1...v2026.09.2
[2026.09.1]: https://github.com/maksimtech/apkradar/releases/tag/v2026.09.1
