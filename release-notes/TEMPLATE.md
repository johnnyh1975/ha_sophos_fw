# How to write release notes

From 1.4.0b3 on, release notes follow this form, taken from Roomba+.
Earlier notes stay as they are. The release workflow publishes
`release-notes/v<version>.md` as the body of the GitHub release, so:

- **Links are absolute** (`https://github.com/johnnyh1975/ha_sophos_fw/...`);
  a relative link does not work on the release page.
- **Leave out a section with nothing in it.**
- **Each point starts with what changes for the user, in bold**, then in
  brackets who it applies to, who found or built it, and the issue or
  pull request. The explanation follows: what was wrong or is new, what
  the user sees now, what to do if anything.
- **What a user must do goes into [docs/UPGRADING.md](../docs/UPGRADING.md)**
  as well, and the intro links there.
- **Tested says who tested what on which firewall** (model, SFOS version,
  Home Assistant version), and what ran only against the test fakes.

Copy everything below the line into `release-notes/v<version>.md`.

---

# Sophos Firewall X.Y.Z

Needs **Home Assistant 2025.8** or newer. Nothing to do when updating:
[upgrade notes](https://github.com/johnnyh1975/ha_sophos_fw/blob/main/docs/UPGRADING.md).

<!-- For a beta, instead of the first sentence above: -->
**A beta.** HACS offers it only to those who have turned on beta versions
for this integration. Everything from
[X.Y.Zb1](https://github.com/johnnyh1975/ha_sophos_fw/releases/tag/vX.Y.Zb1)
applies.

<!-- Only when an update needs something from the user: -->
**One thing to check:** what the user has to change, in one or two
sentences. The upgrade notes say it in detail.

<!-- For a beta, what should be tried on a real firewall: -->
**Testing wanted:**

- **Owners of an XGS appliance:** what to try and what should happen.

One or two sentences, or a short list, on what this version is about.

---

## New

- **What the user can do now.** (Applies to: all / with SNMPv3 / with
  *Allow changes* / XGS, @user,
  [#n](https://github.com/johnnyh1975/ha_sophos_fw/pull/n)) What it does,
  where to find it, what it needs.

## Changed

- **What behaves differently now.** (Applies to: …,
  [#n](https://github.com/johnnyh1975/ha_sophos_fw/pull/n)) What it was
  before, what it is now, and why.

## Fixed

- **What works now that did not.** (Applies to: …, reported by @user,
  [#n](https://github.com/johnnyh1975/ha_sophos_fw/issues/n)) What went
  wrong, the cause, what the user sees now.

## Security

- **What is better protected now.** (Applies to: …,
  [#n](https://github.com/johnnyh1975/ha_sophos_fw/pull/n)) What it
  protects against.

## Tested

- **@user**, model, SFOS version, Home Assistant version:
  - what was tried, and what happened.
- **Only against the test fakes:** what no one has tried on a real
  firewall yet.

## Known issues

- **What still goes wrong.** (Applies to: …) What the user sees, how to
  live with it, and the issue that tracks it.

## Under the hood

- **What changed for contributors, the CI or the release.**

**Full Changelog**: vA.B.C...vX.Y.Z
