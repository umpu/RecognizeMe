<div align="center">
  <p>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/app-icon-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="docs/app-icon-light.png">
      <img src="docs/app-icon-light.png" alt="RecognizeMe App Icon" width="144" height="144">
    </picture>
  </p>
  <h1 align="center">RecognizeMe</h1>
  <p><strong>English</strong> | <a href="README.zh-Hans.md">简体中文</a> | <a href="README.md">Русский</a></p>
  <p>
    <a href="https://trendshift.io/repositories/392214?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-392214" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/392214/daily?language=Swift" alt="RyouDYFZ%2FRecognizeMe | Trendshift" width="250" height="55"/></a>
  </p>
</div>

RecognizeMe recognises your face and types your saved login password instead of making you enter it. Everything runs on this Mac — no cloud, no accounts.

- **Lock screen** — a HUD drops out of the notch, the camera checks your face and the password is typed in.
- **System password dialogs** — installers, System Settings, administrator prompts, Keychain: glance at the camera instead of typing.
- **`sudo` in Terminal** — optional, installed separately: `sudo` skips the password when it recognises you.

Recognition, anti-spoofing and template storage stay local: no frames and no biometrics leave the machine.

> **This is a fork of [RyouDYFZ/RecognizeMe](https://github.com/RyouDYFZ/RecognizeMe).** Builds are signed with the maintainer's Personal Team and are **not notarized**, so allow the app in **System Settings** → **Privacy & Security** (or right-click → Open) when installing. What changed and how it works — see “In detail” below.

## What you need

An Apple Silicon Mac with a built-in camera running macOS 15 or later. macOS 26 is not required: the app was built and verified live on macOS 15.8.1 with Xcode 26.3, and the deployment target is 15.0. On macOS 26 and later the enrollment ring and setup buttons use native Liquid Glass, on macOS 15 a matching translucent fallback; recognition itself is unaffected.

## Installation

Download the `.pkg` from the [Releases page](https://github.com/RyouDYFZ/RecognizeMe/releases) and run the installer. It places two bundles on your Mac:

- `/Applications/RecognizeMe.app` — the background lock-screen agent and setup window;
- `/Library/PreferencePanes/RecognizeMe.prefPane` — the pane under **System Settings** > **RecognizeMe**.

On a fresh install the setup window opens automatically. Upgrades keep your face templates and Keychain password and restart the background agent.

## First-time setup

1. Enable **Start RecognizeMe automatically at login** if you want it running after a reboot.
2. Grant **Camera** and **Accessibility** permissions.
3. Save your macOS login password to the local Keychain.
4. Enroll your **Primary Face** by following the on-screen head-pose ring. You can add one **Alternate Face** later — for example, with glasses or in different lighting.

## Everyday use

When your Mac locks, RecognizeMe checks permissions, the face template and the Keychain password, then starts the camera. On a match it types the password into the `loginwindow` field character by character and presses Return. On a stranger it shakes the HUD and keeps scanning; no face in view does not count as a failed attempt, and the camera stops after the idle timeout.

**Delay unlock after locking screen** is on by default: locking the Mac manually while seated does not unlock it right back — step away (1.5 s without a face) and return, or press a key or click the mouse. Waking from sleep and dismissing the screen saver unlock immediately.

With **Authorization Prompts** enabled the same HUD appears above a system password dialog: installing software, unlocking a keychain, approving a system change. Only the frontmost Apple `SecurityAgent` window with an empty password field is served; closing the dialog, locking the screen or starting to type yourself cancels the attempt and nothing is retried.

## Where it works and where it cannot

| Place | What happens |
|---|---|
| Lock screen and screen saver | unlock by face |
| Installer, System Settings, administrator prompts, Keychain | password typed into the system dialog |
| `sudo` in Terminal | only with the optional PAM hook installed |
| FileVault pre-boot login, WebAuthn/passkeys, Apple Pay, the window after logout | does not and cannot work: no user agent exists yet, or the system never asks for a password |

## Uninstallation

**System Settings** > **RecognizeMe** → **Uninstall…** at the bottom. After one administrator prompt the app stops the agent, removes both bundles, wipes `~/Library/Application Support/RecognizeMe/` and its Keychain entries.

## Screenshots

![RecognizeMe face enrollment overview on macOS](docs/screenshots/enrollment-desktop.jpg)

| Notch Enrollment HUD | Setup Window |
| :---: | :---: |
| <img src="docs/screenshots/notch-enrollment-hud.png" alt="Notch enrollment HUD" width="356"> | <img src="docs/screenshots/setup-window.png" alt="Setup window" width="300"> |

![RecognizeMe preference pane in System Settings](docs/screenshots/system-settings.png)

<details>
<summary><b>In detail: settings, security, internals, building from source</b></summary>

## All settings

All day-to-day options live in **System Settings** > **RecognizeMe**:

| Setting | Behavior |
|---|---|
| **Use RecognizeMe to unlock your Mac** | Master switch for the lock-screen agent |
| **Delay unlock after locking screen** | Enabled by default. After manually locking your Mac, waits until you step away (≥ 1.5 s with no face) and return, or press a key / click the mouse, before unlocking; waking from sleep still unlocks immediately |
| **Authorization Prompts** | Off by default. While the desktop is unlocked, watches for a macOS password dialog and fills in your password after your face is recognized. The password is typed only when the dialog is the frontmost window of Apple's `SecurityAgent` (verified by code signature), its field is empty, and you have not started typing by hand. A dialog that already received the password is not served again for 5 seconds, so a rejected password is never retried automatically against your account (type it yourself if the dialog stays open) |
| **Primary Face / Alternate Face** | Click a face to re-enroll it, or hover and click `×` to remove it. Removing the primary face automatically promotes the alternate face to primary. |
| **Password** | Update or remove the login password stored in Keychain |
| **Failed attempts before lockout** | Consecutive non-matching attempts (`1`–`10`, default `5`) before RecognizeMe locks out and yields to manual password entry |
| **Require Touch ID or password after** | Optional reauthentication window (`Off`, `15` / `30` / `45` minutes, `1` hour, or `4` hours; default `Off`). When enabled, face unlock pauses once this time has elapsed since your last manual Touch ID or password unlock (including login) — face unlocks do not reset the timer, and the lock-screen notch shows the fingerprint icon without turning on the camera until you authenticate with Touch ID or your password again |
| **Idle camera timeout on lock screen** | Stops the camera on an unattended awake lock screen (`1`, `2`, or `5` minutes; default `2` minutes) |
| **Gradual template evolution** | Optionally updates a separate evolved template during a short window after a verified unlock to adapt to gradual appearance or lighting changes |

When gradual template evolution is enabled, your original enrolled template is never overwritten. Evolved updates are rejected if their similarity to the original template drops below the configured anti-drift floor (`0.75`–`0.95`, default `0.85`). You can click **Restore Original** at any time to wipe the evolved template and revert bit-for-bit to the original enrollment.

## Security notes

All face recognition, anti-spoofing, template encryption, and Keychain operations run locally on your Mac. RecognizeMe never uploads biometrics, logs, crash reports, or usage telemetry. The only outbound network request is checking the EdDSA-signed Sparkle 2 update feed (`appcast.xml`) on GitHub Releases (on agent launch, every 24 hours, or when clicking **Check for Updates…** at the bottom of **System Settings** > **RecognizeMe**, with system profiling disabled). Raw face crops stay in memory during enrollment and are never written to disk; only AES-256-GCM encrypted templates are saved.

RecognizeMe uses standard 2D RGB camera video (strictly restricted on the lock screen to built-in Mac or Apple display camera hardware, rejecting virtual cameras) combined with a bundled CoreML neural presentation-attack detection model (`AntiSpoofLiveness`), multi-frame consistency, and frozen-frame checks; because standard Mac cameras lack depth/infrared sensors, borderless high-definition monitor replays or 3D masks can still pose a presentation risk. Password dialogs on the unlocked desktop are only ever served when the focused window belongs to Apple's `SecurityAgent` (checked against its code signature) and stays frontmost; any other process is refused. When signed with a provisioned App ID, RecognizeMe stores keys and your escrowed login password in the SEP-backed Data Protection Keychain (`ThisDeviceOnly`, never synced via iCloud), falling back to code-signature-scoped items in the local login Keychain on unprofiled local builds. It is a convenience tool, not a replacement for Touch ID, FileVault, or your macOS password, and is not affiliated with Apple.

### Where the face check appears

The goal is parity with Touch ID: wherever macOS would ask for a fingerprint, RecognizeMe should offer a face instead of a typed password.

| Place | How it is served | Verified |
|---|---|---|
| Lock screen and screen saver | the agent's own unlock loop over `loginwindow` | live, screen returned by itself in ~7 s |
| Installer, System Settings, "administrator privileges" dialogs | the `SecurityAgent` prompt watcher | live, password typed into the sheet |
| Keychain access prompts | the same `SecurityAgent` watcher (no extra code) | live, `security` read the item afterwards |
| `sudo` in Terminal | the optional PAM hook below | offline only; needs `/etc/pam.d/sudo_local` — see the section below |

Three places cannot be served by any user-space agent, and that is a property of macOS, not a gap in this app: the FileVault pre-boot login screen (no user agent exists yet), WebAuthn/passkeys and Apple Pay (the key lives in the Secure Enclave and the system never asks for a password), and the login window right after a logout (the session has no agent).

## Biometric sudo (optional PAM hook)

`sudo` does not show a dialog, so it cannot be covered by the dialog watcher; macOS asks PAM instead. `Tools/PAM` builds a PAM module that asks the running agent for one face check and answers `sudo` with a bare success or failure:

```bash
sudo bash Tools/PAM/install_pam_recognizeme.sh    # build, install, register sudo_local
sudo bash Tools/PAM/install_pam_recognizeme.sh --uninstall
```

The installer places `pam_recognizeme.so.2` in `/usr/local/lib/pam` and adds `auth sufficient /usr/local/lib/pam/pam_recognizeme.so.2` to `/etc/pam.d/sudo_local`, the file Apple includes first from `/etc/pam.d/sudo`. Nothing in `/usr/lib` or Apple's own PAM files is modified, and the existing `sudo_local` (if any) is backed up before the rule is appended.

Every refusal path returns `PAM_IGNORE`, so the password prompt stays available: the face check is an addition, never a replacement. The agent answers only when the request comes from Apple-signed `/usr/bin/sudo` (peer uid 0, code signature and executable path are all checked), the service is `sudo`, the account is the one this installation protects, **Authorization Prompts** is on, the session is unlocked, and no other attempt is already running. A face match is re-checked against those gates before `allow` leaves the app, and the reply carries no tier, score or spoof verdict.

Some Macs refuse writes inside `/etc/pam.d` even for root, because System Integrity Protection covers that directory. The installer detects this before changing anything and stops with an explanation: without that file there is no supported way to reach `sudo`'s PAM stack, and the alternative — turning filesystem protections off in Recovery — is a system-wide security downgrade that this project does not do for you. Face unlock keeps working everywhere else.

## Known issues and troubleshooting

### Doesn't unlock right after a cold reboot (FileVault / pre-boot login screen)

macOS does not launch user background agents until after you sign in once. After a restart or full logout, enter your password normally; RecognizeMe starts automatically after login and handles subsequent lock screens.

### Doesn't inject when you've already typed into the password field

By design, RecognizeMe refuses to inject your password if the password box already contains manual typing or is no longer focused by `loginwindow`, so it never clobbers manual input or types into another window (with **Delay unlock after locking screen** enabled, a single keypress used to trigger unlock is cleared automatically, while continuing to type still yields immediately). Clear the field or finish typing manually if you started entering your password before your face was recognized.

### Doesn't fill in a system password dialog

**Authorization Prompts** only ever serves a dialog owned by Apple's `SecurityAgent`. If the HUD appears and your face matches but nothing gets typed, check these in order:

1. **System Settings** > **RecognizeMe**: make sure **Use RecognizeMe to unlock your Mac** and **Authorization Prompts** are both on. The second toggle is off by default and is disabled while the master switch is off.
2. Make sure the dialog really is a system one — an installer, keychain, or system-change prompt. Password fields drawn by other apps, browsers, and app stores are refused by design.
3. Keep the dialog frontmost with an empty field: moving focus away, closing the dialog, or typing anything yourself cancels the attempt, and it is not retried.
4. Run the read-only probe while the dialog is on screen:

```bash
bash Tools/AuthorizationPromptVerification/probe_live_prompt.sh
```

It prints what Accessibility exposes about the focused element and why the prompt is accepted or refused. It never reads field contents:

| Output | Meaning |
|---|---|
| `probe = prompt owner=securityAgent pid=…` | the dialog is visible to RecognizeMe and accepted; a failure after this point is a camera, model, or Keychain problem |
| `probe = none` | the focused element is not a trusted, frontmost `SecurityAgent` password field — click into the field and run it again |
| `probe = unavailable` | Accessibility is not granted to the process running the probe |
| `resolvedOwner = nil` | the frontmost process is not Apple-signed `SecurityAgent` / `loginwindow` |

The probe is its own ad-hoc binary, so macOS treats it as a separate app and may deny it Accessibility even though RecognizeMe has it — grant it when prompted, or read the `-- owner resolution by pid` block, which inspects code signatures and needs no Accessibility permission at all.

To bring up a genuine dialog without changing any system setting, run `bash Tools/AuthorizationPromptVerification/run_trigger_live_prompt.sh` (optional argument: seconds on screen). It requests the admin right through `AuthorizationCreate` with interaction allowed — the same sheet macOS shows for system changes — types nothing, and lets the sheet disappear when the process exits.

What the app actually did is recorded in `~/Library/Application Support/RecognizeMe/agent-events.jsonl`: `prompt_hud_presented` says which process owned the dialog, `prompt_face_verified` reports the match tier and the anti-spoof verdict, `prompt_password_injected` confirms the typing with its timing, and the refusal reasons (`prompt_skipped_after_injection`, `prompt_injection_aborted reason=userAlreadyTyping`, `prompt_auth_unavailable`) tell you why nothing was typed.

### Not appearing on the lock screen after an update

It is usually a stale macOS permission entry.

1. Lock and unlock your Mac once, or log out and back in.
2. Check **System Settings** > **RecognizeMe** to see whether Camera, Accessibility, Password, or Lockout is flagged.
3. If the lockout state was triggered (too many failed attempts or anti-spoofing / static-frame replay detection), click **Reset** next to **Lockout** in **System Settings** > **RecognizeMe**, or unlock manually once.

#### Resetting macOS Camera and Accessibility permissions

```bash
tccutil reset Accessibility ryo.RecognizeMe
tccutil reset Camera ryo.RecognizeMe
```

Or do it manually without Terminal:

1. Quit RecognizeMe in Activity Monitor.
2. In **System Settings** > **Privacy & Security** > **Accessibility**, first toggle RecognizeMe off, then remove it with the minus (`-`) button.
3. Relaunch RecognizeMe and re-enable the permission when prompted.

## Checking status and logs

You can print a secret-free JSON status snapshot (permissions, enrolled template count, Keychain escrow presence, lockout counters) from Terminal:

```bash
/Applications/RecognizeMe.app/Contents/MacOS/RecognizeMe --status
```

Event, anti-spoofing, template-evolution, and Sparkle update logs are written as JSONL under `~/Library/Application Support/RecognizeMe/`:

- `agent-events.jsonl`
- `anti-spoof-audit.jsonl`
- `template-evolution-audit.jsonl`
- `update-audit.jsonl`

None of these files record passwords, images, face embeddings, or raw match scores.

To verify the lock screen itself — the one part that cannot be exercised while you are using the Mac — run `bash Tools/LockScreenVerification/run_lock_screen_live.sh`. It locks the session once, waits for the unlock (or for you to type the password), and prints the agent's own events for that window (`lock_cycle_begin`, `island_wake_terminal_ready`, `dual_verdict_unlocked`, `password_injected_ok`, `unlock_loop_succeeded`), so a refusal reads as a reason rather than as "nothing happened".

## Where the data lives

RecognizeMe stores its local files in `~/Library/Application Support/RecognizeMe/`:

- `settings.json` – preferences written by **System Settings** > **RecognizeMe**
- `agent-status.json` – latest non-secret runtime status reported by the agent
- `Vault/` – AES-256-GCM encrypted original and evolved face templates (`template_<UUID>_original.enc`, `template_<UUID>_evolved.enc`)

Encryption keys, lockout state, and your escrowed login password are stored in the local macOS Keychain under the `ryo.RecognizeMe.adjudicator.*` services (`kSecAttrSynchronizable = false`; Data Protection Keychain `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` when provisioned, with automatic local Keychain fallback on unprofiled builds).

## The fork: what changed here

This repository was built from [RyouDYFZ/RecognizeMe](https://github.com/RyouDYFZ/RecognizeMe) v1.2.2 and keeps the upstream licensing (see “License” below). Changes:

- the Xcode project was rebuilt for Xcode 26.3 — `Tools/Backport/generate_xcode26_project.py` generates a classic `project.pbxproj` from the Xcode 27 JSON spec, with the deployment target staying at macOS 15.0;
- face recognition was added to system authorization dialogs (installers, System Settings, administrator prompts, Keychain);
- an optional biometric `sudo` was added through a local PAM hook (`Tools/PAM/`);
- builds are signed with the maintainer's Personal Team instead of the upstream Developer ID and are **not notarized**: on another Mac, allow them in **System Settings** → **Privacy & Security** or open them with right-click → Open.

Release downloads, notarized installers and issue reporting belong to the upstream project. The upstream update feed still points at upstream builds in this fork; if you keep developing the fork, turn `SUFeedURL` off.

## Contributing

### Localization

All 40 localizations live in `RecognizeMeShared/Localizable.xcstrings` (with app display name localization in `RecognizeMe/InfoPlist.xcstrings`).

After adding or editing strings, run the verification script to check key coverage and format specifiers across all languages:

```bash
python3 Tools/verify_localization.py
```

Pull requests for translation improvements are welcome.

### Building from source

RecognizeMe links [Sparkle 2](https://github.com/sparkle-project/Sparkle) via Swift Package Manager (`Package.resolved` pinned to `2.10.1`); the bundled CoreML face-recognition weights (`Resources/Models/FacePrintArcFace.mlmodelc/weights/weight.bin`) and the `Models/AntiSpoofLiveness` submodule use Git LFS upstream.

```bash
git clone --recurse-submodules https://github.com/RyouDYFZ/RecognizeMe.git
cd RecognizeMe
git lfs pull
git submodule update --init --recursive
```

In this fork the `Resources/Models` weights are ordinary files (the `*.bin` LFS filter is removed, because publication happens without a Git LFS client), so `git lfs pull` is not needed for them — cloning with submodules is enough. Both model files are Git LFS content upstream, and `coremldata.bin` next to `weights/weight.bin` is LFS too — a partial pull leaves a ~128-byte pointer there, the face model then fails to load, and enrollment ends with a generic "couldn't recognise the face". `bash Tools/run_all_checks.sh` fails on such pointers instead of letting them reach the app.

`RecognizeMe.xcodeproj/project.pbxproj` is a classic Xcode project (`objectVersion = 56`) that builds with **Xcode 26.3 or newer**; Xcode 27 also opens it. The build was verified on Xcode 26.3 under macOS 15.8.1: macOS 26 is not needed to build, and the app's deployment target is macOS 15.0. The original Xcode 27 JSON spec (`RecognizeMe.xcodeproj/project.xcproj`) is kept in the repository as the source of truth for build settings, script phases and the localization list, and `Tools/Backport/generate_xcode26_project.py` regenerates the `.pbxproj` from it plus the current file layout:

```bash
python3 Tools/Backport/generate_xcode26_project.py          # rewrite project.pbxproj
python3 Tools/Backport/generate_xcode26_project.py --check  # fail if it is stale
```

The project file is generated, so add new source or resource files to the layout tables in that script (or edit the project in Xcode and keep the spec in sync) instead of hand-editing `project.pbxproj`.

```bash
xcodebuild -project RecognizeMe.xcodeproj -scheme RecognizeMe -configuration Release build
xcodebuild -project RecognizeMe.xcodeproj -scheme RecognizeMeSettings -configuration Release build
```

Signing is automatic and uses the team of the certificate installed on the machine (`DEVELOPMENT_TEAM` in the generated project). A fork that does not have the upstream team must set its own team identifier — either in `Tools/Backport/generate_xcode26_project.py` (`TEAM_IDENTIFIER`) or in Xcode's Signing & Capabilities pane; this fork already carries the maintainer's team.

To assemble the unified `.pkg` installer locally into `build/`:

```bash
bash Packaging/build_pkg.sh
```

By default `build_pkg.sh` signs with your local Apple Development identity (or `DEVELOPER_ID_APP` / `DEVELOPER_ID_INSTALLER` / `NOTARY_PROFILE` if exported). If you don't have a signing certificate configured, pass `--no-xcode-signing --allow-adhoc`. Note that an ad-hoc build gets a different code-signing identity on every rebuild, so macOS will require re-granting Camera and Accessibility permissions and re-authorizing Keychain access each time.

## License

RecognizeMe uses a **per-component licensing model** (see [LICENSES.md](LICENSES.md) for the path-by-path index):

| Component | License | Notes |
|---|---|---|
| **RecognizeMe App, Preference Pane & Scripts** (`RecognizeMe/`, `RecognizeMeSettings/`, `RecognizeMeShared/`, `Packaging/`, `Tools/`, `Models/AntiSpoofLiveness/scripts/`) | [`GPL-3.0-only`](LICENSE) | Original source code copyright © 2026 Ryo (`RyouDYFZ`) |
| **`AntiSpoofLiveness` Model Weights** (`Models/AntiSpoofLiveness/*.mlpackage`) | [Custom Non-Commercial Research License](https://huggingface.co/RyouDYFZ/RecognizeMe-AntiSpoofLiveness) + `Apache-2.0` architecture notice | **Not GPL-3.0.** Fine-tuned on **CelebA-Spoof** from **ImageNet-1K** pretrained `tf_efficientnetv2_b0.in1k` (`timm` / Google `automl/efficientnetv2`) |
| **`FacePrintArcFace` Model Weights** (`Resources/Models/FacePrintArcFace.mlmodelc`) | [MIT Code + WebFace4M Non-Commercial Terms](Resources/Models/LICENSE.md) | **Not GPL-3.0.** Converted from [`minchul/cvlface_adaface_ir50_webface4m`](https://huggingface.co/minchul/cvlface_adaface_ir50_webface4m) (`mk-minchul/CVLface`, Copyright © 2022 Minchul Kim) |
| **Reference Animations, Sounds, Iconography & Verbatim System UI Terms** | All Rights Reserved by Upstream Owners (Excluded from GPL-3.0) | Rights remain with Apple Inc. / Alcove; retained solely for personal non-commercial evaluation |
| **`Sparkle` Update Framework** (SPM: `sparkle-project/Sparkle`) | [MIT + External Permissive Notices](Resources/Licenses/Sparkle-LICENSE.txt) | Embedded macOS updater framework (GPL-3.0 compatible) |

**Overall Non-Commercial Release Notice**: Because prebuilt `.pkg` releases and full builds bundle two non-commercial research model weights alongside excluded third-party reference assets, **the bundled release as a whole is strictly non-commercial**. Only the original source code itself is `GPL-3.0-only`; anyone forking RecognizeMe for commercial use **must replace both model weight packages and all non-GPL reference assets**.

</details>
