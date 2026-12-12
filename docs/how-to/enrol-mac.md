# Enrol a Mac

Connect a Mac to an existing HTTPS Assure server. You need an administrator account (for `sudo`) and Terminal. The Mac needs no Python of its own: the installer brings one.

## Install and report

1. Open **Assets** and choose the action to add a machine.
2. Select the Mac's environment. Use **Test machines** for a disposable or staging Mac.
3. Copy the command for **Linux or macOS**. It's the same command on both. Its shape is:

```bash
export NIMSTEAD_TOKEN=nme_…
curl -fsSL --proto '=https' https://assure.example.com/install.sh | sudo --preserve-env=NIMSTEAD_TOKEN sh
unset NIMSTEAD_TOKEN
```

4. Paste it into Terminal and enter your password when `sudo` asks.
5. Open the asset record. It shows the macOS version and build, for example "macOS 26.7.2 (25G300)", and a recent report time.

The installer:

- downloads the Python runtime pinned in the server's signed release for this Mac's chip (Apple silicon or Intel), checks its SHA-256 and unpacks it to `/Library/Application Support/Nimstead/runtime`, which only root can change;
- installs the agent to `/Library/Application Support/Nimstead/agent/nimstead_agent.py` (a folder only root can change: on an Intel Mac, Homebrew owns `/usr/local/lib`), its settings to `/etc/nimstead/agent.json` and its state to `/var/lib/nimstead`;
- enrols and sends the first report;
- loads the LaunchDaemon `systems.nimstead.agent`, which runs as root at startup and every six hours, whether or not anyone is signed in.

If the server has no signed release with a Mac runtime, the installer uses the Command Line Tools' own `python3` (in `/Library/Developer/CommandLineTools`), but only when no one but root can change it, and it checks that before running it. Otherwise it stops and says why. A Mac whose Command Line Tools come only with a user's Xcode stops here: install the tools with `xcode-select --install`, or put a signed Mac runtime on the server. The pinned runtime is listed in [macos-runtime.json](../../agent/macos-runtime.json); [signed updates](../explanation/signed-updates.md) explains why its hash is trusted.

## What is checked

- **macOS** against Apple's security content for every macOS version Apple still patches. Apple's own CSAF document for each release is the source of record. SOFA's feed indexes the releases and fills in where Apple has published no CSAF document. A Mac with a Background Security Improvement installed is judged with it.
- **Safari** against Safari's own advisories. A CVE that the macOS update also fixes is counted once, on the macOS row.
- **End of support:** a macOS version Apple no longer patches is a finding naming the oldest version it still does.
- **35 common apps** (Chrome, Firefox and Firefox ESR, Zoom, VLC, Acrobat, the JetBrains IDEs, Docker Desktop and others) from `/Applications` and each user's `~/Applications`, matched by bundle identifier against NVD. Each finding says whether its rule has been seen on a real Mac. Apps outside the list stay inventory, with no guessed matches. They need the server's one-off NVD history load ([Deploy the server](deploy-server.md)); a server that loaded it before 0.18.0 loads it once more.

Mac settings aren't checked yet. [Supported platforms](../reference/platforms.md#macos-collection) lists the limits.

## Fixing what it finds

Nimstead doesn't update Macs yet. A Mac finding has no **Plan fix** button. It says to update with Software Update (a Mac app: its own updater) or your MDM, and the next report closes the findings that the update fixed. Fix first names Mac updates with the other fixes it can't plan.

## Check or remove the agent

```bash
sudo "/Library/Application Support/Nimstead/runtime/"*/python/bin/python3 -I "/Library/Application Support/Nimstead/agent/nimstead_agent.py" doctor
sudo launchctl print system/systems.nimstead.agent
```

`doctor` checks the server connection and says whether the LaunchDaemon is loaded. To remove everything the installer added, see [remove an agent](remove-agent.md#macos).

If the Mac doesn't report, run [scan troubleshooting](troubleshoot-scans.md). For a first installation you must trust the server, or follow [verify an agent release](verify-agent-release.md).
