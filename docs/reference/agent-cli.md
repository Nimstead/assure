# Agent command reference

The agent is [nimstead_agent.py](../../agent/nimstead_agent.py). It uses Python's standard library and supports Python 3.9 or later on supported Linux and Windows hosts. The Windows installer supplies its own runtime.

Command shape:

```text
python nimstead_agent.py [global options] COMMAND [command options]
```

Global options precede the command. `--insecure-http` permits plain HTTP for local development. `--no-self-update` skips the signed update check for that run.

## Commands

| Command | Purpose and side effects |
| --- | --- |
| `collect` | Print this host's inventory as JSON without a server upload. Optional collection needs explicit flags |
| `enroll --server URL` | Create a new asset and save its key/local options. Read the enrolment token from `NIMSTEAD_TOKEN` |
| `report` | Send inventory using the saved configuration; may install a newer signed agent unless disabled |
| `doctor` | Report setup checks without repair or an agent-key upload. A pass does not authenticate the key |
| `schedule` | Install or update systemd timers or Windows scheduled tasks; `--if-changed` compares the saved version, without checking actual timer/task state |
| `remediate` | Run approved jobs, send the inventory when one ran, then report everything `report` does; `--if-jobs` reports the inventory only, and only when a job ran |
| `scan-remote HOST…` | Windows PowerShell remoting scan under the caller's identity; use `--server URL` to report, or `--print` for inventory output |
| `uninstall --yes` | Remove the agent, schedule, key, state, and log; refused while a Windows update awaits restart |
| `verify-release MANIFEST SIGNATURE` | Verify against pinned release keys and print the accepted manifest |
| `run-job --yes` | Run one JSON job from stdin locally; changes installed packages and is intended for disposable test hosts |
| `resume-job` | Windows: continue a saved job after reboot without an Assure API request. Manager commands can still use the network |

`run-job` does not contact the Assure API, but manager commands can download packages or updates.

`run-job --fail-after-apply` deliberately fails after a change to test rollback. Run it only on a disposable host.

## Enrolment options

| Option | Default and effect |
| --- | --- |
| `--allow-remediation` | Off; permits approved package changes on this host |
| `--allow-network-checks` | Off; after each report, checks up to 32 devices from this host's own neighbour table on its own private subnets with fixed read-only checks (DECISIONS 129). The installers take `--allow-network-checks` (Linux) or `$env:NIMSTEAD_ALLOW_NETWORK_CHECKS = "1"` (Windows) |
| `--no-auto-update` | Updates enabled by default; this flag disables them locally |
| `--channel stable\|beta\|preview` | `stable`; installer commands pass the server's channel |
| `--proxy URL` | Explicit proxy; Windows otherwise uses the machine WinHTTP proxy when available |
| `--windows-update-source default\|microsoft` | `default`; `microsoft` bypasses WSUS for Assure jobs |
| `--ad-discovery` | Off; report enabled domain computers from a Windows domain member |
| `--no-container-apps` | Applications inside containers read by default on Linux (agent 0.9.0); this flag reads only their OS packages, not the Python, npm, Java and Go packages their images added (DECISIONS 155). The Linux installer takes `--no-container-apps`. On an enrolled host, set `"container_apps": false` in the configuration file |
| `--no-runtime` | What runs read by default on Linux (agent 0.10.0): which installed packages running programs have loaded, which listen on the network and which run a replaced copy (DECISIONS 161). This flag leaves it out of each report; the server can't turn it back on. Automated fixes still read the machine to restart what ran the old copy. The Linux installer takes `--no-runtime`. On an enrolled host, set `"runtime": false` in the configuration file |
| `--no-containers` | Containers read by default on Linux; this flag stops the agent reading the packages inside the host's running Docker, Podman and Kubernetes (containerd, CRI-O) containers (DECISIONS 138, 158). The Linux installer takes `--no-containers`. On an enrolled host, set `"containers": false` in the configuration file |
| `--scan-jars` | Off; inspect local Java archives with a five-minute soft budget |
| `--scan-apps` | Off; inspect Python and npm metadata with a two-minute soft budget |
| `--app-root DIR` | Repeatable with `--scan-apps`; only the first 20 extra roots are retained, searched eight levels deep |

`collect` also accepts `--scan-jars`, `--scan-apps`, and `--app-root`. It does not automatically reuse the enrolment scan options. On Linux it also prints `containers`, the body `report` would send to `/api/agent/containers` (it reads containers only when run as root).

Use `--help` or `COMMAND --help` for the parser's exact options. Prefer the environment variable over `--token` to keep the enrolment credential out of command-line arguments.

## State and scheduling

Windows/systemd installation creates a periodic six-hour schedule. Opted-in hosts also get a 15-minute job poll. Windows adds a startup run. Non-systemd Linux receives cron instructions that require separate installation.

Linux logs are in `/var/lib/nimstead/agent.log`; Windows logs are in `C:\ProgramData\Nimstead\agent.log`. Logs rotate to `agent.log.1`. Remote scans save host report keys in `.nimstead-remote-scan.json` in the caller's home directory.

See [supported platforms](platforms.md) for platform requirements and runtime paths. See [scan troubleshooting](../how-to/troubleshoot-scans.md) for recovery steps.


## Update controls

| Control | Effect |
| --- | --- |
| **Settings → Agent updates** | Pause agent updates for the organisation |
| `enroll --no-auto-update` | Disable updates on one host; it can show **Agent outdated** after later releases |
| `enroll --channel CHANNEL` | Pin channel eligibility at enrolment; the installer supplies the server channel |

Agents older than 0.2.0 cannot update themselves. Direct enrolment and the current installers create a new asset. They do not preserve the previous asset identity. Agents enrolled before 0.3.0 accept every channel until reinstallation sets their channel.

Windows periodic reports request up to 30 minutes of random delay. Systemd main runs request up to 15 minutes. Job checks request up to two minutes. Windows tasks request priority 7. Logs retain approximately 2MB across `agent.log` and `agent.log.1` and exclude agent keys and enrolment tokens. Root or Administrators can read them.

An enrolment token normally works for 30days and can enrol multiple machines. Revocation prevents further enrolments with it. The server marks hosts as **Not reporting** after 14hours and the monitor can attempt an alert subject to notification settings and delivery limits.

## Dispatch, status and failure limits

Global options must precede the command. Normal success returns zero. Doctor failures and handled AgentError return one. Selected job failures and remote-scan problem results return two. Argparse also uses status two for invalid arguments. Unexpected errors can produce a traceback.

A zero run-job result can mean a Windows job awaits restart. A zero resume-job result can also mean rollback completed. It does not establish that findings resolved.

Enrolment sends host identity before local application-root validation and configuration saving. Server creation can succeed before a local failure. Repeating enrolment can create another asset and replace the saved key/options. Keep existing configuration when diagnosing collection or network failures.

Report and remediate can install a signed update before their main operation. The updated process reruns the original command with self-update disabled. A schedule refresh during this handoff does not determine the final command's status.

Remediate --if-jobs skips inventory when no job ran. A requested Windows restart can return before a new inventory. A container, network-check or directory upload that fails with AgentError after a successful inventory produces a warning without failing report or remediate. A failed job makes remediate exit 2, even when the report after it fails too. Directory-collection failures can still fail the command after inventory delivery.

On Windows, report, remediate, resume-job, schedule and uninstall secure the state directory before dispatch. This can occur before later validation or confirmation refusal. Collect and doctor do not enter that repair path.

The [collection and transport reference](agent-core.md) defines parser, state, request and diagnostic limits. In particular, a successful health check does not authenticate a saved agent key.

The [application scan reference](agent-app-scans.md) defines discovery, ownership and budget limits. The [schedule reference](agent-core.md#scheduling-and-filesystem-cleanup) defines task settings and partial cleanup.
