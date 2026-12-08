# Network Discovery Replay

Replay a discovery snapshot from saved JSON files and trace each device identity to its recorded `show version` reply. This independent teaching implementation runs offline with Python’s standard library. The examples contain invented sessions and documentation IP addresses.

## Open the browser application

[Open Network Discovery Replay](https://tanveerahamed81.github.io/network-discovery-replay/).

Use **Explore discovery** to step through the queue, select a device, and click its inventory fields for the exact reply line. **Try a reply** lets you edit captured text and see identification change. **Run tests** executes the browser checks and shows expected and actual results.

The public application uses invented branch-office examples. The [recorded-case application](https://ip-fabric-guided-replay.tanveerahamed81.chatgpt.site/app/) and [guided walkthrough](https://ip-fabric-guided-replay.tanveerahamed81.chatgpt.site/) are available to the owner.

The browser implementation uses the same behavior contract as the Python modules. Its checks compare results across recorded cases and deliberate variations. The repository workflow recomputes the synthetic reference cases with Python and checks the browser engine against them.

You can also open `docs/index.html` directly in a browser. All replay logic runs locally.

## Replay the example fleet

From the repository root, use Python 3.11, 3.12 or 3.13.

```sh
python replay_snapshot.py examples/branch-office.json
```

The command prints JSON to standard output. Each candidate has its admission sources, the reference to its saved job when available, and an identification status. The example produces these four rows in replay order.

| Address | How it entered the queue | Result |
| --- | --- | --- |
| 192.0.2.1 | Seed and previous inventory | The router’s IOS banner gives release 15.4(3)M. |
| 192.0.2.3 | Previous inventory | The saved job records a failed login. |
| 192.0.2.2 | CDP advertisement from 192.0.2.1 | The firewall’s own reply identifies ASA 9.12(4)7 and model ASAv30. |
| 192.0.2.4 | LLDP advertisement from 192.0.2.1 | The address was observed. No saved job supplied its identity. |

The replay processes seeds, then earlier inventory, in first-in, first-out order. A completed, logged-in observer can admit additional candidates from its saved neighbor advertisements. Multiple references to an address share one queue entry and retain their individual evidence. This ordering is a design choice for the reconstruction.

## Inspect the evidence for one device

```sh
python device_discovery.py examples/jobs/branch-firewall.json
```

Read `fields.release` for the exact banner token and its line number. Read `fields.model` for the separate model record. The parser recognizes classic Cisco IOS image banners and Cisco ASA software banners. For ASAv, a hardware line establishes the platform and a matching model record supplies the model. An empty optional field means the reply did not establish it. An unsupported family, a contradictory reply or a failed login produces a status and a null identity.

### Read a complete terminal recording

If you already have a saved SSH session, supply the job metadata and the recording together. The reader accepts plain text or a gzip-compressed transcript, locates the recorded `show version` command and traces its reply using the original line numbers. Use the job file for that same device and session.

```sh
python device_discovery.py job.json --transcript session.txt.gz
```

A minimal job file for a successful saved session looks like this.

```json
{"id": "branch-edge", "target": "192.0.2.1", "origin": "seed", "job_status": "ok", "logged_in": true}
```

## Replay your own saved data

Copy the example scenario and its job files into a local working directory. In the scenario, supply the seed and previous-inventory addresses, the recorded neighbor advertisements, and a `job_files` mapping from address to relative JSON filename. A job’s `target` must match its address. Keep referenced jobs beneath the scenario directory.

Each single-job file records `job_status`, `logged_in`, the command or its recorded echo, and an array of `reply_lines`. Each line has its original positive integer `line` and string `text`. Keep them in increasing order. The parser uses the captured reply up to the next shell prompt. The snapshot lists each address even when its job is missing, provided an admission source reached it.

## Run the tests

```sh
python -m unittest discover -s tests -v
```

GitHub Actions runs the same suite on Python 3.11, 3.12 and 3.13. It exercises both command-line entry points, admission provenance and parser decisions.
