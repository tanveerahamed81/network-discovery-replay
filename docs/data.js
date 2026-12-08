window.ReplayData = {
  "guideURL": "https://ip-fabric-guided-replay.tanveerahamed81.chatgpt.site/",
  "sourceURL": "https://github.com/tanveerahamed81/network-discovery-replay",
  "datasets": [
    {
      "id": "branch-office",
      "title": "Branch office example · 4 candidates",
      "kind": "synthetic",
      "description": "An invented branch office demonstrates a router, a firewall, a failed connection and a neighbor with no saved job.",
      "scenario": {
        "snapshot_id": "synthetic-branch-office",
        "name": "Branch office example",
        "scope": "Synthetic replay. A seed and an earlier inventory admit the same router. Two neighbor advertisements identify targets, of which one has a saved session.",
        "seeds": [
          {
            "address": "192.0.2.1",
            "reference": "jobs/branch-edge.json#/provenance/seed_configuration"
          }
        ],
        "previous_inventory": [
          {
            "address": "192.0.2.1",
            "reference": "previous-inventory.json#/devices/0"
          },
          {
            "address": "192.0.2.3",
            "reference": "previous-inventory.json#/devices/1"
          }
        ],
        "neighbor_advertisements": [
          {
            "observer": "192.0.2.1",
            "observer_name": "branch-edge",
            "address": "192.0.2.2",
            "protocol": "cdp",
            "line": 22,
            "text": "IP address: 192.0.2.2",
            "reference": "jobs/branch-edge.json#/provenance/neighbor_observations/0"
          },
          {
            "observer": "192.0.2.1",
            "observer_name": "branch-edge",
            "address": "192.0.2.4",
            "protocol": "lldp",
            "line": 37,
            "text": "Management Address: 192.0.2.4",
            "reference": "jobs/branch-edge.json#/provenance/neighbor_observations/1"
          }
        ],
        "job_files": {
          "192.0.2.1": "jobs/branch-edge.json",
          "192.0.2.2": "jobs/branch-firewall.json",
          "192.0.2.3": "jobs/branch-archive.json"
        }
      },
      "jobs": {
        "192.0.2.1": {
          "id": "branch-edge",
          "target": "192.0.2.1",
          "origin": "seed",
          "job_status": "ok",
          "logged_in": true,
          "prompt": "branch-edge#",
          "command": "show version",
          "reply_lines": [
            {
              "line": 5,
              "text": "Cisco IOS Software, Branch Router Software (LAB_ROUTER-EXAMPLE-M), Version 15.4(3)M, TRAINING BUILD"
            }
          ],
          "provenance": {
            "scope": "Synthetic example. Hosts, observations and line numbers are invented.",
            "seed_configuration": {
              "configured_target": "192.0.2.1"
            },
            "session": {
              "command_line": 4,
              "command_line_text": "branch-edge# show version"
            },
            "neighbor_observations": [
              {
                "line": 22,
                "text": "IP address: 192.0.2.2",
                "protocol": "cdp"
              },
              {
                "line": 37,
                "text": "Management Address: 192.0.2.4",
                "protocol": "lldp"
              }
            ]
          }
        },
        "192.0.2.2": {
          "id": "branch-firewall",
          "target": "192.0.2.2",
          "origin": "xdp",
          "job_status": "ok",
          "logged_in": true,
          "prompt": "branch-firewall>",
          "command": "show version",
          "reply_lines": [
            {
              "line": 13,
              "text": "Device Manager Version 7.15(1)"
            },
            {
              "line": 14,
              "text": "Cisco Adaptive Security Appliance Software Version 9.12(4)7"
            },
            {
              "line": 16,
              "text": "Hardware: ASAv, 4096 MB RAM"
            },
            {
              "line": 18,
              "text": "Model Id: ASAv30"
            }
          ],
          "provenance": {
            "scope": "Synthetic example. Hosts, observations and line numbers are invented.",
            "session": {
              "command_line": 12,
              "command_line_text": "branch-firewall> show version"
            }
          }
        },
        "192.0.2.3": {
          "id": "branch-archive",
          "target": "192.0.2.3",
          "origin": "previouslyDiscovered",
          "job_status": "error",
          "logged_in": false,
          "reply_lines": [],
          "provenance": {
            "scope": "Synthetic example. Hosts, observations and line numbers are invented.",
            "session": {
              "transport_lines": [
                {
                  "line": 1,
                  "text": "Connection timed out."
                }
              ]
            }
          }
        }
      }
    }
  ],
  "testReceipt": {
    "pythonCommit": "a0e793c394df0f9802af53a565ca3cde1ad0d317",
    "pythonTests": 21,
    "pythonVersions": [
      "3.11",
      "3.12",
      "3.13"
    ],
    "testsURL": "https://github.com/tanveerahamed81/network-discovery-replay/actions/runs/48135281502",
    "recordedJobsVerified": 6,
    "coverage": "Classic Cisco IOS and ASAv identity, saved discovery jobs and observed neighbor candidates."
  }
};
