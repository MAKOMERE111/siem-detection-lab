# Mini SIEM Detection Lab — Azure Sentinel

I built a small SOC lab in Azure Sentinel to practice the kind of work a Security Operations Center analyst does day to day: collecting logs, writing detection rules, testing them against real activity and tuning them so they don't create false alarms.

The lab has two parts:
1. A working detection for **brute-force logon attempts** (repeated failed logins followed by a success)
2. A detection for **encoded PowerShell commands** — a common way malware hides what it's actually doing

## What I built

- A Windows Server 2025 VM in Azure, set up as the "target" machine
- Microsoft Sentinel (a cloud SIEM) collecting logs from that VM
- Sysmon installed on the VM for deeper process-level logging
- Two custom KQL (Kusto Query Language) detection rules
- One of them turned into a live Analytics Rule that actually fired a real incident

## Architecture

```
Windows VM (vm-soc-target)
   ├── Windows Security logs  ──┐
   └── Sysmon logs             ──┼──►  Azure Monitor Agent ──► Log Analytics Workspace ──► Microsoft Sentinel
                                                                                                   │
                                                                                          Analytics Rules
                                                                                                   │
                                                                                              Incidents
```

**[Sentinel Overview]**
![alt text](s1-1.png)
**[VM Overview]**
![alt text](s2-1.png)
**[SecurityEvent logs flowing in]**
![alt text](s3-1.png)
**[Sysmon logs flowing in]**
![alt text](s5-1.png)

## Detection 1: Brute-Force Logon (working end to end)

**What it looks for:** an account that fails to log in 4 or more times, followed by a successful login, all within a 10-minute window. This is the classic shape of a brute-force attack — someone (or something automated) guessing passwords until one works.

```kql
let threshold = 4;
let timeWindow = 10m;
SecurityEvent
| where EventID in (4624, 4625)
| where Account !endswith "$"
| summarize
    Failures = countif(EventID == 4625),
    Successes = countif(EventID == 4624),
    LastFailure = maxif(TimeGenerated, EventID == 4625),
    FirstSuccess = minif(TimeGenerated, EventID == 4624)
    by Account, bin(TimeGenerated, timeWindow)
| where Failures >= threshold and Successes > 0
| where FirstSuccess > LastFailure
| project TimeGenerated, Account, Failures, Successes, LastFailure, FirstSuccess
```

**How it works, in plain terms:**
- `4625` is Windows' event ID for a failed login, `4624` is a successful one.
- I group events into 10-minute buckets per account, and count failures and successes in each bucket.
- `Account !endswith "$"` filters out computer/service accounts, which fail logins constantly for boring reasons and would otherwise flood the results.
- The important check is `FirstSuccess > LastFailure` — the success has to come *after* the run of failures. Without this, you could catch someone who failed once, logged in fine, then failed again hours later for an unrelated reason. Requiring the success to come right after the failures is what actually makes this look like a brute-force pattern instead of just "some login activity happened."

**[Raw failed/successful login events]**
![alt text](s6-1.png)
**[The detection query matching real test data]**
![alt text](s7-1.png)

### Turning it into a live rule

I turned this query into a Sentinel Analytics Rule that runs automatically every 5 minutes, checking the last 5 minutes of data. I mapped the `Account` field to Sentinel's "Account" entity type, so Sentinel can automatically link this alert to other alerts involving the same account later — this is standard practice in real SOC tooling, not just a nice-to-have. I also tagged the rule with **MITRE ATT&CK technique T1110 (Brute Force)**, which is the industry-standard way of classifying attack behavior.

**[Rule configuration with entity mapping]**
![alt text](s9-1.png)

### Proof it works

I generated real test data by repeatedly logging in with the wrong password and then the right one, and the rule fired a real incident.

**[Triggered incident, entity graph showing the account]**
![alt text](s10-1.png)

## Detection 2: Encoded PowerShell (built and tested locally, not yet confirmed in the cloud)

**What it looks for:** PowerShell being run with the `-EncodedCommand` flag, which lets someone hide a script inside a block of base64 text instead of typing it out in plain view. This is a well-known technique used by malware and attackers to slip past casual log review, since the actual command doesn't show up as readable text.

```kql
Event
| where Source == "Microsoft-Windows-Sysmon"
| where EventID == 1
| extend CommandLine = extract(@'<Data Name="CommandLine">(.*?)</Data>', 1, EventData)
| where CommandLine has_any ("-enc", "-EncodedCommand", "-e ")
| project TimeGenerated, Computer, CommandLine
```

**How it works:** Sysmon Event ID 1 logs every new process that starts, including its full command line. The command line data comes through as raw XML, so I pull out the `CommandLine` field with a bit of pattern matching, then check if it contains any of the common short forms attackers use for the encoded-command flag (`-enc`, `-EncodedCommand`, `-e`).

**Important honesty note:** this alone doesn't prove something bad happened — plenty of legitimate admin scripts use encoded commands too. A real analyst would still need to check what the decoded command actually does, who ran it, and whether that's normal for that machine, rather than treating this as automatic proof of an attack.

**What actually happened when I tested this:** I ran a test encoded PowerShell command on the VM, and confirmed with Windows Event Viewer that Sysmon logged it correctly on the machine itself, with the full command line visible.

**[Local Sysmon event showing the encoded command, from Event Viewer]**
![alt text](s8-1.png)

However, this specific event did not show up in Sentinel's Log Analytics workspace within the time I had to test it — even though other Sysmon events (process creation, DNS lookups, network connections) from the same machine were flowing in normally, and the data collection rule had no filters that should have blocked it. I spent time troubleshooting this (see below) but ran out of time to fully resolve it.

**What I'd check next:** whether Azure Monitor Agent has some kind of buffering or deduplication behavior that delayed or dropped this specific event, and I'd enable AMA's own diagnostic logging to trace the event through the pipeline step by step.

## Troubleshooting story worth mentioning

A lot of this project ended up being less "write a query" and more "figure out why the data isn't where I expect it." A few real problems I ran into and fixed:

1. **RDP failed logins weren't generating the `4625` event I expected.** Azure's RDP connections use something called Network Level Authentication, which checks your password before Windows' normal login process even starts — so a wrong password over RDP doesn't always create a standard failed-logon event the way I assumed it would. I switched to testing locally on the VM instead, using the `runas` command with a deliberately wrong password, which produces the same event type in a way I could control directly.

2. **Even after generating the right events, they weren't reaching Sentinel.** I eventually traced this to how the Data Collection Rule was set up — a manually built rule using the generic "Windows Event Logs" source type wasn't reliably populating the properly-structured `SecurityEvent` table the way Sentinel's own built-in connector wizard does. Recreating the collection rule through Sentinel's actual connector setup fixed it.

3. **The Sysmon command-line field wasn't where I expected in the XML.** My first attempt tried to grab the field by its position in the data (like "the 10th item"), but Sysmon's format uses named fields instead, so I switched to matching by name directly, which is both more reliable and clearer to read.

None of this was a clean, first-try build — but figuring out *why* data wasn't flowing, and narrowing down whether the problem was on the machine or in the cloud pipeline, is a real part of the job, and I think that process is worth as much as the final working query.

## MITRE ATT&CK Mapping

| Detection | Technique |
|---|---|
| Brute-Force Logon | T1110 — Brute Force |
| Encoded PowerShell | T1059.001 — PowerShell |

## Tuning — why the threshold is 4

I set the brute-force rule to trigger at 4 or more failures, not 1. A threshold of 1 would flag every normal password typo — something that happens to real users constantly, especially right after a password reset. That kind of over-sensitive rule would bury analysts in false alarms and eventually get ignored altogether, which defeats the purpose of having it. A threshold of 4 filters out everyday typos while still catching the fast, repeated pattern that a real brute-force attempt produces — which matched exactly what my own test data showed (my test runs produced 4, 10, 10, and 14 failures per window, all correctly flagged).

This is still a fairly simple, fixed threshold. A more advanced version of this detection would build a baseline of what's "normal" for each account and flag unusual spikes above that baseline, rather than using one fixed number for everyone. A fixed threshold is a reasonable starting point though — it's simple, predictable, and easy for another analyst to review and adjust later.

## What I'd do next

- Fix the Sysmon-to-Sentinel ingestion gap for Detection 2 and confirm it fires a live incident the same way Detection 1 does
- Add an allow-list for known, legitimate uses of encoded PowerShell (e.g. specific admin scripts or config management tools) to cut down false positives
- Correlate the brute-force detection with password-reset events, so a user who mistypes a freshly-reset password isn't treated the same as a real attack
- Add a simple automated response, like disabling an account automatically after a confirmed brute-force incident
- Bring in a second log source (like firewall or DNS logs) to build a more complete picture of an attack, not just the logon activity
