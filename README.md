# Splunk investigation · Phishing and a blocked connection

**Disposition — True positive, closed without escalation in the simulation.** The firewall recorded an attempt to reach a blacklisted URL. The reviewed traffic showed a block and no successful connection to that destination.

## Case notes

I triaged three phishing alerts and one firewall alert. The key question was whether the user reached the flagged destination. I matched the email indicator to outbound activity from the affected source IP and checked the firewall action. A separate benign search did not match the incident.

| Decision | Reason |
| --- | --- |
| Keep the alert as a true positive | The connection attempt occurred even though the control worked. |
| Exclude the unrelated search | Activity from the same source alone was insufficient to link it to the phishing URL. |
| Close within the exercise | The reviewed events showed no successful connection. Endpoint compromise outside that window remains unassessed. |

**Simulation records** · [Capture 1](IMG_5434.png) · [Capture 2](IMG_5435.png) · [Capture 3](IMG_5436.png) · [Capture 4](IMG_5437.png) · [Capture 5](IMG_5438.png)

## Repeat the traffic review

[Example SPL](queries/outbound.spl) uses a documentation IP and sample field names. Set the time picker around the email event, substitute the source IP and map the index and fields to the firewall feed. Compare the destination, URL, port and action across rows. Inspect raw events before treating a missing URL as unrelated.

Escalate for an allowed connection to the same indicator, suspicious endpoint activity or evidence of credential submission. Record timestamps and matching indicators in the case notes.

## Follow-up detections

| Search | Trigger | Triage |
| --- | --- | --- |
| [Allowed after a block](queries/allowed-after-block.spl) | A later allow within ten minutes for the same source, destination, destination port and transport | Compare URLs, rule changes and endpoint logs. Shared hosting can put unrelated URLs on the same IP. |
| [Repeated blocks](queries/repeated-blocks.spl) | At least five blocks across three or more destination IPs from one source in a fixed five-minute bucket | Review automated retries, web filtering and shared source addresses. |

Map the index, field names and action values to the firewall feed. The correlation search expects normalized blocked and allowed actions. It sorts the prior 70 minutes and reports allows in the last hour. Limit high-volume searches to the relevant source and check streamstats limits before using them for alerts. Both searches are follow-ups to the simulation.

### Check the decision rules locally

```sh
python3 tests/check_cases.py
```

[Six synthetic cases](tests/check_cases.py) exercise the thresholds and exclusions using a separate Python reference implementation. [Local results](evidence/reference.txt) cover normalized events inside the search horizon. The Python checks do not parse or execute SPL. Validate field mappings, search limits and event timing in Splunk before operational use.
