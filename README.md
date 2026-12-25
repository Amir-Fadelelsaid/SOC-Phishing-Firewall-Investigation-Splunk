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
