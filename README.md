# SOC-Phishing-Firewall-Investigation-Splunk
SOC analyst simulation investigating phishing via splunk log correlation

SOC Analyst Simulation: Phishing & Firewall Investigation (Splunk SIEM)

You worked through a batch of security alerts in Splunk — three phishing-related alerts and one firewall alert — and correctly classified each one as a true or false positive, including catching a genuine false positive in the mix.

For the highest-severity case (a "blacklisted URL blocked by firewall" alert), you:

Triaged the inbound phishing email that flagged a suspicious link
Ran a Splunk query correlating all outbound traffic from the affected source IP to see what actually happened
Found that the malicious link was blocked by the firewall before any connection succeeded, and separately confirmed an unrelated benign search wasn't part of the incident
Classified the alert as a true positive, since the user's system did attempt to reach a blacklisted URL — but correctly determined escalation wasn't needed, since the firewall stopped it before any compromise occurred
Wrote a full SOC-style incident report documenting the IOCs (malicious URL, source/destination IPs, protocol, port, rule triggered) and recommended remediation steps (keep blacklist/threat intel feeds current, reinforce user awareness training, monitor for repeat attempts)
