# SS7 and Diameter: the perimeter the protocols never built

SS7 and Diameter were engineered inside a club: a small set of state-owned operators, closed signaling networks, and an assumption that anyone who could reach the signaling plane had already been vetted. The protocols carry no mutual authentication between nodes, no message-level integrity beyond network segregation, and no per-origin authorization of what a peer may request. My thesis from years inside a mobile operator's security team: the vulnerability is not in the protocols' defects but in their trust model, and that model is now connected to the rest of the world through legacy gateways, IPX partners, and a supply chain of roaming hubs. When researchers demonstrated in 2014 that SS7 messages could locate subscribers, intercept SMS, and redirect calls using ordinary signaling access, the industry's first reaction was that the researchers had network access -- which is precisely the point: anyone your two hundred interconnect partners trusts can be you.

## The SS7 attack primitives and what they are actually for

The core SS7 abuse cases reduce to a handful of MAP operations, and each is a well-formed message -- none of this is a protocol violation:

| MAP operation | What it does legitimately | Abuse when unauthorized | Impact class |
|---|---|---|---|
| ProvideSubscriberInfo | network queries subscriber state | cell-level location of any subscriber | tracking |
| SendRoutingInfoForSM | SMS delivery routing | returns IMSI-correlated delivery address | SMS/OTP interception |
| UpdateLocation | mobility registration | registers attacker's node as serving node | call/SMS redirect |
| InsertSubscriberData | provisioning | alters provisioning, affects delivery | service manipulation |
| UpdateGprsLocation | packet-core mobility | routes victim's data session through attacker | data interception |

The OTP-interception chain is the one that leaves the telecom world: SendRoutingInfoForSM plus registration manipulation redirects an inbound SMS to an attacker-controlled node, which is the mechanism demonstrated against real banking 2FA, including the 2017 incidents where SS7 access was used to intercept one-time passwords and drain bank accounts. The mechanism matters for defenders: the fix cannot be a patch, because there is no defect to patch -- it must be a policy layer deciding who is allowed to ask what, which is exactly what GSMA FS.11 guidance and the signaling-firewall/Diameter-edge-agent product category exist to provide.

## Diameter inherits the model and adds TLS as a fig leaf

Diameter (RFC 6733) replaced SS7 in LTE core signaling -- S6a for authentication and location updates between MME and HSS, Gx for policy, Ro for charging -- and unlike SS7 it specifies IPsec or TLS protection for peer connections. But the protection is hop-by-hop transport security, not origin authentication: at every interconnect hop through an IPX, the message is decrypted, routed, and re-encrypted, and the origin of a request is attested by whatever the previous hop says. The attack families carry over almost one-to-one: Update-Location manipulation, abuse of the User-Name and Visited-PLMN-Id AVPs to pose as a roaming subscriber's network, and extraction of IMSI/MSISDN via well-formed requests from a peer who should not be asking. Reading a real S6a exchange makes the structure concrete:

```
# Diameter S6a Authentication-Information Request, decoded (abridged)
<AIR> = Session-Id, Origin-Host:"mme03.visitA.3gppnetwork.org",
        Origin-Realm:"visita.3gppnetwork.org", Destination-Realm:
        "hssa.home.example", Auth-Session-State: NO_STATE_MAINTAINED,
        User-Name: <IMSI>, Visited-PLMN-Id: <PLMN>, RAT-Type: EUTRAN
# every field is attacker-chosen text once you are inside a trusted hop;
# the HSS answers based on Origin-Host/Realm, not on proof of ownership
```

## What TLS actually buys

The deeper meaning: deploying Diameter with TLS does not create a perimeter, it creates a chain of trusted intermediaries, and your security posture is the weakest operator in that chain. Any assessment that stops at "IPsec is enabled on the interconnect" has measured the wrong thing.

## What an interconnect assessment actually tests

A signaling security test is a firewall and policy test, not a protocol test. The work: enumerate every peer that can send you traffic -- direct partners, IPX providers, and the transit visibility you cannot fully enumerate, which is itself a finding -- then craft technically valid messages from an authorized test subscriber and observe what the network answers. The interesting questions are all policy: Will a foreign network's SendRoutingInfoForSM for one of your subscribers be answered without validation? Does your firewall apply the GSMA IR.88-derived rules to the Category 1 message set (location, routing info, subscriber data) that matters most for fraud and tracking? Do you allow roaming partners to perform operations only your own roaming hub should initiate? The capture discipline that makes findings real:

```
# capture and prove the cooperative answer (test IMSI range only)
tshark -i tap0 -d sctp.port=2905,2905 -Y "m3ua || diam" \
       -w interconnect-test.pcap
# in the report: the request, the answered AVPs, the peer that asked,
# and the firewall rule that should have stopped it but did not
```

The pattern is consistent across interconnect assessments: equipment vendors ship permissive defaults, the firewall rules are copy-pasted from a vendor template, and messages GSMA guidance restricts flow freely from peers who have no business asking. The evidence for the report is a captured signaling trace showing the request and the network's cooperative answer -- a finding backed by a trace gets fixed; a claim without one gets debated.

## Building the monitoring layer the guidance implies

Both GSMA and vendor guidance converge on the same control that rarely gets budgeted: signaling monitoring. A firewall enforces policy you anticipated; monitoring answers the questions an incident will actually ask -- which peers queried which subscribers, when, from what origin, and whether the pattern changed. The practical implementation taps the STP or DEA links (a legal-intercept-style capture), normalizes traffic into per-peer, per-operation, per-subscriber records, and profiles them: a partner that suddenly begins issuing location queries it never issued before is a story worth investigating regardless of whether any single message was prohibited. The defender telemetry worth standing up concretely: per-peer operation counters with a baseline window and an anomaly alert on new operation types; alerting on any foreign-origin UpdateLocation for your own PLMN's subscribers outside roaming agreements; alerts on SendRoutingInfoForSM bursts toward a small subscriber set (the OTP-targeting shape); and retention measured in months, because signaling investigations routinely reach back. The same dataset powers fraud analytics, IR.88 compliance reporting, and the evidence package for regulators after an incident. The larger meaning: monitoring converts your interconnect from a black box of trust into a measured relationship, and it is the only control in the stack that keeps working when the abusive message is one your firewall was never told to fear.

## Fraud is the business case nobody budgets against

Operator security teams under-resource signaling security because the classic threat -- state-level subscriber tracking -- feels abstract. What is not abstract is fraud: Wangiri and related schemes riding international signaling paths, SMS-terminated fraud, and OTP-interception attacks that directly enable account takeover against your subscribers' banking relationships.

The economics are blunt: signaling attacks monetize at scale with low marginal cost, the victim of record is your subscriber, and the reputational and regulatory fallout lands on the operator that answered the question. GSMA FS.11 and FS.31 give you the control language, IR.88 gives you the interconnect rules, and monitoring gives you the detection -- a signaling firewall that only blocks is half a control; the ability to reconstruct who asked what about which subscriber, when, is what turns an incident into an investigation.

One assessment taught me to distrust rule exports forever: the firewall was, by every rule-export I read, correctly configured -- and the test messages still went through, because a second, older STP route bypassed the firewall entirely and nobody remembered it existed. The lesson generalizes: in signaling networks the configuration you audit and the path the traffic takes are related only through documentation, and documentation is written by the people who forgot the second route.

In SS7 and Diameter, your security boundary is not your network -- it is the least careful operator your peers trust. Design the interconnect as if the whole signaling planet is asking your HLR questions, because functionally it is.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
