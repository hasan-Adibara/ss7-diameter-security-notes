# SS7 and Diameter: the perimeter the protocols never built

SS7 and Diameter were engineered inside a club: a small set of state-owned operators, closed signaling networks, and an assumption that anyone reaching the signaling plane had already been vetted. The protocols carry no mutual authentication between nodes, no message-level integrity beyond network segregation, and no per-origin authorization of what a peer may request. My thesis from years inside a mobile operator's security team: the vulnerability is not in the protocols' defects but in their trust model, and that model is now connected to the rest of the world through legacy gateways, IPX partners, and a supply chain of roaming hubs. When researchers demonstrated in 2014 that SS7 messages could locate subscribers, intercept SMS, and redirect calls using ordinary signaling access, the industry's first reaction was that the researchers had network access -- which is precisely the point: anyone your interconnect partners trusts can be you.

## The SS7 attack primitives and what they are actually for

The core SS7 abuse cases reduce to a handful of MAP operations, and each is a well-formed message -- none is a protocol violation:

| MAP operation | What it does legitimately | Abuse when unauthorized | Impact class |
|---|---|---|---|
| ProvideSubscriberInfo | network queries subscriber state | cell-level location of any subscriber | tracking |
| SendRoutingInfoForSM | SMS delivery routing | returns IMSI-correlated delivery address | SMS/OTP interception |
| UpdateLocation | mobility registration | registers attacker's node as serving node | call/SMS redirect |
| InsertSubscriberData | provisioning | alters provisioning, affects delivery | service manipulation |
| UpdateGprsLocation | packet-core mobility | routes victim's data session through attacker | data interception |

The OTP-interception chain is the one that leaves the telecom world: SendRoutingInfoForSM plus registration manipulation redirects an inbound SMS to an attacker-controlled node, the mechanism demonstrated against real banking 2FA, including the 2017 incidents where SS7 access was used to intercept one-time passwords and drain bank accounts. The mechanism matters for defenders: the fix cannot be a patch, because there is no defect to patch -- it must be a policy layer deciding who is allowed to ask what, which is exactly what GSMA FS.11 guidance and the signaling-firewall/Diameter-edge-agent product category exist to provide.

## The trust chain multiplication: a mental model for the real perimeter

The frame I use to size the exposure is **the trust chain product**: your effective signaling perimeter is not the number of peers you signed agreements with -- it is the product of trust relationships along every chain that reaches you, and products grow faster than anyone budgets for. The arithmetic makes it concrete. An operator with direct agreements to forty partners, each of which roams through hubs with its own partner set, is one well-formed message away from networks it has never heard of: the origin points that can plausibly present themselves to your STP or DRA number in the hundreds to low thousands -- not the forty your documentation lists. Each hop in the chain is a multiplication, and each hop launders the origin: after two IPX hops, the Origin-Host your HSS sees attests only to the last hop's say-so. The model's first consequence redefines "peer": the entity whose discipline your subscribers' security depends on is the weakest operator anywhere in the transit closure of your interconnect graph, and you did not sign anything with them. The second is policy design: because you cannot enumerate the closure, your firewall cannot be a whitelist of friendly origins -- it must refuse by category (no foreign-origin location queries for home subscribers outside active roaming, no subscriber-data operations from interconnect zones), so an origin you never anticipated is handled correctly by default. The third is monitoring: if the perimeter is a product, the only way to see it is per-peer telemetry over observed origin-realms -- new members of your implicit club show up in signaling traffic long before documentation.

## Diameter inherits the model and adds TLS as a fig leaf

Diameter (RFC 6733) replaced SS7 in LTE core signaling -- S6a for authentication and location updates between MME and HSS, Gx for policy, Ro for charging -- and unlike SS7 it specifies IPsec or TLS protection for peer connections. But the protection is hop-by-hop transport security, not origin authentication: at every interconnect hop through an IPX, the message is decrypted, routed, and re-encrypted, and the origin of a request is attested by whatever the previous hop says. The attack families carry over almost one-to-one: Update-Location manipulation, abuse of the User-Name and Visited-PLMN-Id AVPs to pose as a roaming subscriber's network, and extraction of IMSI/MSISDN via well-formed requests from a peer who should not be asking. A real S6a exchange makes the structure concrete:

```
# Diameter S6a Authentication-Information Request, decoded (abridged)
<AIR> = Session-Id, Origin-Host:"mme03.visitA.3gppnetwork.org",
        Origin-Realm:"visita.3gppnetwork.org", Destination-Realm:
        "hssa.home.example", Auth-Session-State: NO_STATE_MAINTAINED,
        User-Name: <IMSI>, Visited-PLMN-Id: <PLMN>, RAT-Type: EUTRAN
# every field is attacker-chosen text once you are inside a trusted hop;
# the HSS answers based on Origin-Host/Realm, not on proof of ownership
```

What TLS actually buys: deploying Diameter with TLS does not create a perimeter, it creates a chain of trusted intermediaries, and your posture is the weakest operator in that chain. Any assessment that stops at "IPsec is enabled on the interconnect" has measured the wrong thing.

## What an interconnect assessment actually tests

A signaling security test is a firewall and policy test, not a protocol test. The work: enumerate every peer that can send you traffic -- direct partners, IPX providers, and the transit visibility you cannot fully enumerate, which is itself a finding -- then craft technically valid messages from an authorized test subscriber and observe what the network answers. The interesting questions are policy: Will a foreign network's SendRoutingInfoForSM for one of your subscribers be answered without validation? Does your firewall apply the GSMA IR.88-derived rules to the Category 1 message set (location, routing info, subscriber data) that matters most for fraud and tracking? Do you allow roaming partners to perform operations only your own roaming hub should initiate? The capture discipline that makes findings real:

```
# capture and prove the cooperative answer (test IMSI range only)
tshark -i tap0 -d sctp.port=2905,2905 -Y "m3ua || diam" \
       -w interconnect-test.pcap
# in the report: the request, the answered AVPs, the peer that asked,
# and the firewall rule that should have stopped it but did not
```

The pattern is consistent across interconnect assessments: vendors ship permissive defaults, firewall rules are copy-pasted from a vendor template, and messages GSMA guidance restricts flow freely from peers who have no business asking. The evidence for the report is a captured trace showing the request and the network's cooperative answer -- a finding backed by a trace gets fixed; a claim without one gets debated.

## The operator's decision path: where signaling assessments go wrong

The decision tree starts at scoping, and the first fork quietly invalidates half the tests you planned. **Fork one: the client wants the test against the production interconnect.** The tempting move is to accept -- test systems do not have two hundred peers, and a lab answer proves nothing about the production firewall. Wrong turn: unbounded production signaling tests can affect real subscribers -- an UpdateLocation against a live IMSI redirects a real person's calls. The right path is production testing with a dedicated test IMSI range, agreed windows, read-shaped probes first, and every message marked so it can be grepped out of any log; the fork is not lab-versus-production, it is controlled-versus-uncontrolled. **Fork two: the firewall rule export looks correct.** The tempting move is to score the control green from the export and spend the remaining test budget elsewhere. That is the wrong turn, and the most expensive one in this domain: an assessment taught me to distrust rule exports forever -- the firewall was, by every export I read, correctly configured, and the test messages still went through, because a second, older STP route bypassed the firewall entirely and nobody remembered it existed. In signaling networks the configuration you audit and the path traffic takes are related only through documentation. The right move is to test from the wire: send the message, capture the answer, and let the trace overrule the export. **Fork three: a restricted operation is answered silently -- no alert, no block.** The tempting move is to file it as a hardening gap at normal priority. Wrong: silent answering is the worst state in this domain -- the policy existed on paper, enforcement failed, and no telemetry noticed, meaning the same failure is already being exploited by anyone in the trust closure who found it commercially. The right move is to treat silent answering as a two-part finding: the enforcement gap and the detection gap, each with its own owner, because fixing the firewall without building the alert leaves you blind to the next variant.

## Building the monitoring layer the guidance implies

Both GSMA and vendor guidance converge on the same control that rarely gets budgeted: signaling monitoring. A firewall enforces policy you anticipated; monitoring answers the questions an incident will actually ask -- which peers queried which subscribers, when, from what origin, and whether the pattern changed. The practical implementation taps the STP or DEA links (a legal-intercept-style capture), normalizes traffic into per-peer, per-operation, per-subscriber records, and profiles them: a partner that suddenly begins issuing location queries it never issued before is a story worth investigating regardless of any single message's legality. The telemetry worth standing up concretely: per-peer operation counters with a baseline window and an anomaly alert on new operation types; alerting on any foreign-origin UpdateLocation for your own PLMN's subscribers outside roaming agreements; alerts on SendRoutingInfoForSM bursts toward a small subscriber set (the OTP-targeting shape); and retention measured in months, because signaling investigations routinely reach back. The same dataset powers fraud analytics, IR.88 compliance reporting, and the evidence package for regulators after an incident. Larger meaning: monitoring converts your interconnect from a black box of trust into a measured relationship, and it is the only control that keeps working when the abusive message is one your firewall was never told to fear.

## The arithmetic of signaling-scale abuse

Volume arithmetic is what makes this domain feel different from enterprise security, and it is worth doing honestly. A national operator's HLR/HSS answers millions of signaling operations a day; at even one malicious location query per second sustained, a tracking operation accumulates 86,400 data points daily -- enough to reconstruct a subscriber's movement pattern in fine grain -- and at signaling rates the constraint is never bandwidth, it is authorization. The OTP window math explains the interception threat's shape: SMS one-time passwords live five to ten minutes, and the interception chain executes in seconds once access exists, so the attack is not a race the defender can win at the protocol layer -- the only latency that matters is between the attacker's first malicious message and your monitoring's first alarm, which is why per-peer anomaly alerting is a security control and not an analytics nicety. The scale also runs against rule management: hundreds of peers times dozens of operation types is thousands of potential policy decisions, which is why per-origin whitelists decay into permissive defaults and why category-based refusal (the GSMA Category 1 set: location, routing info, subscriber data) is the maintainable posture. And the fraud economics close the case: an OTP-interception campaign monetizes through banking accounts whose per-account value dwarfs the marginal cost of each signaling operation, so the defender is not pricing the attack against the cost of messages -- which are free -- but against the value of what a redirected SMS unlocks.

## Where the steps fail, and the recovery that keeps the evidence

Failure in signaling work has specific signatures. **The test IMSI gets no answer at all -- every probe times out.** You notice in the first minutes of the window. Wrong recovery: conclude the firewall works and close the test. Right recovery: verify the probe path first -- signaling route checks, GT translation, the test subscription's provisioning -- because a broken test harness and a working firewall produce identical silence, and scoring the control green off a dead probe is the cheapest false positive in the domain. **Monitoring shows a peer pattern change that looks like abuse.** Wrong recovery: block the peer mid-traffic; roaming partners carry real subscribers, and a wrong blocking call turns a security event into an outage with a diplomatic bill. Right recovery: confirm against the roaming agreement and the observed operation type, alert the partner through the incident path, and block at the category level only after corroboration -- the action sequence matters as much as the detection. **The firewall vendor pushes an update and rules drift.** Wrong recovery: re-audit annually and hope the window was clean. Right recovery: re-run the wire-level probe set after every vendor change window as part of the change checklist, because template drift after updates is the most common way a good policy quietly becomes a permissive one. **A regulator asks, post-incident, which peers queried which subscribers eighteen months back.** Wrong recovery: discover the retention was thirty days. Right recovery: retention policy sized to the regulatory question before the incident, measured in months not weeks, because signaling investigations reach back further than network-operations habits expect. The meta-pattern: failures of evidence hurt longer than failures of enforcement -- a missed block is one attack, a missing trace or a rotted retention window is every subsequent argument lost.

## Fraud is the business case nobody budgets against

Operator security teams under-resource signaling security because the classic threat -- state-level subscriber tracking -- feels abstract. What is not abstract is fraud: Wangiri and related schemes riding international signaling paths, SMS-terminated fraud, and OTP interception that directly enables account takeover against your subscribers' banking relationships.

The economics are blunt: signaling attacks monetize at scale with low marginal cost, the victim of record is your subscriber, and the reputational and regulatory fallout lands on the operator that answered the question. GSMA FS.11 and FS.31 give you the control language, IR.88 gives you the interconnect rules, and monitoring gives you the detection -- a signaling firewall that only blocks is half a control; reconstructing who asked what about which subscriber, when, is what turns an incident into an investigation.

## The dialectic: the strongest signaling defense, and where it genuinely holds

State the defense better than the DEA vendors do. A modern interconnect stack is not defenseless: GSMA FS.11 category-based firewall policies, Diameter edge agents enforcing IR.88-derived rules, IPsec/TLS on peer links, together form a real control plane. That defense is real, and it deserves to be stated at full strength before anyone pokes at it.

The bypass evolution, in the order it ran. Round one: direct exploitation of permissive peers -- answered by firewalls. Round three: abusing legitimate message shapes -- a roaming partner genuinely needs SendRoutingInfoForSM sometimes, so the firewall must pass some messages it cannot distinguish from the abusive ones, is the shape the firewall must pass. Where does the defense genuinely hold? Against high-volume, well-shaped, foreign-origin abuse -- the firewall and monitoring layer catches it. Where it loses: anything that looks like ordinary roaming from inside the trust closure, which is why the trust chain product, not the firewall, remains the perimeter's real definition.

## End-to-end trace: one SMS, from sender to intercepted OTP


1. Submission, "sender -> SMSC": the bank's SMS gateway submits the message; the SMSC holds it for delivery.
2. Routing query, "SMSC -> HLR": the SMSC issues SendRoutingInfoForSM (MAP) or its Diameter equivalent toward the home network, asking where the subscriber is.
3. The illegitimate step, "query -> poisoned answer":
4. Delivery redirection, "answer -> attacker node": the SMSC routes the OTP to the attacker's address per the routing answer.
5. Collection, "node -> attacker": the attacker reads the one-time password seconds later, inside the OTP validity window.
6. Monetization, "OTP -> account": the attacker completes the login or payment the OTP was protecting.
7. The defender's only sight, "account event -> signaling record": nothing in steps 2-6 is visible to the bank; the only telemetry that ever saw the attack is the operator's own signaling capture, and only if per-peer monitoring was recording.

## The same weakness, three tiers of attacker

A script kiddie buys SS7 access from a grey-market "global SMS termination" reseller and runs a GUI that wraps SendRoutingInfoForSM -- loud, unshaped, thousands of queries against random MSISDNs.

An organized intrusion set leases access to one compromised IPX hop, shapes every query to match that hop's legitimate traffic profile, and targets a subscriber list of dozens -- the OTP-interception shape, small enough to sit under rate thresholds, disciplined enough to survive behavioral baselines for weeks.

The advanced actor does not intercept OTPs at all: they hold position. Prediction: tier one generates firewall blocks, tier two generates baseline drift, tier three generates nothing until the subscriber complains -- and by then the signaling evidence is months old,.

## A detection rule for the interception shape

The per-peer baseline rule I consider the minimum viable monitoring, in SPL over normalized signaling records:

```spl
index=signaling operation="SendRoutingInfoForSM"
| bucket _time span=1h
| stats count as sri_count dc(dest_imsi) as imsi_count
        values(origin_host) as origins by peer, _time
| eventstats avg(imsi_count) as base stdev(imsi_count) as sd by peer
| where imsi_count > base + (3 * sd) OR sri_count < 5 AND imsi_count > 10
| eval verdict = case(imsi_count > base + (3*sd), "volume anomaly",
    sri_count < 5 AND imsi_count > 10, "low-volume targeted burst")
```

The false-positive budget: the volume arm fires on legitimate event-driven bursts -- mass-marketing campaigns, disaster-alert fan-outs -- which are known and taggable by campaign calendar. The low-volume arm is the one that earns its keep: fewer than five SendRoutingInfoForSM in an hour from a peer that normally sends none, spread across distinct IMSIs, is the OTP-targeting shape, and its FP rate is near zero because honest peers simply do not query a scattering of your subscribers at low volume.

## What I would hunt next

Three adjacent surfaces. First, the Diameter AVP layer beneath policy: firewalls match operations, but AVP-level abuse (Visited-PLMN-Id spoofing, User-Name construction, Unsupported-Attribute probing) rides inside permitted messages -- I would hunt per-AVP anomalies within allowed operations, which no category rule sees. Second, the SMS home-routing path itself: the SMSC-to-HLR leg inside your own network is trusted by every monitoring rule aimed at interconnect, and an internal compromise there re-creates the interception chain with zero foreign-origin signals. Third, 5G's service-based architecture: the same trust-chain shape is re-emerging over HTTPS/2 between network functions, where token-based authentication replaces GT-based trust and every token issuer becomes the new STP.


In SS7 and Diameter, your security boundary is not your network -- it is the least careful operator your peers trust. Design the interconnect as if the whole signaling planet is asking your HLR questions.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
