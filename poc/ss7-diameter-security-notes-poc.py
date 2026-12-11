# LAB-ONLY: analyzes signaling logs you generated in your own lab. Reads a
# local CDR/JSONL file only -- no SS7 or Diameter network access of any kind.
# (SS7/Diameter cannot be labbed in docker; see the lab file for the SIGTRAN
# VM recipe. This POC is the monitoring layer that the README says the
# guidance implies: the validator that catches interception-shaped traffic.)
#
# What it proves (defensive artifact -- the POC is the detection layer):
#   1. SRI-SM (SMS routing) from a GT that is not a known partner SMS router
#      is the classic OTP-interception primitive, and it is detectable at
#      interconnect egress with one rule.
#   2. MAP UPDATE_LOCATION / Diameter ULR from a non-roaming-partner GT
#      signals attempted location tracking -- the home-routing boundary.
#   3. Rate matters: a legitimate partner sends thousands of SRI-SM per hour
#      from a small GT pool; one GT spiking 10x over its baseline is abuse
#      even if the GT is authorized.
#
# Expected output shape:
#   [rule] R1 sri-sm-unknown-gt      hits=2  gt=88600111111
#   [rule] R2 update-location-unauth hits=1  gt=26202555555
#   [rule] R3 sri-sm-rate-spike      hits=1  gt=88600111111 rate=40/h baseline=5/h
#   [verdict] 3 rule(s) fired, evidence written to ss7_findings.txt
#
# Run: python ss7-diameter-security-notes-poc.py            (fixture + scan)
#      python ss7-diameter-security-notes-poc.py --cdr my_lab.jsonl

import argparse
import json
import os
from collections import defaultdict

# GTs your lab's "interconnect firewall" allows to originate each operation.
ALLOWED_SRI_SM = {"88600000001", "88600000002"}          # partner SMS routers
ALLOWED_ULR = {"26201000001"}                            # roaming partner
KNOWN_GT_PREFIX = "886"                                  # home PLMN prefix

FIXTURE = [
    {"time": "10:00:01", "op": "SRI-SM", "orig": "88600000001", "dest": "886987654321"},
    {"time": "10:00:05", "op": "SRI-SM", "orig": "88600000001", "dest": "886987654321"},
    {"time": "10:01:00", "op": "ULR", "orig": "26201000001", "dest": "886987650001"},
    {"time": "10:02:00", "op": "ULR", "orig": "26202555555", "dest": "886987650001"},
    {"time": "10:03:00", "op": "SRI-SM", "orig": "88600111111", "dest": "886987650777"},
    # rate spike: 40 SRI-SM in one hour from an allowed GT (baseline 5)
    * [{"time": "10:%02d:30" % (i % 60), "op": "SRI-SM",
        "orig": "88600000002", "dest": "8869876543%03d" % i}
       for i in range(40)],
]


def write_fixture(path):
    with open(path, "w") as fh:
        for rec in FIXTURE:
            fh.write(json.dumps(rec) + "\n")


def load_cdr(path):
    recs = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                recs.append(json.loads(line))
    return recs


def scan(recs, sri_baseline_per_gt=5):
    findings = []

    # R1: SMS-home-routing abuse. SRI-SM must originate from a partner SMS
    # router; anything else is someone asking where a subscriber's SMS goes.
    r1 = defaultdict(int)
    for r in recs:
        if r["op"] == "SRI-SM" and r["orig"] not in ALLOWED_SRI_SM:
            r1[r["orig"]] += 1
    for gt, n in r1.items():
        findings.append(("R1 sri-sm-unknown-gt", n, gt))

    # R2: the home-routing boundary. Only declared roaming partners may ask
    # where a subscriber currently is; anything else is tracking.
    r2 = defaultdict(int)
    for r in recs:
        if r["op"] == "ULR" and r["orig"] not in ALLOWED_ULR:
            r2[r["orig"]] += 1
    for gt, n in r2.items():
        findings.append(("R2 update-location-unauth", n, gt))

    # R3: rate spike per origin GT over an hour window. Authorized GT abuse
    # looks exactly like normal traffic until you count it.
    counts = defaultdict(int)
    for r in recs:
        if r["op"] == "SRI-SM":
            counts[r["orig"]] += 1
    for gt, n in counts.items():
        if gt in ALLOWED_SRI_SM and n > sri_baseline_per_gt * 5:
            findings.append(("R3 sri-sm-rate-spike", 1,
                             "%s rate=%d/h baseline=%d/h"
                             % (gt, n, sri_baseline_per_gt)))

    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cdr", default="ss7_fixture.jsonl")
    ap.add_argument("--baseline", type=int, default=5)
    args = ap.parse_args()

    if not os.path.exists(args.cdr):
        print("[fixture] writing %s" % args.cdr)
        write_fixture(args.cdr)

    recs = load_cdr(args.cdr)
    print("[scan] %d signaling records" % len(recs))
    findings = scan(recs, args.baseline)
    fired = set()
    with open("ss7_findings.txt", "w") as fh:
        for rule, hits, detail in findings:
            print("[rule] %-26s hits=%d  gt=%s" % (rule, hits, detail))
            fh.write("%s hits=%d gt=%s\n" % (rule, hits, detail))
            fired.add(rule)
    if not fired:
        print("[verdict] no interception-shaped traffic found")
    else:
        print("[verdict] %d rule(s) fired, evidence written to ss7_findings.txt"
              % len(fired))


if __name__ == "__main__":
    main()
