#!/usr/bin/env python3
"""Race several DNS resolvers and compare their answers.

Zero dependencies: DNS queries are built and parsed by hand over UDP,
so this runs anywhere Python 3.9+ does. Useful for spotting a slow
resolver, or one whose answers diverge from the rest (a hint of
hijacking, stale caches, or split-horizon views you did not expect).
"""
import argparse
import json
import random
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor

DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "223.5.5.5", "119.29.29.29"]


def build_query(domain, qid):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD set
    question = b"".join(
        struct.pack("B", len(label)) + label.encode() for label in domain.rstrip(".").split(".")
    )
    return header + question + b"\x00" + struct.pack(">HH", 1, 1)  # A, IN


def skip_name(data, offset):
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer
            return offset + 2
        offset += 1 + length
    raise ValueError("truncated name")


def parse_answers(data, qid):
    if len(data) < 12:
        raise ValueError("short response")
    rid, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        raise ValueError("mismatched transaction id")
    offset = 12
    for _ in range(qd):
        offset = skip_name(data, offset) + 4
    addresses = []
    for _ in range(an):
        offset = skip_name(data, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        if rtype == 1 and rdlen == 4:
            addresses.append(socket.inet_ntoa(rdata))
    return sorted(addresses)


def query(resolver, domain, timeout):
    qid = random.randint(0, 0xFFFF)
    packet = build_query(domain, qid)
    started = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (resolver, 53))
            data, _ = sock.recvfrom(2048)
        answers = parse_answers(data, qid)
        return {"resolver": resolver, "ms": round((time.perf_counter() - started) * 1000, 1),
                "answers": answers, "error": None}
    except Exception as exc:  # timeout, parse error, unreachable...
        return {"resolver": resolver, "ms": None, "answers": [], "error": str(exc)}


def race(domain, resolvers, timeout):
    with ThreadPoolExecutor(max_workers=len(resolvers)) as pool:
        results = list(pool.map(lambda r: query(r, domain, timeout), resolvers))
    results.sort(key=lambda r: (r["ms"] is None, r["ms"] or 0))
    answer_sets = {tuple(r["answers"]) for r in results if not r["error"] and r["answers"]}
    return {"domain": domain, "consistent": len(answer_sets) == 1, "results": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Race DNS resolvers and compare A-record answers.")
    parser.add_argument("domains", nargs="+", help="domain(s) to look up")
    parser.add_argument("-r", "--resolvers", default=",".join(DEFAULT_RESOLVERS),
                        help="comma-separated resolver IPs (default: %(default)s)")
    parser.add_argument("-t", "--timeout", type=float, default=3.0, help="per-query timeout seconds")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = parser.parse_args(argv)

    resolvers = [r.strip() for r in args.resolvers.split(",") if r.strip()]
    reports = [race(d, resolvers, args.timeout) for d in args.domains]

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            verdict = "consistent" if report["consistent"] else "DIVERGENT answers!"
            print(f"\n{report['domain']}  ({verdict})")
            for r in report["results"]:
                if r["error"]:
                    print(f"  {r['resolver']:<15}  error: {r['error']}")
                else:
                    print(f"  {r['resolver']:<15}  {r['ms']:>7.1f} ms  {', '.join(r['answers']) or '(no A records)'}")
    return 0 if all(r["consistent"] for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
