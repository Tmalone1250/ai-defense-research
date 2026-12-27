#!/usr/bin/env python3
"""Compile the campus policy matrix to one atomic nftables batch per appliance."""

import argparse
import ipaddress
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TABLE = "ag_campus_policy"
MARK = "0xa6060001"
LOG_GROUP = 60


def nft_set(values):
    return "{ " + ", ".join(values) + " }"


def interfaces(values):
    return nft_set(map(json.dumps, values))


def load():
    return json.loads((ROOT / "policy.json").read_text())


class Rules:
    def __init__(self):
        self.chains = {}
        self.actions = {}

    def rule(self, chain, expression, action):
        self.chains.setdefault(chain, []).append(f"{expression} {action}".strip())

    def decision(self, chain, expression, rule_id, verdict, *, mark=False):
        action = f"{rule_id}_{verdict}"
        self.actions[action] = (rule_id, verdict, mark)
        self.rule(chain, expression, f"jump {action}")

    def render(self):
        lines = [f"add table inet {TABLE}", f"delete table inet {TABLE}",
                 f"table inet {TABLE} {{"]
        for action, (rule_id, verdict, mark) in self.actions.items():
            label = f"ag1:{verdict}:{rule_id}"
            lines.extend([
                f"    chain {action} {{",
                f'        counter limit rate 4/second burst 8 packets log prefix "{label}" group {LOG_GROUP} snaplen 96',
                f"        {'ct mark set ' + MARK + ' ' if mark else ''}{'accept' if verdict == 'allow' else 'drop'}",
                "    }",
            ])
        for chain, rules in self.chains.items():
            lines.extend([f"    chain {chain} {{",
                          ("        type filter hook prerouting priority -150; policy accept;"
                           if chain == "prerouting" else
                           f"        type filter hook {chain} priority filter; policy drop;")])
            lines.extend(f"        {rule}" for rule in rules)
            lines.append("    }")
        return "\n".join(lines + ["}", ""])


def service_rules(rules, policy):
    zones = policy["zones"]
    prefixes = [zone["prefix"] for zone in zones]
    relays = [zone["relay"] for zone in zones if zone["relay"]]
    source_sets = {"all_departments": prefixes, "relay_hosts": relays}
    for svc in policy["services"]:
        sources = svc["sources"]
        if isinstance(sources, str):
            sources = source_sets[sources]
        for proto in svc["protocols"]:
            ports = f"{proto} sport {svc['source_port']} " if "source_port" in svc else ""
            expr = (f"ct state new ip saddr {nft_set(sources)} ip daddr {svc['destination']} "
                    f"{ports}{proto} dport {svc['port']}")
            if proto == "tcp":
                expr += " tcp flags & (fin | syn | rst | ack) == syn"
            rules.decision("forward", expr, svc["id"].replace("-", "_"), "allow", mark=True)


def router(policy, name):
    rules = Rules()
    local = [zone for zone in policy["zones"] if zone["router"] == name]
    transit = []
    for link in policy["links"]:
        a, b = link["a"], link["b"]
        if name in (a["router"], b["router"]):
            transit.append((a, b) if name == a["router"] else (b, a))

    rules.rule("input", 'iifname "lo"', "accept")
    rules.rule("output", 'oifname "lo"', "accept")
    for chain in ("input", "output", "forward"):
        rules.decision(chain, "meta nfproto ipv6", "ipv6", "deny")
    for own, peer in transit:
        iface = json.dumps(own["interface"])
        multicast = ["224.0.0.5", "224.0.0.6"]
        rules.rule("input", f"iifname {iface} ip protocol ospf ip ttl 1 ip saddr {peer['address']} "
                   f"ip daddr {nft_set([own['address'], *multicast])}", "accept")
        rules.rule("output", f"oifname {iface} ip protocol ospf ip ttl 1 ip saddr {own['address']} "
                   f"ip daddr {nft_set([peer['address'], *multicast])}", "accept")
    if local:
        uplink = policy["relay_uplinks"][name]
        ingress = next(zone["interface"] for zone in local if zone["id"] == uplink["zone"])
        secondary = nft_set(zone["relay"] for zone in local
                            if zone["relay"] and zone["id"] != uplink["zone"])
        relay = next(svc for svc in policy["services"] if svc["id"] == "dhcp-relay")
        # dnsmasq uses the receiving interface address in the relayed
        # datagram and emits that datagram through the default uplink.
        rules.rule("prerouting", f'iifname "{ingress}" ether saddr {uplink["mac"]} '
                   f"ip saddr {secondary} ip daddr {relay['destination']} "
                   f"udp sport {relay['source_port']} udp dport {relay['port']}", "accept")
    for zone in local:
        iface = json.dumps(zone["interface"])
        network = ipaddress.IPv4Network(zone["prefix"])
        reserved = [zone["gateway"], str(network.network_address), str(network.broadcast_address)]
        rules.rule("prerouting", f"iifname {iface} ip saddr 0.0.0.0 ip daddr 255.255.255.255 "
                   "udp sport 68 udp dport 67", "accept")
        rules.decision("prerouting", f"iifname {iface} ip saddr != {network}", "source", "deny")
        rules.decision("prerouting", f"iifname {iface} ip saddr {nft_set(reserved)}", "source", "deny")
        rules.rule("input", f"iifname {iface} ip daddr {zone['gateway']} "
                   "icmp type echo-request", "accept")
        rules.rule("output", f"oifname {iface} ip saddr {zone['gateway']} "
                   f"ip daddr {network} icmp type echo-reply", "accept")
    transit_if = interfaces([own["interface"] for own, _ in transit])
    known_if = interfaces([own["interface"] for own, _ in transit] +
                          [zone["interface"] for zone in local])
    rules.decision("forward", f"iifname != {known_if}", "unknown_interface", "deny")
    rules.decision("forward", f"oifname != {known_if}", "unknown_interface", "deny")
    if local:
        local_net = nft_set([zone["prefix"] for zone in local])
        rules.decision("forward", f"iifname {transit_if} ip saddr {local_net}", "source", "deny")
        for zone in local:
            rules.decision("forward", f'oifname "{zone["interface"]}" ip daddr != {zone["prefix"]}',
                           "destination", "deny")
    campus = nft_set(zone["prefix"] for zone in policy["zones"])
    # Transit may traverse a building during an OSPF failure without touching
    # its departmental interfaces. ECMP cores must not depend on local flow state.
    rules.rule("forward", f"iifname {transit_if} oifname {transit_if} "
               f"ip saddr {campus} ip daddr {campus}", "accept")
    if local:
        rules.decision("forward", "ct state invalid", "invalid", "deny")
        rules.rule("forward", f"ct mark {MARK} ct state {{ established, related }}", "accept")
        rules.rule("output", f"ct mark {MARK} ct state related", "accept")
        service_rules(rules, policy)
    for chain in ("input", "output", "forward"):
        rules.decision(chain, "", f"default_{chain}", "deny")
    return rules.render()


def ldap_guard(policy):
    svc = next(svc for svc in policy["services"] if svc.get("enforce_at_server"))
    rules = Rules()
    rules.rule("input", 'iifname "lo"', "accept")
    rules.decision("input", "meta nfproto ipv6", "ipv6", "deny")
    rules.decision("forward", "", "default_forward", "deny")
    endpoint = f'ip saddr {nft_set(svc["sources"])} ip daddr {svc["destination"]}'
    rules.rule("input", f'iifname "eth0" {endpoint} tcp dport {svc["port"]} '
               f"ct state established ct mark {MARK}", "accept")
    rules.decision("input", f'iifname "eth0" {endpoint} tcp dport {svc["port"]} ct state new '
                   "tcp flags & (fin | syn | rst | ack) == syn", "ldaps", "allow", mark=True)
    rules.decision("input", "tcp dport { 389, 636 }", "directory", "deny")
    rules.rule("input", "meta nfproto ipv4 ct direction reply ct state { established, related }", "accept")
    rules.decision("input", "", "default_input", "deny")
    return rules.render()


def configurations(policy):
    return {**{r["name"]: router(policy, r["name"]) for r in policy["routers"]},
            next(s["enforce_at_server"] for s in policy["services"] if "enforce_at_server" in s):
                ldap_guard(policy)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, rules in configurations(load()).items():
        (args.output / f"{name}.nft").write_text(rules)


if __name__ == "__main__":
    main()
