from dnslib import DNSRecord, DNSBuffer, RR
from socket import socket, SOCK_DGRAM, AF_INET
from collections import deque
import random
NS_RETRIES = 2  # retries per nameserver before moving on

# Root servers (IPv4)
ROOT_SERVERS = [
    "199.7.83.42",   # l.root-servers.net
    "192.5.5.241",   # f.root-servers.net
    "198.97.190.53", # h.root-servers.net
    "192.58.128.30", # j.root-servers.net
]
DNS_PORT = 53

def get_dns_record(udp_socket, domain: str, parent_server_ip: str, record_type: str):
    """
    Sends a single DNS query and returns (header, questions, answers, authorities, additionals).
    """
    query = DNSRecord.question(domain, qtype=record_type)
    query.header.rd = 0
    udp_socket.sendto(query.pack(), (parent_server_ip, DNS_PORT))
    packet, _ = udp_socket.recvfrom(8192)
    buffer = DNSBuffer(packet)

    record = DNSRecord.parse(packet)
    header = record.header
    questions, answers, authorities, additionals = [], [], [], []

    for i in range(len(record.questions)):
        questions.append(record.questions[i])
    for j in range(len(record.rr)):
        answers.append(record.rr[j])
    for k in range(len(record.auth)):
        authorities.append(record.auth[k])
    for m in range(len(record.ar)):
        additionals.append(record.ar[m])

    return header, questions, answers, authorities, additionals


cache_rows = []     # list of dicts: {"type": str, "key": str, "value": str}
ns_cache = {}       # zone -> [ns_ip,...]
a_cache = {}        # host -> [a_ip,...]
aaaa_cache = {}     # host -> [aaaa_ip,...]
cname_cache = {}    # host -> alias (str)


def cache_add(entry_type, key, value):
    if entry_type == "NS":
        ns_cache[key] = list(value)
        value_string = ", ".join(value)
    elif entry_type == "A":
        a_cache[key] = list(value)
        value_string = ", ".join(value)
    elif entry_type == "AAAA":
        aaaa_cache[key] = list(value)
        value_string = ", ".join(value)
    elif entry_type == "CNAME":
        cname_cache[key] = str(value)
        value_string = str(value)
    else:
        return

    cache_rows.append({"type": entry_type, "key": key, "value": value_string})


def cache_list():
    if not cache_rows:
        print("(cache empty)")
        print()
        return

    print("{:<4}{:<6}{:<35}{:<45}".format("#", "TYPE", "KEY", "VALUE"))
    print("-" * (4 + 6 + 35 + 45))
    for i, row in enumerate(cache_rows, start=1):
        key = row["key"]
        value = row["value"]
        key_print = key[:34] + "..." if len(key) > 35 else key
        value_print = value[:44] + "..." if len(value) > 45 else value
        print("{:<4}{:<6}{:<35}{:<45}".format(i, row["type"], key_print, value_print))
    print()


def cache_clear():
    cache_rows.clear()
    ns_cache.clear()
    a_cache.clear()
    aaaa_cache.clear()
    cname_cache.clear()
    print("Cache cleared.")
    print()


def cache_remove(n: int):
    if n < 1 or n > len(cache_rows):
        print(f"Cache entry #{n} does not exist.")
        print()
        return

    row = cache_rows.pop(n - 1)

    if row["type"] == "NS":
        if ns_cache.get(row["key"]) and ", ".join(ns_cache[row["key"]]) == row["value"]:
            ns_cache.pop(row["key"], None)
    elif row["type"] == "A":
        if a_cache.get(row["key"]) and ", ".join(a_cache[row["key"]]) == row["value"]:
            a_cache.pop(row["key"], None)
    elif row["type"] == "AAAA":
        if aaaa_cache.get(row["key"]) and ", ".join(aaaa_cache[row["key"]]) == row["value"]:
            aaaa_cache.pop(row["key"], None)
    elif row["type"] == "CNAME":
        if cname_cache.get(row["key"]) == row["value"]:
            cname_cache.pop(row["key"], None)

    print(f"Removed cache entry #{n}.")
    print()


def split_labels(name: str):
    clean = name.rstrip(".")
    parts = clean.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def glue_ips(additionals):
    glue = {}
    for rr in additionals:
        if rr.rtype == 1:  # A
            host = str(rr.rname).rstrip(".")
            ip = str(rr.rdata)
            glue.setdefault(host, []).append(ip)
    return glue



def ipsv6_for_name(name, answers):
    target = name.rstrip(".")
    results = []
    for rr in answers:
        if rr.rtype == 28 and str(rr.rname).rstrip(".") == target:  # AAAA
            results.append(str(rr.rdata))
    return results


def glue_ips_v6(additionals):
    glue = {}
    for rr in additionals:
        if rr.rtype == 28:  # AAAA
            host = str(rr.rname).rstrip(".")
            ip = str(rr.rdata)
            glue.setdefault(host, []).append(ip)
    return glue
def ips_for_name(name, answers):
    target = name.rstrip(".")
    results = []
    for rr in answers:
        if rr.rtype == 1 and str(rr.rname).rstrip(".") == target:
            results.append(str(rr.rdata))
    return results


def cnames_for_name(name, answers):
    target = name.rstrip(".")
    results = []
    for rr in answers:
        if rr.rtype == 5 and str(rr.rname).rstrip(".") == target:
            results.append(str(rr.rdata).rstrip("."))
    return results


def ns_hostnames(authorities):
    hosts = []
    for rr in authorities:
        if rr.rtype == 2:  # NS
            hosts.append(str(rr.rdata).rstrip("."))
    return hosts


def resolve_ns_ips(sock, ns_hosts):
    ips = []
    for host in ns_hosts:
        if host in a_cache:
            ips.extend(a_cache[host])
            continue

        resolved = resolve_record(sock, host, "A", quiet=True)
        if resolved:
            ips.extend(resolved)

    # remove duplicates
    seen = set()
    unique_ips = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)
    return unique_ips



def resolve_record(sock, domain, rtype, quiet=False):
    name = domain.rstrip(".")

    # Cache check by rtype
    if rtype == "A" and name in a_cache:
        if not quiet:
            print(f"[A][CACHE] {name} -> {', '.join(a_cache[name])}")
            print()
        return a_cache[name]
    if rtype == "AAAA" and name in aaaa_cache:
        if not quiet:
            print(f"[AAAA][CACHE] {name} -> {', '.join(aaaa_cache[name])}")
            print()
        return aaaa_cache[name]

    # Follow cached CNAME chain if present
    current = name
    seen_aliases = set()
    while current in cname_cache:
        alias = cname_cache[current]
        if alias in seen_aliases:
            break
        seen_aliases.add(alias)
        current = alias

    candidate_ns_ips = list(ROOT_SERVERS)
    random.shuffle(candidate_ns_ips)
    tld_printed = False
    printed_auth_zones = set()

    iterations = 0
    while iterations <= 40:
        iterations += 1
        last_exception = None
        progressed = False

        # Exhaustively try all candidates at this level
        ns_queue = deque(candidate_ns_ips)

        while ns_queue:
            ns_ip = ns_queue.popleft()

            # Per-NS retry loop
            for attempt in range(NS_RETRIES):
                try:
                    header, questions, answers, authorities, additionals = get_dns_record(
                        sock, current, ns_ip, rtype
                    )

                    # Direct answer for requested type
                    if rtype == "A":
                        addresses = ips_for_name(current, answers)
                    else:
                        addresses = ipsv6_for_name(current, answers)
                    if addresses:
                        if rtype == "A":
                            cache_add("A", current, addresses)
                            if not quiet:
                                print(f"[A][AUTH] {current} -> {', '.join(addresses)} (from {ns_ip})")
                                print()
                        else:
                            cache_add("AAAA", current, addresses)
                            if not quiet:
                                print(f"[AAAA][AUTH] {current} -> {', '.join(addresses)} (from {ns_ip})")
                                print()
                        if current != name:
                            cache_add("CNAME", name, current)
                        return addresses

                    # CNAME processing
                    aliases = cnames_for_name(current, answers)
                    if aliases:
                        alias = aliases[0]
                        if not quiet:
                            print(f"[ALIAS] {current} -> {alias} (from {ns_ip})")
                        cache_add("CNAME", current, alias)
                        current = alias
                        candidate_ns_ips = list(ROOT_SERVERS)
                        random.shuffle(candidate_ns_ips)
                        progressed = True
                        ns_queue.clear()  # switch to new candidate set
                        break  # break retry loop

                    # NS referral handling
                    ns_hosts = ns_hostnames(authorities)
                    if ns_hosts:
                        glue4 = glue_ips(additionals)
                        next_ns_ips = []
                        for h in ns_hosts:
                            next_ns_ips.extend(glue4.get(h, []))

                        if not next_ns_ips:
                            # Resolve nameserver hostnames to A records
                            resolved_ips = resolve_ns_ips(sock, ns_hosts)
                            next_ns_ips.extend(resolved_ips)

                        # Determine zone label for printing/caching
                        zone = None
                        for z in split_labels(current)[1:]:
                            if any(h.endswith(z) for h in ns_hosts):
                                zone = z
                                break

                        if zone and next_ns_ips:
                            cache_add("NS", zone, next_ns_ips)
                            if zone.count(".") == 0 and not tld_printed:
                                print(f"[TLD][ROOT] NS for .{zone} -> {', '.join(next_ns_ips)}")
                                tld_printed = True
                            else:
                                if zone not in printed_auth_zones:
                                    print(f"[AUTH][TLD] NS for {zone} -> {', '.join(next_ns_ips)}")
                                    printed_auth_zones.add(zone)

                        if next_ns_ips:
                            # remove duplicates
                            seen = set()
                            dedup = []
                            for ip in next_ns_ips:
                                if ip not in seen:
                                    seen.add(ip)
                                    dedup.append(ip)
                            candidate_ns_ips = dedup
                            random.shuffle(candidate_ns_ips)
                            progressed = True
                            ns_queue.clear()
                            break

                    # No useful data from this server; try next NS
                    break

                except (socket.timeout, OSError) as e:
                    last_exception = e
                    # retry same NS if attempts remain; else fall through to next server
                    if attempt + 1 < NS_RETRIES:
                        continue
                except Exception as e:
                    last_exception = e
                    # move to next server
                    break

            if progressed:
                # We switched to a new candidate set (CNAME or referral). Break to outer while.
                break

        if not progressed:
            if last_exception:
                print(f"[ERROR] Query failed after trying {len(candidate_ns_ips)} NS: {last_exception}")
                print()
            else:
                print("[ERROR] No referral or answer received.")
                print()
            return None

    print("[ERROR] Too many iterations, giving up.")
    print()
    return None


if __name__ == "__main__":
    sock = socket(AF_INET, SOCK_DGRAM)
    sock.settimeout(2)

    while True:
        user_input = input("Enter a domain (.exit, .list, .clear, .remove N) > ").strip()

        if not user_input:
            continue

        if user_input == ".exit":
            break

        if user_input == ".list":
            cache_list()
            continue

        if user_input == ".clear":
            cache_clear()
            continue

        if user_input.startswith(".remove"):
            args = user_input.split()
            if len(args) != 2 or not args[1].isdigit():
                print("Usage: .remove N")
                print()
                continue
            cache_remove(int(args[1]))
            continue

        # Resolve domain (IPv4 and IPv6)
        v4 = resolve_record(sock, user_input, "A", quiet=False)
        v6 = resolve_record(sock, user_input, "AAAA", quiet=False)

        if v4 or v6:
            if v4:
                print("Final IPv4:", ", ".join(v4))
            if v6:
                print("Final IPv6:", ", ".join(v6))
            print()
        else:
            print("Unable to resolve (NXDOMAIN/SERVFAIL/timeout).")
            print()

    sock.close()
