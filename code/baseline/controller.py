"""The baseline controller: fewest hops to each destination, set up once at the start.

On every switch, it installs one rule per host: packets to that host go out of the
port on a path with the fewest hops. It ignores applications, traffic, counts,
table misses and failures, and never changes a rule.
"""
import collections


class Controller:
    def __init__(self, net, topo):
        neighbors = collections.defaultdict(list)  # switch -> [(port, neighbor switch)]
        for switch, ports in topo.ports.items():
            for port, (peer, _) in sorted(ports.items()):
                if peer in topo.ports:
                    neighbors[switch].append((port, peer))
        for host, (edge, host_port) in topo.hosts.items():
            # Breadth-first search outward from the host's switch: each switch reached
            # sends packets for this host back toward the switch it was reached from.
            net.install(edge, host_port, 1, "*", host, "*", "*")
            seen, frontier = {edge}, collections.deque([edge])
            while frontier:
                here = frontier.popleft()
                for _, peer in neighbors[here]:
                    if peer not in seen:
                        seen.add(peer)
                        back = next(p for p, n in neighbors[peer] if n == here)
                        net.install(peer, back, 1, "*", host, "*", "*")
                        frontier.append(peer)

    def on_table_miss(self, switch, pkt):
        pass

    def on_counts(self, switch, counts):
        pass

    def on_port_down(self, switch, port):
        pass

    def on_port_up(self, switch, port):
        pass
