"""Use fewest-hop destination routes and restore missing forwarding rules."""
import collections

import clock


class Controller:
    def __init__(self, net, topo):
        self.net = net
        self.control_delay_ms = topo.control_delay_ms
        self.routes = {switch: {} for switch in topo.ports}
        self.repair_until = {}
        neighbors = collections.defaultdict(list)  # switch -> [(port, neighbor switch)]
        for switch, ports in topo.ports.items():
            for port, (peer, _) in sorted(ports.items()):
                if peer in topo.ports:
                    neighbors[switch].append((port, peer))
        for host, (edge, host_port) in topo.hosts.items():
            # Breadth-first search outward from the host's switch: each switch reached
            # sends packets for this host back toward the switch it was reached from.
            self._install_route(edge, host, host_port)
            seen, frontier = {edge}, collections.deque([edge])
            while frontier:
                here = frontier.popleft()
                for _, peer in neighbors[here]:
                    if peer not in seen:
                        seen.add(peer)
                        back = next(p for p, n in neighbors[peer] if n == here)
                        self._install_route(peer, host, back)
                        frontier.append(peer)

    def _install_route(self, switch, host, port):
        rule_id = self.net.install(switch, port, 1, "*", host, "*", "*")
        self.routes[switch][host] = (port, rule_id)

    def on_table_miss(self, switch, pkt):
        route = self.routes[switch].get(pkt.dst)
        if route is None:
            return

        key = (switch, pkt.dst)
        now = clock.now()
        if now <= self.repair_until.get(key, float("-inf")):
            return

        # Old miss notifications can arrive until one control round trip has passed.
        self.repair_until[key] = now + 2 * self.control_delay_ms
        port, rule_id = route
        self.net.remove(switch, rule_id)
        self._install_route(switch, pkt.dst, port)

    def on_counts(self, switch, counts):
        pass

    def on_port_down(self, switch, port):
        pass

    def on_port_up(self, switch, port):
        pass
