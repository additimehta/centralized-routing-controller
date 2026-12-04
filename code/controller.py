"""Maintain shortest-path forwarding rules as link availability and load change."""
import heapq
import itertools

import clock


class Controller:
    def __init__(self, net, topo):
        self.net = net
        self.topo = topo
        self.down_ports = set()
        self.rules = {}
        self.rule_installed_at = {}
        self.previous_counts = {}
        self.busy_ports = set()
        self.threshold_streaks = {}
        self.interval_capacity = {}
        for link in topo.links:
            capacity = link.rate_mbps * 1000 * topo.report_ms / 8
            self.interval_capacity[link.a, link.a_port] = capacity
            self.interval_capacity[link.b, link.b_port] = capacity
        self.neighbors = {
            switch: [
                (peer, peer_port)
                for _, (peer, peer_port) in sorted(ports.items())
                if peer in topo.ports
            ]
            for switch, ports in topo.ports.items()
        }
        self.bulk_port = topo.app_ports["bulk"]
        # Leave room for a regular rule and a possible bulk override per host.
        self.bulk_routes_enabled = (
            topo.table_size is None or 2 * len(topo.hosts) <= topo.table_size
        )
        self.min_link_capacity = min(self.interval_capacity.values(), default=1)
        self.update_routes()

    def update_routes(self):
        desired = {}
        for host, (edge, host_port) in self.topo.hosts.items():
            regular = self.shortest_paths(edge, host_port)
            desired.update(((switch, host, "*"), port) for switch, port in regular.items())
            if self.bulk_routes_enabled:
                bulk = self.shortest_paths(edge, host_port, regular)
                # The regular rule serves both classes wherever their next hops agree.
                desired.update(
                    ((switch, host, self.bulk_port), port)
                    for switch, port in bulk.items()
                    if port != regular[switch]
                )

        for key, (port, rule_id) in list(self.rules.items()):
            if desired.get(key) != port:
                self.net.remove(key[0], rule_id)
                del self.rules[key]
                del self.rule_installed_at[key]
        for key, port in desired.items():
            if key not in self.rules:
                self.install_rule(key, port)

    def shortest_paths(self, edge, host_port, regular=None):
        distances = {edge: 0}
        forwarding_ports = {edge: host_port}
        # Break equal-cost ties in discovery order, as the baseline BFS does.
        order = itertools.count()
        frontier = [(0, next(order), edge)]
        while frontier:
            distance, _, switch = heapq.heappop(frontier)
            if distance != distances[switch]:
                continue
            for peer, peer_port in self.neighbors[switch]:
                outgoing_port = (peer, peer_port)
                if outgoing_port in self.down_ports:
                    continue
                cost = 3 if outgoing_port in self.busy_ports else 1
                if regular is not None:
                    # Prefer higher-capacity ports away from the regular path.
                    cost *= 1 + self.min_link_capacity / self.interval_capacity[outgoing_port]
                    if regular[peer] == peer_port:
                        cost += 2
                candidate = distance + cost
                if candidate < distances.get(peer, float("inf")):
                    distances[peer] = candidate
                    # Route back toward the destination using the peer's port.
                    forwarding_ports[peer] = peer_port
                    heapq.heappush(frontier, (candidate, next(order), peer))
        return forwarding_ports

    def install_rule(self, key, port):
        switch, host, dport = key
        priority = 1 if dport == "*" else 2
        rule_id = self.net.install(switch, port, priority, "*", host, "*", dport)
        self.rules[key] = (port, rule_id)
        self.rule_installed_at[key] = clock.now()

    def on_table_miss(self, switch, pkt):
        key = (switch, pkt.dst, pkt.dport)
        if key not in self.rules:
            key = (switch, pkt.dst, "*")
        route = self.rules.get(key)
        if route is None:
            return

        # Miss reports can arrive while the install is in flight or just applied.
        round_trip_ms = 2 * self.topo.control_delay_ms
        if clock.now() <= self.rule_installed_at[key] + round_trip_ms:
            return

        port, rule_id = route
        self.net.remove(switch, rule_id)
        self.install_rule(key, port)

    def on_counts(self, switch, counts):
        previous = self.previous_counts.get(switch, {})
        self.previous_counts[switch] = counts
        bytes_by_port = {}
        for (rule_switch, _, _), (port, rule_id) in self.rules.items():
            if rule_switch == switch and rule_id in counts:
                delta = counts[rule_id] - previous.get(rule_id, 0)
                bytes_by_port[port] = bytes_by_port.get(port, 0) + delta

        changed = False
        for port in self.topo.ports[switch]:
            endpoint = (switch, port)
            capacity = self.interval_capacity.get(endpoint)
            if capacity is None or endpoint in self.down_ports:
                continue
            utilization = bytes_by_port.get(port, 0) / capacity
            busy = endpoint in self.busy_ports
            crossed_threshold = utilization < 0.5 if busy else utilization > 0.8
            if not crossed_threshold:
                self.threshold_streaks.pop(endpoint, None)
                continue
            streak = self.threshold_streaks.get(endpoint, 0) + 1
            # Give traffic more time to settle before making a busy port cheap again.
            required_reports = 5 if busy else 2
            if streak < required_reports:
                self.threshold_streaks[endpoint] = streak
                continue
            self.threshold_streaks.pop(endpoint, None)
            if busy:
                self.busy_ports.remove(endpoint)
            else:
                self.busy_ports.add(endpoint)
            changed = True

        if changed:
            self.update_routes()

    def on_port_down(self, switch, port):
        endpoint = (switch, port)
        if endpoint in self.down_ports:
            return
        endpoints = (endpoint, self.topo.ports[switch][port])
        self.down_ports.update(endpoints)
        self.busy_ports.difference_update(endpoints)
        for endpoint in endpoints:
            self.threshold_streaks.pop(endpoint, None)
        self.update_routes()

    def on_port_up(self, switch, port):
        peer = self.topo.ports[switch][port]
        if peer[0] not in self.topo.ports:
            # Host-port up is sent when a switch recovers with an empty table.
            for key, (_, rule_id) in list(self.rules.items()):
                if key[0] == switch:
                    self.net.remove(switch, rule_id)
                    del self.rules[key]
                    del self.rule_installed_at[key]
            self.update_routes()
        elif (switch, port) in self.down_ports:
            # The simulator reports a link up when both endpoints can use it.
            self.down_ports.discard((switch, port))
            self.down_ports.discard(peer)
            self.update_routes()
