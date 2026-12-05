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
        self.link_delay = {}
        for link in topo.links:
            capacity = link.rate_mbps * 1000 * topo.report_ms / 8
            for endpoint in ((link.a, link.a_port), (link.b, link.b_port)):
                self.interval_capacity[endpoint] = capacity
                self.link_delay[endpoint] = link.delay_ms
        self.max_capacity = max(self.interval_capacity.values(), default=1)
        self.neighbors = {
            switch: [
                (peer, peer_port)
                for _, (peer, peer_port) in sorted(ports.items())
                if peer in topo.ports
            ]
            for switch, ports in topo.ports.items()
        }
        self.bulk_port = topo.app_ports["bulk"]
        # Leave space for flow rules when the simulator provides an unlimited table.
        self.class_routes = topo.table_size is None
        self.bulk_paths = {}
        self.bulk_activity = {}
        self.port_load = {}
        self.next_bulk_move = 0
        self.update_routes()

    def update_routes(self):
        desired = {}
        self.bulk_defaults = {}
        for host, (edge, host_port) in self.topo.hosts.items():
            if self.class_routes:
                video = self.shortest_paths(edge, host_port, "video")
                web = self.shortest_paths(edge, host_port, "web")
                self.bulk_defaults[host] = self.shortest_paths(edge, host_port, "bulk")
                for switch, port in web.items():
                    desired[switch, "*", host, self.topo.app_ports["web"], "*"] = (1, port)
                for switch, port in video.items():
                    desired[switch, "*", host, self.topo.app_ports["video"], "*"] = (2, port)
                    desired[switch, "*", host, "*", self.topo.app_ports["video"]] = (3, port)
            else:
                for switch, port in self.shortest_paths(edge, host_port, "shared").items():
                    desired[switch, "*", host, "*", "*"] = (1, port)

        for flow, path in self.bulk_paths.items():
            src, dst, _, _ = flow
            if not path or any(hop in self.down_ports for hop in path):
                path = self.trace_path(src, dst, self.bulk_defaults[dst])
                self.bulk_paths[flow] = path
            for switch, port in path:
                desired[switch, *flow] = (4, port)

        for key, (priority, port, rule_id) in list(self.rules.items()):
            if desired.get(key) != (priority, port):
                self.net.remove(key[0], rule_id)
                del self.rules[key]
                del self.rule_installed_at[key]
        for key, (priority, port) in desired.items():
            if key not in self.rules:
                self.install_rule(key, priority, port)

    def shortest_paths(self, edge, host_port, traffic_class, bulk_load=None, current_path=()):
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
                capacity = self.interval_capacity[outgoing_port]
                delay = self.link_delay[outgoing_port]
                if traffic_class == "video":
                    cost += delay / 40
                elif traffic_class == "web":
                    cost += delay / 80 + self.max_capacity / capacity / 2
                elif traffic_class == "bulk":
                    cost *= self.max_capacity / capacity
                if bulk_load is not None:
                    load, measured_at = self.port_load.get(outgoing_port, (0, float("-inf")))
                    if clock.now() - measured_at > self.topo.report_ms:
                        continue
                    if outgoing_port not in current_path:
                        load += bulk_load
                    utilization = load / capacity
                    if utilization > 0.9:
                        continue
                    cost = 1 + utilization + self.max_capacity / capacity / 4
                candidate = distance + cost
                if candidate < distances.get(peer, float("inf")):
                    distances[peer] = candidate
                    # Route back toward the destination using the peer's port.
                    forwarding_ports[peer] = peer_port
                    heapq.heappush(frontier, (candidate, next(order), peer))
        return forwarding_ports

    def trace_path(self, src, dst, ports):
        switch, _ = self.topo.hosts[src]
        if switch not in ports:
            return ()
        destination, _ = self.topo.hosts[dst]
        path = []
        while switch != destination:
            port = ports[switch]
            path.append((switch, port))
            switch, _ = self.topo.ports[switch][port]
        path.append((switch, ports[switch]))
        return tuple(path)

    def install_rule(self, key, priority, port):
        switch, src, dst, sport, dport = key
        rule_id = self.net.install(switch, port, priority, src, dst, sport, dport)
        self.rules[key] = (priority, port, rule_id)
        self.rule_installed_at[key] = clock.now()

    def on_table_miss(self, switch, pkt):
        flow = (pkt.src, pkt.dst, pkt.sport, pkt.dport)
        if self.class_routes and pkt.dport == self.bulk_port:
            if flow not in self.bulk_paths:
                self.bulk_paths[flow] = self.trace_path(pkt.src, pkt.dst, self.bulk_defaults[pkt.dst])
                self.bulk_activity[flow] = (clock.now(), 0, float("-inf"))
                self.update_routes()
                return
            key = (switch, *flow)
        elif self.class_routes:
            if pkt.dport == self.topo.app_ports["video"]:
                key = (switch, "*", pkt.dst, "*", pkt.dport)
            else:
                key = (switch, "*", pkt.dst, pkt.sport, "*")
        else:
            key = (switch, "*", pkt.dst, "*", "*")
        route = self.rules.get(key)
        if route is None:
            return

        # Miss reports can arrive while the install is in flight or just applied.
        round_trip_ms = 2 * self.topo.control_delay_ms
        if clock.now() <= self.rule_installed_at[key] + round_trip_ms:
            return

        priority, port, rule_id = route
        self.net.remove(switch, rule_id)
        self.install_rule(key, priority, port)

    def rebalance_bulk(self, now):
        if now < self.next_bulk_move:
            return
        expired = [
            flow for flow, (last_active, _, _) in self.bulk_activity.items()
            if now - last_active > max(2000, 5 * self.topo.report_ms)
        ]
        for flow in expired:
            del self.bulk_paths[flow]
            del self.bulk_activity[flow]
        if expired:
            self.update_routes()
        candidates = sorted(
            self.bulk_activity.items(), key=lambda entry: entry[1][1], reverse=True
        )
        for flow, (_, load, measured_at) in candidates:
            if not load or now - measured_at > self.topo.report_ms:
                continue
            path = self.bulk_paths[flow]
            congested = {
                port for port in path
                if port in self.port_load and port in self.busy_ports
                and now - self.port_load[port][1] <= self.topo.report_ms
                and self.port_load[port][0] > 0.8 * self.interval_capacity[port]
            }
            if not congested:
                continue
            src, dst, _, _ = flow
            edge, host_port = self.topo.hosts[dst]
            ports = self.shortest_paths(edge, host_port, "bulk", load, path)
            alternate = self.trace_path(src, dst, ports)
            if not alternate or not congested.difference(alternate):
                continue
            self.bulk_paths[flow] = alternate
            self.update_routes()
            # Let the change arrive and collect a full post-move report interval.
            self.next_bulk_move = now + 2 * (self.topo.control_delay_ms + self.topo.report_ms)
            return

    def on_counts(self, switch, counts):
        previous = self.previous_counts.get(switch, {})
        self.previous_counts[switch] = counts
        bytes_by_port = {}
        now = clock.now()
        for (rule_switch, src, dst, sport, dport), (_, port, rule_id) in self.rules.items():
            if rule_switch == switch and rule_id in counts:
                delta = counts[rule_id] - previous.get(rule_id, 0)
                bytes_by_port[port] = bytes_by_port.get(port, 0) + delta
                if src != "*" and self.topo.hosts[src][0] == switch:
                    flow = (src, dst, sport, dport)
                    last_active, _, _ = self.bulk_activity[flow]
                    self.bulk_activity[flow] = (now if delta else last_active, delta, now)

        changed = False
        for port in self.topo.ports[switch]:
            endpoint = (switch, port)
            capacity = self.interval_capacity.get(endpoint)
            if capacity is None or endpoint in self.down_ports:
                continue
            load = bytes_by_port.get(port, 0)
            self.port_load[endpoint] = (load, now)
            utilization = load / capacity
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
        if self.class_routes:
            self.rebalance_bulk(now)

    def on_port_down(self, switch, port):
        endpoint = (switch, port)
        if endpoint in self.down_ports:
            return
        endpoints = (endpoint, self.topo.ports[switch][port])
        self.down_ports.update(endpoints)
        self.busy_ports.difference_update(endpoints)
        for endpoint in endpoints:
            self.threshold_streaks.pop(endpoint, None)
            self.port_load.pop(endpoint, None)
        self.update_routes()

    def on_port_up(self, switch, port):
        peer = self.topo.ports[switch][port]
        if peer[0] not in self.topo.ports:
            # Host-port up is sent when a switch recovers with an empty table.
            for key, (_, _, rule_id) in list(self.rules.items()):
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
