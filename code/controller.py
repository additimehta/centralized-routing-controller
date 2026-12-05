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
        self.web_port = topo.app_ports["web"]
        # Leave space for flow rules when the simulator provides an unlimited table.
        self.class_routes = topo.table_size is None
        self.transfer_paths = {}
        self.transfer_activity = {}
        self.port_load = {}
        self.flow_load = {}
        self.pending_load = {}
        # The first packet identifies the transfer, but does not announce its rate.
        self.initial_transfer_bytes = 8 * 1000 * topo.report_ms / 8
        self.next_bulk_move = 0
        self.update_routes()

    def update_routes(self):
        desired = {}
        for host, (edge, host_port) in self.topo.hosts.items():
            if self.class_routes:
                video = self.shortest_paths(edge, host_port, "video")
                for switch, port in video.items():
                    desired[switch, "*", host, self.topo.app_ports["video"], "*"] = (2, port)
                    desired[switch, "*", host, "*", self.topo.app_ports["video"]] = (3, port)
            else:
                for switch, port in self.shortest_paths(edge, host_port, "shared").items():
                    desired[switch, "*", host, "*", "*"] = (1, port)

        for flow, path in self.transfer_paths.items():
            src, dst, _, _ = flow
            if not path or any(hop in self.down_ports for hop in path):
                previous = path
                path = self.choose_transfer_path(flow, self.transfer_activity[flow][1])
                self.transfer_paths[flow] = path
                self.record_assignment(flow, path, previous, self.transfer_activity[flow][1])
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

    def shortest_paths(self, edge, host_port, traffic_class, offered_bytes=0, current_path=(), require_headroom=False):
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
                elif traffic_class != "shared":
                    load = self.estimated_load(outgoing_port)
                    if outgoing_port not in current_path:
                        load += offered_bytes
                    utilization = load / capacity
                    if require_headroom and utilization > 0.9:
                        continue
                    # Keep the capacity preference while making overloaded links expensive.
                    if traffic_class == "web":
                        cost += delay / 80 + self.max_capacity / capacity / 2
                    else:
                        cost *= self.max_capacity / capacity
                    cost += utilization + 4 * max(0, utilization - 0.8)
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

    def estimated_load(self, endpoint):
        measured, measured_at = self.port_load.get(endpoint, (0, float("-inf")))
        reported_flows = self.flow_load.get(endpoint, {})
        for flow, (expected, fresh_at, path) in self.pending_load.items():
            if measured_at < fresh_at and endpoint in path:
                measured += max(0, expected - reported_flows.get(flow, 0))
        return measured

    def choose_transfer_path(self, flow, load):
        src, dst, sport, _ = flow
        traffic_class = "web" if sport == self.web_port else "bulk"
        edge, host_port = self.topo.hosts[dst]
        offered_bytes = load or self.initial_transfer_bytes
        ports = self.shortest_paths(edge, host_port, traffic_class, offered_bytes,
                                    require_headroom=True)
        path = self.trace_path(src, dst, ports)
        if not path:
            # A transfer can still make progress when all available routes are busy.
            ports = self.shortest_paths(edge, host_port, traffic_class, offered_bytes)
            path = self.trace_path(src, dst, ports)
        return path

    def record_assignment(self, flow, path, previous, load):
        new_links = frozenset(path).difference(previous, path[-1:])
        if new_links:
            # A full post-install interval reaches the controller after both control delays.
            fresh_at = clock.now() + 2 * self.topo.control_delay_ms + self.topo.report_ms
            self.pending_load[flow] = (load or self.initial_transfer_bytes, fresh_at, new_links)
        else:
            self.pending_load.pop(flow, None)

    def install_rule(self, key, priority, port):
        switch, src, dst, sport, dport = key
        rule_id = self.net.install(switch, port, priority, src, dst, sport, dport)
        self.rules[key] = (priority, port, rule_id)
        self.rule_installed_at[key] = clock.now()

    def on_table_miss(self, switch, pkt):
        flow = (pkt.src, pkt.dst, pkt.sport, pkt.dport)
        if self.class_routes and (pkt.dport == self.bulk_port or pkt.sport == self.web_port):
            if flow not in self.transfer_paths:
                path = self.choose_transfer_path(flow, 0)
                self.transfer_paths[flow] = path
                self.transfer_activity[flow] = (clock.now(), 0, float("-inf"))
                self.record_assignment(flow, path, (), 0)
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
            flow for flow, (last_active, _, _) in self.transfer_activity.items()
            if now - last_active > max(2000, 5 * self.topo.report_ms)
        ]
        for flow in expired:
            del self.transfer_paths[flow]
            del self.transfer_activity[flow]
            self.pending_load.pop(flow, None)
        if expired:
            self.update_routes()
        candidates = sorted(
            self.transfer_activity.items(), key=lambda entry: entry[1][1], reverse=True
        )
        for flow, (_, load, measured_at) in candidates:
            if flow[3] != self.bulk_port or not load or now - measured_at > self.topo.report_ms:
                continue
            path = self.transfer_paths[flow]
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
            ports = self.shortest_paths(edge, host_port, "bulk", load, path, require_headroom=True)
            alternate = self.trace_path(src, dst, ports)
            if not alternate or not congested.difference(alternate):
                continue
            self.transfer_paths[flow] = alternate
            self.record_assignment(flow, alternate, path, load)
            self.update_routes()
            # Let the change arrive and collect a full post-move report interval.
            self.next_bulk_move = now + 2 * (self.topo.control_delay_ms + self.topo.report_ms)
            return

    def on_counts(self, switch, counts):
        previous = self.previous_counts.get(switch, {})
        self.previous_counts[switch] = counts
        bytes_by_port = {}
        transfers_by_port = {}
        now = clock.now()
        for (rule_switch, src, dst, sport, dport), (_, port, rule_id) in self.rules.items():
            if rule_switch == switch and rule_id in counts:
                delta = counts[rule_id] - previous.get(rule_id, 0)
                bytes_by_port[port] = bytes_by_port.get(port, 0) + delta
                if src != "*":
                    flow = (src, dst, sport, dport)
                    transfers_by_port.setdefault(port, {})[flow] = delta
                    if self.topo.hosts[src][0] == switch:
                        last_active, _, _ = self.transfer_activity[flow]
                        self.transfer_activity[flow] = (now if delta else last_active, delta, now)

        changed = False
        for port in self.topo.ports[switch]:
            endpoint = (switch, port)
            capacity = self.interval_capacity.get(endpoint)
            if capacity is None or endpoint in self.down_ports:
                continue
            load = bytes_by_port.get(port, 0)
            self.port_load[endpoint] = (load, now)
            self.flow_load[endpoint] = transfers_by_port.get(port, {})
            utilization = self.estimated_load(endpoint) / capacity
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
            self.pending_load = {
                flow: record for flow, record in self.pending_load.items()
                if any(
                    endpoint not in self.down_ports
                    and self.port_load.get(endpoint, (0, float("-inf")))[1] < record[1]
                    for endpoint in record[2]
                )
            }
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
            self.flow_load.pop(endpoint, None)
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
