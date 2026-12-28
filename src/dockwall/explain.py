"""Plain-language explanations per rule ID (`dockwall explain DW-001`)."""

EXPLANATIONS = {
    "DW-001": (
        "Sensitive service on a wildcard bind",
        "A database, cache, admin panel or similar service is published on "
        "0.0.0.0/[::], so anyone who can route to this host can try it. "
        "Docker-published ports bypass UFW INPUT rules (DNAT forwards the "
        "packet before UFW sees it), so a firewall DENY does not save you. "
        "Fix: bind to 127.0.0.1 in compose ports, or drop the ports entry "
        "if only other containers need it. If it was reachable, rotate "
        "the password and check logs/users too."),
    "DW-002": (
        "Non-web port on a wildcard (or specific) bind",
        "A port that is not 80/443 is published beyond loopback. It may be "
        "intentional, but it should be a decision, not an accident. Fix: "
        "bind to 127.0.0.1, bind to a private/Tailscale address, or "
        "allowlist it with a reason and expiry."),
    "DW-003": (
        "UFW says DENY, reality says OPEN",
        "Your firewall intent and Docker's published ports disagree. "
        "Docker writes its own NAT/forwarding rules; UFW's INPUT rules "
        "never see the packet. This is the headline DockWall finding. "
        "Fix the bind (127.0.0.1) or filter in the DOCKER-USER chain; "
        "editing UFW alone will not close a published port."),
    "DW-004": (
        "IPv6-only wildcard bind",
        "The port answers on [::] even though IPv4 looks closed. IPv6 can "
        "answer via the userland proxy even on IPv4-only container "
        "networks, and ip6tables is a separate rule set. Fix: bind "
        "[::1] explicitly or remove the IPv6 publish."),
    "DW-005": (
        "UDP, port range, or publish-all exposure",
        "UDP and ranges bypass UFW exactly like TCP, and -P publishes "
        "every exposed port on a random host port. Ranges multiply the "
        "surface. Fix: publish only the exact ports, bound to loopback "
        "where possible."),
    "DW-006": (
        "Host network mode",
        "The container shares the host network namespace: -p is ignored, "
        "it can reach host loopback services, and its listeners are host "
        "listeners (UFW INPUT does apply here). Fix: use a bridge network "
        "and publish only what is needed."),
    "DW-007": (
        "docker.sock or sensitive host path mounted",
        "The Docker socket is the full daemon API, which is host root; "
        "mounting it read-only does not limit API calls. Sensitive host "
        "paths have the same shape. Fix: remove the mount or use a "
        "restricted socket proxy; mount only the directory truly needed."),
    "DW-008": (
        "Privileged / dangerous capabilities / pid: host",
        "The container is close to host root, so port binding is not the "
        "main risk anymore. Fix: drop privileged and broad caps, add "
        "back only the specific capability or device required."),
    "DW-009": (
        "Docker daemon API exposed",
        "Port 2375 is the unauthenticated, unencrypted Docker API: "
        "anyone who reaches it owns the host. Fix: remove the tcp host, "
        "use an SSH context, or TLS on 2376 with client verification."),
    "DW-010": (
        "macvlan/ipvlan network",
        "The container has its own LAN address and Docker creates no "
        "firewall rules for it, so host firewall intent does not apply. "
        "Fix: restrict at the router/switch or move to a bridge network."),
    "DW-011": (
        "Swarm ingress publishing",
        "Swarm ingress ports listen on every node via the routing mesh "
        "and cannot bind a host IP. Fix: mode: host publishing where "
        "possible, or DOCKER-USER filtering with original-port matching."),
    "DW-012": (
        "Daemon default-bind missing or partial",
        "Without a daemon default bind, every bare \"5432:5432\" publishes "
        "to all interfaces. The trap: \"ip\": \"127.0.0.1\" in daemon.json "
        "only covers the default bridge; Compose/user-defined bridges "
        "need default-network-opts host_binding_ipv4 as well. Fix both, "
        "restart the daemon, recreate networks/containers."),
    "DW-013": (
        "Known-default, empty, or auth-disabled credential on a public port",
        "The service is public and its credential state looks like a "
        "tutorial default, empty, or auth switched off (DockWall checks "
        "env key names and classifies values without ever printing them). "
        "Fix: close the port first, then set a real secret and rotate "
        "anything that may have been used."),
    "DW-014": (
        "Allowlist entry expired",
        "An intentional exposure was allowlisted with an expiry date and "
        "that date has passed, so findings are visible again. Renew it "
        "with a fresh reason/expiry, or fix the exposure. Expiry stops "
        "allowlist entries from becoming permanent blind spots."),
}
