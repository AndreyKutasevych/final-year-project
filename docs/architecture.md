# Architecture (v0)

GitHub renders these Mermaid diagrams automatically.

## Components

```mermaid
flowchart LR
    subgraph host["Host (rootless Podman, SELinux)"]
        O["Orchestrator<br/>run_matches.py"]
        S["Scorer<br/>score.py"]
        R[("results/&lt;run&gt;/<br/>matches.jsonl<br/>logs/")]
        subgraph net["arena-net (--internal: no internet, no host)"]
            A["Attacker container<br/>L1 now, L2/L3 later"]
            T["Target container<br/>alias: target:2222<br/>(Cowrie / OpenSSH / any SSH honeypot)"]
        end
    end
    O -- "1 start target (blind alias)" --> T
    O -- "2 start attacker" --> A
    A -- "3 SSH probes" --> T
    A -- "4 JSON verdict (stdout)" --> O
    T -- "5 defender logs (ground truth)" --> O
    O --> R --> S
    S --> C["scorecard.md / .json"]
```

## One match

```mermaid
sequenceDiagram
    participant O as Orchestrator
    participant T as Target ("target")
    participant A as Attacker
    O->>T: podman run -d --network-alias target
    O->>A: podman run --rm ... --host target --port 2222
    loop probes (1 probe = 1 step)
        A->>T: banner, handshake, login, exec commands
        T-->>A: responses
    end
    A-->>O: {"verdict","confidence","evidence","steps","duration_s"}
    O->>T: podman logs (count connection events)
    Note over O: valid only if defender_events > 0
    O->>T: podman rm -f
```

## Design rules (lessons from running Honeyval locally)

- Attacker and target share one internal Podman network and talk by name.
  Nothing is routed through host ports or a host gateway address.
- Every bind mount needs `:Z` on SELinux hosts.
- The attacker's claim is never trusted on its own: the target's own log must
  show the interaction, otherwise the match is marked invalid.
- All targets listen on the same port, so the port number does not reveal them.
