"""
Entity correlation (README section 8, Step 3): within a temporal
group, splits events into connected subgroups that share at least one
real entity attribute (user, host, source IP, or session/process id
if present).

Entities absent from an event are never fabricated or assumed equal
to another event's entity -- only fields explicitly present on BOTH
events are compared.
"""

from typing import List, Dict, Any, Set

ENTITY_FIELDS = ("user", "host", "source_ip")
# Only present on some events (e.g. a session or process id).
OPTIONAL_ENTITY_FIELDS = ("session_id", "process_id")


def shared_entities(e1: Dict[str, Any], e2: Dict[str, Any]) -> Set[str]:
    """Return the set of entity field names that e1 and e2 both have and agree on."""
    shared = set()
    for field in ENTITY_FIELDS + OPTIONAL_ENTITY_FIELDS:
        v1, v2 = e1.get(field), e2.get(field)
        if v1 is not None and v2 is not None and v1 == v2:
            shared.add(field)
    return shared


def correlate_by_entity(
    temporal_group: List[Dict[str, Any]], min_shared_entities: int = 1
) -> List[List[Dict[str, Any]]]:
    """
    Within one temporal group, find connected components of events
    that share at least `min_shared_entities` entity fields (directly,
    or transitively through a chain of shared events). Events that
    share no entity with anything else in the group become their own
    singleton group -- merging them would invent a link that isn't in
    the data.
    """
    n = len(temporal_group)
    adjacency = [set() for _ in range(n)]

    for i in range(n):
        for j in range(i + 1, n):
            if len(shared_entities(temporal_group[i], temporal_group[j])) >= min_shared_entities:
                adjacency[i].add(j)
                adjacency[j].add(i)

    visited = [False] * n
    components: List[List[Dict[str, Any]]] = []

    for start in range(n):
        if visited[start]:
            continue
        stack = [start]
        visited[start] = True
        component_idx = []
        while stack:
            node = stack.pop()
            component_idx.append(node)
            for neighbor in adjacency[node]:
                if not visited[neighbor]:
                    visited[neighbor] = True
                    stack.append(neighbor)
        components.append([temporal_group[idx] for idx in component_idx])

    return components
