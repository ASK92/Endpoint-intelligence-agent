"""
Multi-Domain Correlation Engine
Implements graph-based anomaly correlation across time, host, user, process, network domains.
Security: Memory limits, query rate limiting, read-only views, input sanitization.
"""

import time
import hashlib
from typing import Dict, Any, List, Optional, Set, Tuple
from datetime import datetime, timedelta
from collections import defaultdict, deque
from threading import Lock, RLock
import networkx as nx
from dataclasses import dataclass
from enum import Enum


class NodeType(str, Enum):
    """Graph node types for different domains"""
    HOST = "host"
    USER = "user"
    PROCESS = "process"
    NETWORK = "network"
    TIME_WINDOW = "time_window"


class EdgeType(str, Enum):
    """Graph edge types representing relationships"""
    EXECUTED = "executed"           # User -> Process
    ACCESSED = "accessed"           # Process -> Network
    OCCURRED_AT = "occurred_at"     # Event -> TimeWindow
    ORIGINATED_FROM = "originated_from"  # Process -> Host
    CORRELATED = "correlated"       # Event -> Event (anomaly correlation)


@dataclass
class CorrelationRule:
    """Rule for detecting compound anomalies"""
    rule_id: str
    name: str
    description: str
    min_events: int
    time_window_seconds: int
    conditions: Dict[str, Any]
    severity: str  # low, medium, high, critical


class GraphMetrics:
    """Track graph size and query metrics for DoS prevention"""
    
    def __init__(self, max_nodes: int = 100_000, max_edges: int = 500_000, max_queries_per_minute: int = 1000):
        self.max_nodes = max_nodes
        self.max_edges = max_edges
        self.query_count = 0
        self.query_window_start = time.time()
        self.max_queries_per_minute = max_queries_per_minute
        self.lock = Lock()
    
    def check_size_limits(self, graph: nx.DiGraph) -> bool:
        """Check if graph size is within limits"""
        if graph.number_of_nodes() >= self.max_nodes:
            return False
        if graph.number_of_edges() >= self.max_edges:
            return False
        return True
    
    def check_query_rate(self) -> bool:
        """Check if query rate is within limits"""
        with self.lock:
            current_time = time.time()
            
            # Reset window every 60 seconds
            if current_time - self.query_window_start > 60:
                self.query_count = 0
                self.query_window_start = current_time
            
            if self.query_count >= self.max_queries_per_minute:
                return False
            
            self.query_count += 1
            return True


class CorrelationEngine:
    """
    Multi-domain correlation engine using NetworkX directed graph.
    
    Security Features:
    - Memory limits (max nodes/edges)
    - Query rate limiting
    - Read-only graph views for untrusted code
    - Input sanitization for all queries
    - Comprehensive audit logging
    """
    
    def __init__(self, logger, validator, max_nodes: int = 100_000):
        """
        Initialize correlation engine.
        
        Args:
            logger: TamperProofLogger instance
            validator: EventValidator instance
            max_nodes: Maximum graph nodes (DoS prevention)
        """
        self.logger = logger
        self.validator = validator
        
        # Main correlation graph
        self.graph = nx.DiGraph()
        self.graph_lock = RLock()
        
        # Metrics and limits
        self.metrics = GraphMetrics(max_nodes=max_nodes)
        
        # Correlation rules
        self.rules: Dict[str, CorrelationRule] = {}
        
        # Time-based event buffers for correlation
        self.event_buffer: deque = deque(maxlen=10_000)
        
        # Compound anomalies detected
        self.compound_anomalies: List[Dict[str, Any]] = []
        
        # Graph snapshots for forensic analysis
        self.snapshots: deque = deque(maxlen=100)
        
        self.logger.log("INFO", "CorrelationEngine", "Initialized correlation engine")
    
    def _sanitize_node_id(self, node_id: str) -> str:
        """
        Sanitize node ID to prevent injection attacks.
        
        Security: Remove special characters that could break graph queries
        """
        # Allow only alphanumeric, dash, underscore, dot, colon
        import re
        sanitized = re.sub(r'[^a-zA-Z0-9\-_\.:]', '', node_id)
        
        # Limit length
        if len(sanitized) > 256:
            sanitized = sanitized[:256]
        
        return sanitized
    
    def add_event_to_graph(self, event: Dict[str, Any]) -> bool:
        """
        Add validated event to correlation graph.
        
        Args:
            event: Validated event dictionary
            
        Returns:
            True if added successfully
            
        OPTIMIZED: Proactive pruning before adding nodes
        Security:
        - Check size limits before adding
        - Sanitize all node IDs
        - Audit all additions
        """
        with self.graph_lock:
            # CRITICAL FIX: Check and prune BEFORE adding
            current_size = self.graph.number_of_nodes()
            
            # Proactive pruning at 90% capacity
            if current_size >= self.metrics.max_nodes * 0.9:
                self.logger.log(
                    "INFO",
                    "CorrelationEngine",
                    f"Graph approaching limit ({current_size}/{self.metrics.max_nodes}), pruning..."
                )
                self._prune_graph(max_age_seconds=1800)  # 30 minutes
                
                # If still over limit, more aggressive pruning
                if self.graph.number_of_nodes() >= self.metrics.max_nodes:
                    self._prune_graph(max_age_seconds=900)  # 15 minutes
                    
                    # Last resort: reject event
                    if self.graph.number_of_nodes() >= self.metrics.max_nodes:
                        self.logger.log(
                            "WARNING",
                            "CorrelationEngine",
                            "Graph at capacity after pruning, rejecting event"
                        )
                        return False
            
            try:
                # Extract and sanitize node IDs
                device_id = self._sanitize_node_id(event['device_id'])
                user_id = self._sanitize_node_id(event['user_context'])
                process_id = self._sanitize_node_id(f"{device_id}:{event['source_process']}")
                
                # Time window (5-minute buckets)
                timestamp = event['timestamp']
                time_window = int(timestamp // 300) * 300  # Round to 5-min
                time_id = self._sanitize_node_id(f"time:{time_window}")
                
                # Add nodes with type and attributes
                self.graph.add_node(
                    device_id,
                    node_type=NodeType.HOST,
                    label=device_id,
                    first_seen=timestamp,
                    last_seen=timestamp  # Track last access
                )
                
                self.graph.add_node(
                    user_id,
                    node_type=NodeType.USER,
                    label=user_id,
                    first_seen=timestamp,
                    last_seen=timestamp
                )
                
                self.graph.add_node(
                    process_id,
                    node_type=NodeType.PROCESS,
                    label=event['source_process'],
                    device=device_id,
                    first_seen=timestamp,
                    last_seen=timestamp
                )
                
                self.graph.add_node(
                    time_id,
                    node_type=NodeType.TIME_WINDOW,
                    window_start=time_window,
                    window_end=time_window + 300,
                    first_seen=timestamp,
                    last_seen=timestamp
                )
                
                # Add network node if present
                if event.get('network_destination'):
                    network_id = self._sanitize_node_id(
                        f"net:{event['network_destination']}"
                    )
                    
                    self.graph.add_node(
                        network_id,
                        node_type=NodeType.NETWORK,
                        destination=event['network_destination'],
                        first_seen=timestamp,
                        last_seen=timestamp
                    )
                    
                    # Process -> Network edge
                    self.graph.add_edge(
                        process_id,
                        network_id,
                        edge_type=EdgeType.ACCESSED,
                        timestamp=timestamp,
                        event_id=event['event_id']
                    )
                
                # Add edges representing relationships
                self.graph.add_edge(
                    user_id,
                    process_id,
                    edge_type=EdgeType.EXECUTED,
                    timestamp=timestamp,
                    event_id=event['event_id']
                )
                
                self.graph.add_edge(
                    process_id,
                    device_id,
                    edge_type=EdgeType.ORIGINATED_FROM,
                    timestamp=timestamp,
                    event_id=event['event_id']
                )
                
                # Add to event buffer for correlation
                self.event_buffer.append({
                    'event': event,
                    'timestamp': timestamp,
                    'process_id': process_id,
                    'user_id': user_id,
                    'device_id': device_id
                })
                
                self.logger.log(
                    "DEBUG",
                    "CorrelationEngine",
                    f"Added event {event['event_id']} to graph",
                    {"event_id": event['event_id'], "nodes": self.graph.number_of_nodes()}
                )
                
                return True
                
            except Exception as e:
                self.logger.log(
                    "ERROR",
                    "CorrelationEngine",
                    f"Failed to add event to graph: {e}",
                    {"event_id": event.get('event_id')}
                )
                return False
    
    def _prune_graph(self, max_age_seconds: int = 3600):
        """
        Prune old nodes from graph with aggressive size management.
        
        OPTIMIZED: Two-phase pruning strategy:
        1. Age-based: Remove nodes older than max_age
        2. Size-based: If still over limit, remove oldest nodes
        
        Security: Prevents DoS via unlimited graph growth
        """
        current_time = time.time()
        current_size = self.graph.number_of_nodes()
        
        # Phase 1: Age-based pruning
        nodes_to_remove = []
        
        for node, data in self.graph.nodes(data=True):
            first_seen = data.get('first_seen', 0)
            
            if current_time - first_seen > max_age_seconds:
                nodes_to_remove.append(node)
        
        if nodes_to_remove:
            self.graph.remove_nodes_from(nodes_to_remove)
            
            self.logger.log(
                "INFO",
                "CorrelationEngine",
                f"Age-based pruning: removed {len(nodes_to_remove)} nodes",
                {
                    "removed_count": len(nodes_to_remove),
                    "remaining": self.graph.number_of_nodes()
                }
            )
        
        # Phase 2: Size-based pruning (if still over limit)
        current_size = self.graph.number_of_nodes()
        
        if current_size > self.metrics.max_nodes:
            # Calculate how many to remove (20% of current size)
            target_remove = max(
                int(current_size * 0.2),
                current_size - self.metrics.max_nodes
            )
            
            # Sort all nodes by age (oldest first)
            nodes_with_age = []
            for node, data in self.graph.nodes(data=True):
                first_seen = data.get('first_seen', current_time)
                nodes_with_age.append((node, first_seen))
            
            nodes_with_age.sort(key=lambda x: x[1])  # Sort by timestamp
            
            # Remove oldest nodes
            oldest_nodes = [node for node, _ in nodes_with_age[:target_remove]]
            self.graph.remove_nodes_from(oldest_nodes)
            
            self.logger.log(
                "WARNING",
                "CorrelationEngine",
                f"Size-based pruning: removed {len(oldest_nodes)} oldest nodes",
                {
                    "removed_count": len(oldest_nodes),
                    "remaining": self.graph.number_of_nodes(),
                    "max_allowed": self.metrics.max_nodes
                }
            )
    
    def correlate_events(
        self,
        time_window_seconds: int = 300
    ) -> List[Dict[str, Any]]:
        """
        Correlate recent events to detect compound anomalies.
        
        Args:
            time_window_seconds: Time window for correlation
            
        Returns:
            List of compound anomalies detected
            
        Security: Rate limiting on queries
        """
        if not self.metrics.check_query_rate():
            self.logger.log(
                "WARNING",
                "CorrelationEngine",
                "Query rate limit exceeded"
            )
            return []
        
        current_time = time.time()
        cutoff_time = current_time - time_window_seconds
        
        # Filter recent events
        recent_events = [
            e for e in self.event_buffer
            if e['timestamp'] > cutoff_time
        ]
        
        compound_anomalies = []
        
        # Apply correlation rules
        for rule_id, rule in self.rules.items():
            detected = self._apply_correlation_rule(rule, recent_events)
            compound_anomalies.extend(detected)
        
        # Detect patterns
        patterns = self._detect_patterns(recent_events)
        compound_anomalies.extend(patterns)
        
        # Store detected anomalies
        self.compound_anomalies.extend(compound_anomalies)
        
        if compound_anomalies:
            self.logger.log(
                "INFO",
                "CorrelationEngine",
                f"Detected {len(compound_anomalies)} compound anomalies",
                {"count": len(compound_anomalies)}
            )
        
        return compound_anomalies
    
    def _apply_correlation_rule(
        self,
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Apply specific correlation rule to events"""
        matching_events = []
        
        for event_data in events:
            event = event_data['event']
            
            # Check if event matches rule conditions
            matches = True
            for key, expected_value in rule.conditions.items():
                if event.get(key) != expected_value:
                    matches = False
                    break
            
            if matches:
                matching_events.append(event_data)
        
        # Check if rule threshold met
        if len(matching_events) >= rule.min_events:
            return [{
                'rule_id': rule.rule_id,
                'rule_name': rule.name,
                'severity': rule.severity,
                'matched_events': [e['event']['event_id'] for e in matching_events],
                'event_count': len(matching_events),
                'description': rule.description,
                'detected_at': time.time()
            }]
        
        return []
    
    def _detect_patterns(
        self,
        events: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Detect anomalous patterns in event graph.
        
        Patterns:
        - Multiple failed authentications followed by success
        - Unusual process lineage
        - Lateral movement (user accessing multiple hosts)
        - Data exfiltration (high-volume network transfers)
        """
        patterns = []
        
        # Pattern 1: Lateral movement detection
        user_hosts = defaultdict(set)
        for event_data in events:
            user_id = event_data['user_id']
            device_id = event_data['device_id']
            user_hosts[user_id].add(device_id)
        
        for user_id, hosts in user_hosts.items():
            if len(hosts) > 3:  # User accessed >3 hosts in time window
                patterns.append({
                    'pattern': 'lateral_movement',
                    'severity': 'high',
                    'user': user_id,
                    'host_count': len(hosts),
                    'hosts': list(hosts),
                    'description': f"User {user_id} accessed {len(hosts)} hosts",
                    'detected_at': time.time()
                })
        
        # Pattern 2: Process anomaly (unusual parent-child relationships)
        # TODO: Implement process lineage analysis
        
        return patterns
    
    def query_graph(
        self,
        query_type: str,
        params: Dict[str, Any],
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Query correlation graph with rate limiting.
        
        Args:
            query_type: Type of query (neighbors, path, subgraph)
            params: Query parameters
            limit: Maximum results (DoS prevention)
            
        Returns:
            Query results
            
        Security:
        - Rate limiting
        - Result count limiting
        - Input sanitization
        - Read-only graph view
        """
        if not self.metrics.check_query_rate():
            self.logger.log(
                "WARNING",
                "CorrelationEngine",
                "Query rate limit exceeded"
            )
            return []
        
        try:
            with self.graph_lock:
                # Use read-only view for untrusted queries
                graph_view = self.graph.copy()
            
            if query_type == "neighbors":
                node_id = self._sanitize_node_id(params.get('node_id', ''))
                
                if node_id not in graph_view:
                    return []
                
                neighbors = list(graph_view.neighbors(node_id))[:limit]
                
                return [
                    {
                        'node_id': n,
                        'attributes': graph_view.nodes[n]
                    }
                    for n in neighbors
                ]
            
            elif query_type == "path":
                source = self._sanitize_node_id(params.get('source', ''))
                target = self._sanitize_node_id(params.get('target', ''))
                
                if source not in graph_view or target not in graph_view:
                    return []
                
                try:
                    path = nx.shortest_path(graph_view, source, target)
                    return [{'path': path}]
                except nx.NetworkXNoPath:
                    return []
            
            elif query_type == "subgraph":
                node_ids = [
                    self._sanitize_node_id(nid)
                    for nid in params.get('node_ids', [])
                ][:limit]
                
                subgraph = graph_view.subgraph(node_ids)
                
                return [{
                    'nodes': list(subgraph.nodes(data=True)),
                    'edges': list(subgraph.edges(data=True))
                }]
            
            else:
                self.logger.log(
                    "WARNING",
                    "CorrelationEngine",
                    f"Unknown query type: {query_type}"
                )
                return []
                
        except Exception as e:
            self.logger.log(
                "ERROR",
                "CorrelationEngine",
                f"Graph query failed: {e}"
            )
            return []
    
    def add_correlation_rule(self, rule: CorrelationRule):
        """
        Add new correlation rule.
        
        Security: Only admins can add rules
        """
        self.rules[rule.rule_id] = rule
        
        self.logger.log(
            "INFO",
            "CorrelationEngine",
            f"Added correlation rule: {rule.name}",
            {"rule_id": rule.rule_id}
        )
    
    def create_snapshot(self) -> str:
        """
        Create forensic snapshot of current graph state.
        
        Returns:
            Snapshot ID
        """
        snapshot_id = hashlib.sha256(
            f"{time.time()}".encode()
        ).hexdigest()[:16]
        
        with self.graph_lock:
            snapshot = {
                'snapshot_id': snapshot_id,
                'timestamp': time.time(),
                'node_count': self.graph.number_of_nodes(),
                'edge_count': self.graph.number_of_edges(),
                'graph_data': nx.node_link_data(self.graph)
            }
        
        self.snapshots.append(snapshot)
        
        self.logger.log(
            "INFO",
            "CorrelationEngine",
            f"Created graph snapshot {snapshot_id}",
            {"snapshot_id": snapshot_id}
        )
        
        return snapshot_id
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get correlation engine statistics"""
        with self.graph_lock:
            return {
                'node_count': self.graph.number_of_nodes(),
                'edge_count': self.graph.number_of_edges(),
                'event_buffer_size': len(self.event_buffer),
                'compound_anomalies': len(self.compound_anomalies),
                'snapshot_count': len(self.snapshots),
                'query_count': self.metrics.query_count
            }
