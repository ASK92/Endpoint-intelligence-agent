"""
Forensic Artifact Collector
Captures volatile system state at the moment of an incident for post-mortem analysis.
"""

import psutil
import time
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

@dataclass
class ForensicBundle:
    """Container for forensic artifacts"""
    timestamp: float
    target_pid: int
    process_tree: List[Dict[str, Any]]
    network_connections: List[Dict[str, Any]]
    open_files: List[str]
    memory_map: Dict[str, Any]
    system_load: Dict[str, Any]

class ForensicCollector:
    """
    Collects deep forensic data for a specific process/incident.
    Designed to be lightweight but comprehensive.
    """
    
    def collect_artifacts(self, pid: int) -> Optional[ForensicBundle]:
        """
        Capture forensic snapshot for a given PID.
        """
        try:
            if not psutil.pid_exists(pid):
                return None
                
            proc = psutil.Process(pid)
            
            # 1. Process Tree (Lineage)
            tree = self._get_process_tree(proc)
            
            # 2. Network Connections
            connections = self._get_connections(proc)
            
            # 3. Open Files (Handles)
            files = self._get_open_files(proc)
            
            # 4. Memory Stats
            mem = proc.memory_info()._asdict()
            
            # 5. System Context
            load = {
                'cpu_percent': psutil.cpu_percent(),
                'memory_percent': psutil.virtual_memory().percent
            }
            
            return ForensicBundle(
                timestamp=time.time(),
                target_pid=pid,
                process_tree=tree,
                network_connections=connections,
                open_files=files,
                memory_map=mem,
                system_load=load
            )
            
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None
        except Exception as e:
            print(f"Forensic collection failed: {e}")
            return None

    def _get_process_tree(self, proc: psutil.Process) -> List[Dict[str, Any]]:
        """Capture parent-child lineage"""
        tree = []
        try:
            # Add self
            tree.append(self._proc_to_dict(proc))
            
            # Add parents (up to 3 levels)
            parent = proc.parent()
            depth = 0
            while parent and depth < 3:
                tree.insert(0, self._proc_to_dict(parent))
                parent = parent.parent()
                depth += 1
        except Exception:
            pass
        return tree

    def _get_connections(self, proc: psutil.Process) -> List[Dict[str, Any]]:
        """Capture network connections"""
        conns = []
        try:
            for c in proc.connections(kind='inet'):
                conns.append({
                    'fd': c.fd,
                    'family': c.family,
                    'type': c.type,
                    'laddr': f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                    'raddr': f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                    'status': c.status
                })
        except Exception:
            pass
        return conns

    def _get_open_files(self, proc: psutil.Process) -> List[str]:
        """Capture open file handles"""
        files = []
        try:
            for f in proc.open_files():
                files.append(f.path)
        except Exception:
            pass
        return files[:50] # Limit to 50 to prevent bloat

    def _proc_to_dict(self, proc: psutil.Process) -> Dict[str, Any]:
        """Convert process object to safe dict"""
        try:
            return {
                'pid': proc.pid,
                'name': proc.name(),
                'cmdline': ' '.join(proc.cmdline()),
                'username': proc.username(),
                'create_time': proc.create_time()
            }
        except Exception:
            return {'pid': proc.pid, 'error': 'access_denied'}
