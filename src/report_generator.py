"""
Report Generator
Creates markdown forensic analysis reports from anomaly data
"""
from typing import List, Dict
from datetime import datetime

try:
    from .forensic_analyzer import ForensicArtifacts, ForensicAnalyzer
except ImportError:
    from forensic_analyzer import ForensicArtifacts, ForensicAnalyzer


class ReportGenerator:
    """Generates markdown reports from forensic analysis"""
    
    def __init__(self):
        self.analyzer = ForensicAnalyzer()
    
    def generate_full_report(self, anomalies: List[Dict]) -> str:
        """
        Generate complete forensic analysis report
        
        Args:
            anomalies: List of anomaly dictionaries
            
        Returns:
            Markdown formatted report
        """
        # Analyze all anomalies
        artifacts_list = [self.analyzer.analyze(anomaly) for anomaly in anomalies]
        
        report = []
        report.append(self._generate_header())
        
        # Individual anomaly sections
        for artifacts in artifacts_list:
            report.append(self._generate_anomaly_section(artifacts))
        
        # Summary statistics
        report.append(self._generate_summary_section(artifacts_list))
        
        # Recommended actions
        report.append(self._generate_recommendations(artifacts_list))
        
        return '\n'.join(report)
    
    def generate_quick_reference(self, anomalies: List[Dict]) -> str:
        """Generate quick reference card"""
        artifacts_list = [self.analyzer.analyze(anomaly) for anomaly in anomalies]
        
        report = []
        report.append('# 🎯 INCIDENT RESPONDER QUICK REFERENCE CARD\n')
        report.append('## 10-Second Triage Guide\n')
        report.append('| ID | What Happened? | Why Flagged? | First Action |')
        report.append('|----|----------------|--------------|--------------|')
        
        for artifacts in artifacts_list:
            what = self._summarize_anomaly(artifacts)
            why = self._extract_key_evidence(artifacts)
            action = self._get_first_action(artifacts)
            report.append(f'| {artifacts.anomaly_id} | {what} | {why} | {action} |')
        
        report.append('\n---\n')
        report.append('## Evidence at a Glance\n')
        
        for artifacts in artifacts_list:
            report.append(f'\n### Anomaly #{artifacts.anomaly_id} - {artifacts.anomaly_type.replace("_", " ").title()}')
            report.append(f'**WHY:** {self._extract_key_evidence(artifacts)}')
            report.append('**PROOF:**')
            for indicator in artifacts.threat_indicators[:3]:  # Top 3 indicators
                report.append(f'- {indicator.evidence}')
                report.append(f'  - IOC: {indicator.ioc}')
        
        return '\n'.join(report)
    
    def generate_evidence_summary(self, anomalies: List[Dict]) -> str:
        """Generate evidence summary table"""
        artifacts_list = [self.analyzer.analyze(anomaly) for anomaly in anomalies]
        
        report = []
        report.append('# 🔍 Quick Reference: Anomaly Evidence Summary\n')
        report.append('| ID | Endpoint | Type | Severity | Key Evidence | Primary IOC |')
        report.append('|----|----------|------|----------|--------------|-------------|')
        
        for artifacts in artifacts_list:
            key_evidence = artifacts.threat_indicators[0].evidence if artifacts.threat_indicators else 'N/A'
            primary_ioc = artifacts.threat_indicators[0].ioc if artifacts.threat_indicators else 'N/A'
            
            report.append(f'| {artifacts.anomaly_id} | {artifacts.endpoint_id} | '
                         f'{artifacts.anomaly_type.replace("_", " ").title()} | '
                         f'{artifacts.severity.upper()} | {key_evidence[:50]}... | {primary_ioc[:50]}... |')
        
        report.append('\n## Why Each Was Flagged (One-Line Summary):\n')
        
        for artifacts in artifacts_list:
            summary = self._extract_key_evidence(artifacts)
            report.append(f'**#{artifacts.anomaly_id} {artifacts.anomaly_type.replace("_", " ").title()}** → {summary}')
        
        return '\n'.join(report)
    
    def generate_attack_flow(self, anomalies: List[Dict]) -> str:
        """Generate attack flow visualization"""
        artifacts_list = [self.analyzer.analyze(anomaly) for anomaly in anomalies]
        
        report = []
        report.append('# 🎯 ATTACK FLOW VISUALIZATION\n')
        report.append('## Detailed Attack Chains by Endpoint\n')
        
        for artifacts in artifacts_list:
            report.append(f'\n### 🔴 {artifacts.endpoint_id}: {artifacts.anomaly_type.replace("_", " ").title()} Chain\n')
            report.append('```')
            report.append('┌─────────────────────────────────────────────────────────────────┐')
            report.append('│ TIME      EVENT                           ARTIFACT              │')
            report.append('├─────────────────────────────────────────────────────────────────┤')
            
            for step in artifacts.attack_chain:
                time_str = step.timestamp[:8] if len(step.timestamp) > 8 else step.timestamp
                event = (step.action + ' ' * 35)[:35]
                details = (step.details + ' ' * 35)[:35]
                report.append(f'│ {time_str}  {event} {details[:20]}... │')
                if step.order < len(artifacts.attack_chain):
                    report.append('│           ↓                                                      │')
            
            report.append('│                                                                  │')
            report.append(f'│ RESULT: {artifacts.anomaly_type.replace("_", " ").title()} detected with {int(artifacts.confidence*100)}% confidence'
                         + ' ' * (52 - len(f'RESULT: {artifacts.anomaly_type} detected with {int(artifacts.confidence*100)}% confidence')) + '│')
            report.append('└─────────────────────────────────────────────────────────────────┘')
            report.append('```')
        
        return '\n'.join(report)
    
    def _generate_header(self) -> str:
        """Generate report header"""
        return f"""# 🔍 FORENSIC ANALYSIS REPORT
## Detailed Artifacts Explaining Why Each Anomaly Was Flagged

Generated: {datetime.now().strftime('%B %d, %Y at %H:%M:%S')}

---
"""
    
    def _generate_anomaly_section(self, artifacts: ForensicArtifacts) -> str:
        """Generate section for single anomaly"""
        section = []
        
        section.append(f'\n## 🚨 ANOMALY #{artifacts.anomaly_id}: {artifacts.anomaly_type.replace("_", " ").title()}')
        section.append(f'**Endpoint:** {artifacts.endpoint_id} | **Severity:** {artifacts.severity.upper()} | '
                      f'**Risk Score:** {artifacts.risk_score}/100 | **Confidence:** {int(artifacts.confidence*100)}%\n')
        
        section.append('### Threat Indicators:\n')
        for i, indicator in enumerate(artifacts.threat_indicators, 1):
            section.append(f'#### {i}. {indicator.type} ({indicator.severity})')
            section.append(f'- **Evidence:** {indicator.evidence}')
            section.append(f'- **IOC:** {indicator.ioc}\n')
        
        section.append('### Attack Chain:')
        for step in artifacts.attack_chain:
            section.append(f'{step.order}. ⚠️ **{step.action}**: {step.details}')
        
        section.append(f'\n### MITRE ATT&CK Mapping:')
        for tactic in artifacts.mitre_tactics:
            section.append(f'- {tactic}')
        
        section.append('\n---\n')
        
        return '\n'.join(section)
    
    def _generate_summary_section(self, artifacts_list: List[ForensicArtifacts]) -> str:
        """Generate summary statistics"""
        total = len(artifacts_list)
        by_severity = {}
        total_risk = 0
        total_confidence = 0
        
        for artifacts in artifacts_list:
            severity = artifacts.severity.lower()
            by_severity[severity] = by_severity.get(severity, 0) + 1
            total_risk += artifacts.risk_score
            total_confidence += artifacts.confidence
        
        avg_risk = total_risk / total if total > 0 else 0
        avg_confidence = total_confidence / total if total > 0 else 0
        
        section = []
        section.append('## 📊 SUMMARY STATISTICS\n')
        section.append('| Severity | Count | Avg Risk Score | Avg Confidence |')
        section.append('|----------|-------|----------------|----------------|')
        
        for severity in ['critical', 'high', 'medium', 'low']:
            count = by_severity.get(severity, 0)
            if count > 0:
                section.append(f'| {severity.upper()} | {count} | {avg_risk:.1f} | {avg_confidence*100:.1f}% |')
        
        section.append(f'\n**Total Anomalies:** {total}')
        section.append(f'**Average Risk Score:** {avg_risk:.1f}/100')
        section.append(f'**Average Confidence:** {avg_confidence*100:.1f}%\n')
        
        return '\n'.join(section)
    
    def _generate_recommendations(self, artifacts_list: List[ForensicArtifacts]) -> str:
        """Generate recommended actions"""
        critical_count = sum(1 for a in artifacts_list if a.severity.lower() == 'critical')
        high_count = sum(1 for a in artifacts_list if a.severity.lower() == 'high')
        
        section = []
        section.append('## 🎯 RECOMMENDED ACTIONS\n')
        
        if critical_count > 0:
            section.append('### Immediate (Critical Priority):')
            section.append(f'1. **Isolate Endpoints**: {critical_count} critical incidents require immediate network isolation')
            section.append('2. **Review Credentials**: Reset compromised accounts identified in anomalies')
            section.append('3. **Block IOCs**: Add all identified IPs, domains, and file hashes to blocklist')
            section.append('4. **Escalate**: Notify security leadership and incident response team\n')
        
        if high_count > 0:
            section.append('### Short-Term (24-48 hours):')
            section.append(f'1. **Investigate**: Deep dive into {high_count} high-severity anomalies')
            section.append('2. **Patch Systems**: Apply security updates for identified vulnerabilities')
            section.append('3. **Deploy Updates**: Enhance detection rules based on findings')
            section.append('4. **User Training**: Security awareness for affected departments\n')
        
        section.append('### Long-Term (1-2 weeks):')
        section.append('1. **Network Segmentation**: Limit lateral movement capabilities')
        section.append('2. **MFA Deployment**: Multi-factor authentication for all privileged accounts')
        section.append('3. **Behavioral Analytics**: Deploy UEBA for insider threat detection')
        section.append('4. **Incident Review**: Post-mortem and lessons learned session\n')
        
        section.append('---\n')
        section.append(f'**Report Generated By:** Endpoint Intelligence Anomaly Detection System')
        section.append(f'**Analysis Period:** Last 24 hours')
        section.append(f'**Next Review:** Continuous monitoring with 15-minute refresh intervals')
        
        return '\n'.join(section)
    
    def _summarize_anomaly(self, artifacts: ForensicArtifacts) -> str:
        """One-line summary of what happened"""
        summaries = {
            'suspicious_process': 'Malicious process execution',
            'network_anomaly': 'Suspicious network activity',
            'file_modification': 'Critical file modified',
            'privilege_escalation': 'Unauthorized privilege gain',
            'data_exfiltration': 'Data theft detected',
            'lateral_movement': 'Network takeover attempt',
            'malware_detection': 'Malware infection',
            'registry_modification': 'Persistence established',
            'unusual_login': 'Account compromise',
            'credential_theft': 'Password theft'
        }
        return summaries.get(artifacts.anomaly_type, 'Security incident')
    
    def _extract_key_evidence(self, artifacts: ForensicArtifacts) -> str:
        """Extract most important evidence"""
        if artifacts.threat_indicators:
            return artifacts.threat_indicators[0].evidence
        return 'Anomalous behavior detected'
    
    def _get_first_action(self, artifacts: ForensicArtifacts) -> str:
        """Get recommended first action"""
        actions = {
            'critical': f'Isolate {artifacts.endpoint_id} NOW',
            'high': f'Investigate {artifacts.endpoint_id}',
            'medium': f'Monitor {artifacts.endpoint_id}',
            'low': f'Log for review'
        }
        return actions.get(artifacts.severity.lower(), 'Review alert')
