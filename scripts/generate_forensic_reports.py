"""
Generate Forensic Evidence Reports from Database Anomalies
This script fetches real anomalies from your database and generates reports
"""
import asyncio
import asyncpg
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from forensic_analyzer import ForensicAnalyzer
from report_generator import ReportGenerator


async def generate_reports_from_database():
    """Generate forensic reports from actual database anomalies"""
    
    print("="*70)
    print("GENERATING FORENSIC EVIDENCE REPORTS FROM YOUR DATABASE")
    print("="*70)
    print()
    
    # Connect to your PostgreSQL database
    print("📊 Connecting to PostgreSQL database...")
    try:
        conn = await asyncpg.connect(
            host='localhost',
            port=5432,
            user='anomaly_user',
            password='demo123',
            database='anomaly_detection'
        )
        print("✅ Connected successfully!")
    except Exception as e:
        print(f"❌ Database connection failed: {e}")
        return False
    
    # Fetch all anomalies
    print("\n📊 Fetching anomalies from database...")
    rows = await conn.fetch("""
        SELECT id, endpoint_id, timestamp, anomaly_type, severity, confidence, metadata
        FROM anomalies
        ORDER BY timestamp DESC
    """)
    
    if not rows:
        print("⚠️  No anomalies found in database!")
        await conn.close()
        return False
    
    print(f"✅ Found {len(rows)} anomalies in database")
    
    # Convert to dict
    anomalies = [dict(row) for row in rows]
    
    # Show what we found
    print("\n📋 Anomalies retrieved:")
    for i, anomaly in enumerate(anomalies, 1):
        print(f"  {i}. {anomaly['endpoint_id']} - {anomaly['anomaly_type']} ({anomaly['severity']})")
    
    await conn.close()
    
    # Initialize analyzers
    print("\n🔍 Analyzing anomalies and extracting forensic artifacts...")
    analyzer = ForensicAnalyzer()
    report_gen = ReportGenerator()
    
    # Analyze each anomaly
    artifacts_list = []
    for anomaly in anomalies:
        artifacts = analyzer.analyze(anomaly)
        artifacts_list.append(artifacts)
        print(f"  ✅ Analyzed #{anomaly['id']}: {len(artifacts.threat_indicators)} indicators, "
              f"{len(artifacts.attack_chain)} steps, risk={artifacts.risk_score}")
    
    # Generate all report types
    print("\n📝 Generating markdown reports...")
    
    output_dir = Path(__file__).parent.parent.parent / 'forensic_reports'
    output_dir.mkdir(exist_ok=True)
    
    reports = {
        'FORENSIC_ANALYSIS_REPORT.md': report_gen.generate_full_report(anomalies),
        'QUICK_REFERENCE_CARD.md': report_gen.generate_quick_reference(anomalies),
        'EVIDENCE_SUMMARY.md': report_gen.generate_evidence_summary(anomalies),
        'ATTACK_FLOW_VISUALIZATION.md': report_gen.generate_attack_flow(anomalies)
    }
    
    # Save reports
    print("\n💾 Saving reports to disk...")
    for filename, content in reports.items():
        filepath = output_dir / filename
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        size_kb = len(content) / 1024
        print(f"  ✅ {filename} ({size_kb:.1f} KB)")
    
    # Summary
    total_size = sum(len(content) for content in reports.values())
    print(f"\n✅ Successfully generated {len(reports)} reports ({total_size:,} bytes)")
    print(f"📁 Location: {output_dir}")
    
    # Show sample content
    print("\n" + "="*70)
    print("SAMPLE FROM GENERATED REPORT")
    print("="*70)
    lines = reports['FORENSIC_ANALYSIS_REPORT.md'].split('\n')[:40]
    print('\n'.join(lines))
    print("\n... (see full report in files)")
    
    print("\n" + "="*70)
    print("🎉 SUCCESS! Your software generated forensic evidence reports!")
    print("="*70)
    
    return True


if __name__ == '__main__':
    result = asyncio.run(generate_reports_from_database())
    sys.exit(0 if result else 1)
