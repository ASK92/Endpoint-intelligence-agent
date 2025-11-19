import streamlit as st
import pandas as pd
import json
import time
import sqlite3
import yaml
from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

# Page Config
st.set_page_config(
    page_title="Endpoint Intelligence Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Constants
BASE_DIR = Path(__file__).parent.parent.parent
LOG_DIR = BASE_DIR / "data" / "logs"
CONFIG_PATH = BASE_DIR / "config" / "config.yaml"

# --- Helper Functions ---

def load_alerts(device_id="test-device-001"):
    """Load alerts from Wazuh JSON logs"""
    alert_path = LOG_DIR / device_id / "alerts.json"
    alerts = []
    if alert_path.exists():
        with open(alert_path, 'r') as f:
            for line in f:
                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return alerts

def load_audit_logs(device_id="test-device-001"):
    """Load audit logs from SQLite DB"""
    db_path = LOG_DIR / device_id / "audit.db"
    if not db_path.exists():
        return pd.DataFrame()
    
    try:
        conn = sqlite3.connect(str(db_path))
        query = "SELECT timestamp, log_level, component, message, event_data, sequence_number FROM audit_log ORDER BY timestamp DESC LIMIT 1000"
        df = pd.read_sql_query(query, conn)
        conn.close()
        
        # Convert timestamp
        df['timestamp'] = pd.to_datetime(df['timestamp'], unit='s')
        return df
    except Exception as e:
        st.error(f"Error loading audit logs: {e}")
        return pd.DataFrame()

def load_config():
    """Load current configuration"""
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, 'r') as f:
            return f.read()
    return ""

def save_config(new_config_str):
    """Save new configuration"""
    try:
        # Validate YAML
        yaml.safe_load(new_config_str)
        with open(CONFIG_PATH, 'w') as f:
            f.write(new_config_str)
        return True, "Configuration saved successfully!"
    except yaml.YAMLError as e:
        return False, f"Invalid YAML: {e}"
    except Exception as e:
        return False, f"Error saving config: {e}"

# --- UI Components ---

def render_overview(alerts):
    st.title("🛡️ Security Overview")
    
    # Metrics
    col1, col2, col3, col4 = st.columns(4)
    
    total_alerts = len(alerts)
    critical_alerts = sum(1 for a in alerts if a.get('data', {}).get('severity') == 'CRITICAL')
    
    # Calculate active threats (last 1 hour)
    now = time.time()
    recent_alerts = [a for a in alerts if now - a.get('timestamp', 0) < 3600]
    
    with col1:
        st.metric("Total Alerts", total_alerts)
    with col2:
        st.metric("Critical Incidents", critical_alerts, delta_color="inverse")
    with col3:
        st.metric("Active Threats (1h)", len(recent_alerts))
    with col4:
        st.metric("System Status", "ONLINE", delta_color="normal")

    # Charts
    if alerts:
        df = pd.DataFrame([
            {
                'Time': datetime.fromtimestamp(a['timestamp']),
                'Severity': a.get('data', {}).get('severity', 'UNKNOWN'),
                'Type': a.get('data', {}).get('type', 'Unknown')
            }
            for a in alerts
        ])
        
        col_chart1, col_chart2 = st.columns(2)
        
        with col_chart1:
            st.subheader("Alert Severity Distribution")
            fig = px.pie(df, names='Severity', hole=0.4, color='Severity',
                         color_discrete_map={'CRITICAL': 'red', 'HIGH': 'orange', 'MEDIUM': 'yellow', 'LOW': 'blue'})
            st.plotly_chart(fig, use_container_width=True)
            
        with col_chart2:
            st.subheader("Alert Timeline")
            fig = px.histogram(df, x="Time", color="Severity", nbins=20)
            st.plotly_chart(fig, use_container_width=True)

def render_alerts(alerts):
    st.title("🚨 Incident Response")
    
    if not alerts:
        st.info("No alerts found.")
        return

    # Filter
    severity_filter = st.multiselect(
        "Filter by Severity",
        options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=["CRITICAL", "HIGH"]
    )
    
    filtered_alerts = [
        a for a in alerts 
        if a.get('data', {}).get('severity') in severity_filter
    ]
    
    for alert in reversed(filtered_alerts):
        data = alert.get('data', {})
        severity = data.get('severity', 'UNKNOWN')
        timestamp = datetime.fromtimestamp(alert.get('timestamp', 0)).strftime('%Y-%m-%d %H:%M:%S')
        
        with st.expander(f"[{severity}] {data.get('type')} - {timestamp}"):
            col1, col2 = st.columns([2, 1])
            
            with col1:
                st.markdown(f"**Description:** {data.get('description')}")
                st.markdown(f"**Source Process:** `{data.get('source_process')}`")
                st.markdown(f"**Event Count:** {data.get('event_count')}")
                st.markdown(f"**Incident ID:** `{data.get('id')}`")
                if 'previous_event_hash' in data:
                    st.markdown(f"**Chain Hash:** `{data.get('previous_event_hash')}`")
            
            with col2:
                if data.get('forensic_bundle'):
                    st.warning("📦 Forensic Bundle Available")
                    if st.button("Analyze Forensics", key=data.get('id')):
                        st.session_state['selected_forensics'] = data.get('forensic_bundle')
                        st.session_state['page'] = "Forensics"
                        st.rerun()

def render_forensics():
    st.title("🔍 Forensic Analysis")
    
    bundle = st.session_state.get('selected_forensics')
    if not bundle:
        st.info("Select an alert from the 'Alerts' tab to view forensics.")
        return
    
    st.subheader(f"Target PID: {bundle.get('target_pid')}")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("### 🌳 Process Tree")
        tree = bundle.get('process_tree', [])
        for proc in tree:
            st.code(f"{proc.get('name')} (PID: {proc.get('pid')})")
            
    with col2:
        st.markdown("### 🌐 Network Connections")
        conns = bundle.get('network_connections', [])
        if conns:
            st.dataframe(pd.DataFrame(conns))
        else:
            st.caption("No active connections captured.")
            
    st.markdown("### 📂 Open Files")
    files = bundle.get('open_files', [])
    if files:
        st.dataframe(pd.DataFrame(files, columns=["File Path"]))
    else:
        st.caption("No open files captured.")

def render_compliance():
    st.title("📜 Compliance Audit Logs")
    st.markdown("Tamper-proof, cryptographically signed audit trail.")
    
    df = load_audit_logs()
    if df.empty:
        st.info("No audit logs found.")
        return
        
    st.dataframe(
        df,
        column_config={
            "timestamp": "Time",
            "log_level": "Level",
            "component": "Component",
            "message": "Message",
            "sequence_number": "Seq #"
        },
        use_container_width=True,
        height=600
    )

def render_config():
    st.title("⚙️ Configuration Management")
    
    current_config = load_config()
    
    with st.form("config_form"):
        new_config = st.text_area("Agent Configuration (YAML)", value=current_config, height=500)
        submitted = st.form_submit_button("Save Configuration")
        
        if submitted:
            success, msg = save_config(new_config)
            if success:
                st.success(msg)
            else:
                st.error(msg)

# --- Main App Layout ---

def main():
    st.sidebar.title("Endpoint Intelligence")
    
    if 'page' not in st.session_state:
        st.session_state['page'] = "Overview"
        
    page = st.sidebar.radio(
        "Navigation", 
        ["Overview", "Alerts", "Forensics", "Compliance", "Configuration"],
        index=["Overview", "Alerts", "Forensics", "Compliance", "Configuration"].index(st.session_state['page'])
    )
    
    # Update session state if radio changes
    st.session_state['page'] = page
    
    # Load Data
    alerts = load_alerts()
    
    if page == "Overview":
        render_overview(alerts)
    elif page == "Alerts":
        render_alerts(alerts)
    elif page == "Forensics":
        render_forensics()
    elif page == "Compliance":
        render_compliance()
    elif page == "Configuration":
        render_config()

if __name__ == "__main__":
    main()
