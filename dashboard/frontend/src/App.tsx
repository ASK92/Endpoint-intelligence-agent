/**
 * Main Application Component
 */

import React from 'react';
import AnomalyList from './services/components/AnomalyList';
import './App.css';

const App: React.FC = () => {
  return (
    <div className="app">
      <header className="app-header">
        <h1>Endpoint Intelligence - Anomaly Detection Dashboard</h1>
        <p>Real-time monitoring and analysis of endpoint security anomalies</p>
      </header>
      
      <main className="app-main">
        <AnomalyList />
      </main>
      
      <footer className="app-footer">
        <p>© 2024 Endpoint Intelligence System | Secure Dashboard v1.0</p>
      </footer>
    </div>
  );
};

export default App;
