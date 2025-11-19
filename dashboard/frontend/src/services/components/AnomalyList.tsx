/**
 * Anomaly list component with secure rendering
 */

import React, { useEffect, useState } from 'react';
import DOMPurify from 'dompurify';
import api from '../api';

interface Anomaly {
  id: string;
  endpoint_id: string;
  timestamp: number;
  anomaly_type: string;
  severity: string;
  confidence: number;
  metadata: Record<string, any>;
}

const AnomalyList: React.FC = () => {
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadAnomalies();
  }, []);

  const loadAnomalies = async () => {
    try {
      setLoading(true);
      const data = await api.queryAnomalies({
        limit: 100,
        severity: ['critical', 'high'],
      });
      setAnomalies(data.anomalies);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleFeedback = async (anomalyId: string, feedbackType: string) => {
    try {
      await api.submitFeedback(anomalyId, feedbackType);
      alert('Feedback submitted successfully');
    } catch (err: any) {
      alert(`Failed to submit feedback: ${err.message}`);
    }
  };

  if (loading) return <div>Loading...</div>;
  if (error) return <div>Error: {error}</div>;

  return (
    <div className="anomaly-list">
      <h2>Recent Anomalies</h2>
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Endpoint</th>
            <th>Type</th>
            <th>Severity</th>
            <th>Confidence</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {anomalies.map((anomaly: Anomaly) => (
            <tr key={anomaly.id}>
              <td>{new Date(anomaly.timestamp * 1000).toLocaleString()}</td>
              <td
                dangerouslySetInnerHTML={{
                  __html: DOMPurify.sanitize(anomaly.endpoint_id),
                }}
              />
              <td>{anomaly.anomaly_type}</td>
              <td>
                <span className={`severity-${anomaly.severity}`}>
                  {anomaly.severity}
                </span>
              </td>
              <td>{(anomaly.confidence * 100).toFixed(1)}%</td>
              <td>
                <button onClick={() => handleFeedback(anomaly.id, 'true_positive')}>
                  True Positive
                </button>
                <button onClick={() => handleFeedback(anomaly.id, 'false_positive')}>
                  False Positive
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};

export default AnomalyList;
