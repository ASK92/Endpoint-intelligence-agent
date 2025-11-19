/**
 * Secure API client with CSRF protection and XSS prevention
 */

import axios, { AxiosInstance, InternalAxiosRequestConfig, AxiosError, AxiosResponse } from 'axios';
import DOMPurify from 'dompurify';
import Cookies from 'js-cookie';

class SecureAPIClient {
  private client: AxiosInstance;
  private csrfToken: string | null = null;

  constructor() {
    const apiUrl = process.env.REACT_APP_API_URL || 'https://api.dashboard.yourdomain.com';
    console.log('🔧 API Client Configuration:', {
      REACT_APP_API_URL: process.env.REACT_APP_API_URL,
      baseURL: apiUrl
    });
    
    this.client = axios.create({
      baseURL: apiUrl,
      timeout: 30000,
      withCredentials: true,
      headers: {
        'Content-Type': 'application/json',
      },
    });

    // Request interceptor: Add auth token and CSRF token
    this.client.interceptors.request.use(
      (config: InternalAxiosRequestConfig) => {
        // Add JWT token
        const token = localStorage.getItem('auth_token');
        if (token && config.headers) {
          config.headers.Authorization = `Bearer ${token}`;
        }

        // Add CSRF token for state-changing operations
        if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(config.method?.toUpperCase() || '')) {
          const csrfToken = this.getCSRFToken();
          if (csrfToken && config.headers) {
            config.headers['X-CSRF-Token'] = csrfToken;
          }
        }

        return config;
      },
      (error: AxiosError) => Promise.reject(error)
    );

    // Response interceptor: Handle errors and sanitize responses
    this.client.interceptors.response.use(
      (response: AxiosResponse) => {
        // Sanitize response data to prevent XSS
        if (response.data) {
          response.data = this.sanitizeObject(response.data);
        }
        return response;
      },
      (error: AxiosError) => {
        if (error.response?.status === 401) {
          // Token expired, redirect to login
          this.logout();
          window.location.href = '/login';
        }
        return Promise.reject(error);
      }
    );
  }

  /**
   * Get CSRF token from cookie
   */
  private getCSRFToken(): string | null {
    if (!this.csrfToken) {
      this.csrfToken = Cookies.get('csrf_token') || null;
    }
    return this.csrfToken;
  }

  /**
   * Sanitize object recursively to prevent XSS
   */
  private sanitizeObject(obj: any): any {
    if (typeof obj === 'string') {
      return DOMPurify.sanitize(obj);
    } else if (Array.isArray(obj)) {
      return obj.map((item) => this.sanitizeObject(item));
    } else if (obj !== null && typeof obj === 'object') {
      const sanitized: any = {};
      for (const key in obj) {
        sanitized[key] = this.sanitizeObject(obj[key]);
      }
      return sanitized;
    }
    return obj;
  }

  /**
   * Login with MFA
   */
  async login(analystId: string, password: string, totpCode: string) {
    const response = await this.client.post('/api/v1/auth/login', {
      analyst_id: analystId,
      password,
      totp_code: totpCode,
    });

    if (response.data.token) {
      localStorage.setItem('auth_token', response.data.token);
      localStorage.setItem('session_id', response.data.session_id);
    }

    return response.data;
  }

  /**
   * Logout
   */
  async logout() {
    try {
      await this.client.post('/api/v1/auth/logout');
    } finally {
      localStorage.removeItem('auth_token');
      localStorage.removeItem('session_id');
    }
  }

  /**
   * Query anomalies with filters
   */
  async queryAnomalies(filters: {
    timestamp_after?: number;
    severity?: string[];
    endpoint_id?: string;
    limit?: number;
  }) {
    const response = await this.client.post('/api/v1/anomalies', filters);
    return response.data;
  }

  /**
   * Submit feedback on anomaly
   */
  async submitFeedback(anomalyId: string, feedbackType: string, comment?: string) {
    const response = await this.client.post('/api/v1/feedback', {
      anomaly_id: anomalyId,
      feedback_type: feedbackType,
      comment,
    });
    return response.data;
  }

  /**
   * Request elevated access
   */
  async requestElevatedAccess(reason: string, durationMinutes: number = 15) {
    const response = await this.client.post('/api/v1/auth/elevate', {
      reason,
      duration_minutes: durationMinutes,
    });
    return response.data;
  }
}

export default new SecureAPIClient();
