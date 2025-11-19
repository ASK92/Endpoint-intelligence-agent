# 🔬 EXTENSIVE CPU AND RAM USAGE TEST REPORT

**Date:** 2025-10-10T04:30:36.269419

**System:** 24 CPUs, 31.2 GB RAM

---

## 📊 EXECUTIVE SUMMARY

- **CPU Efficiency:** ⭐⭐⭐⭐ VERY GOOD
  - Average: 9.09%
  - Peak: 99.70%

- **Memory Efficiency:** ⭐⭐⭐⭐⭐ EXCELLENT
  - Average: 165.0 MB
  - Peak: 167.0 MB
  - Max Growth: 0.8 MB

- **Memory Leak Status:** HEALTHY
  - Growth Rate: 0.001 MB/sec

---

## 📋 DETAILED TEST RESULTS

### Test 1: Idle Resource Usage

- **Duration:** 9.9 seconds

**CPU Usage:**
- Average: 0.00%
- Peak: 0.00%
- P95: 0.00%

**RAM Usage:**
- Average: 163.4 MB
- Peak: 164.4 MB
- Growth: -1.1 MB

### Test 2: Light Load (100 eps)

- **Events Processed:** 3,000
- **Throughput:** 93.3 events/sec
- **Duration:** 32.0 seconds

**CPU Usage:**
- Average: 3.79%
- Peak: 66.50%
- P95: 33.22%

**RAM Usage:**
- Average: 164.3 MB
- Peak: 164.4 MB
- Growth: 0.8 MB

### Test 3: Medium Load (500 eps)

- **Events Processed:** 10,000
- **Throughput:** 464.5 events/sec
- **Duration:** 21.5 seconds

**CPU Usage:**
- Average: 3.71%
- Peak: 99.70%
- P95: 33.20%

**RAM Usage:**
- Average: 164.7 MB
- Peak: 164.8 MB
- Growth: 0.3 MB

### Test 4: Heavy Load (1000+ eps)

- **Events Processed:** 15,000
- **Throughput:** 927.5 events/sec
- **Duration:** 16.1 seconds

**CPU Usage:**
- Average: 4.23%
- Peak: 99.70%
- P95: 33.20%

**RAM Usage:**
- Average: 164.9 MB
- Peak: 165.0 MB
- Growth: 0.3 MB

### Test 5: Burst/Spike Scenarios

- **Events Processed:** 10,500
- **Throughput:** 792.4 events/sec
- **Duration:** 13.2 seconds

**CPU Usage:**
- Average: 2.35%
- Peak: 67.90%
- P95: 32.40%

**RAM Usage:**
- Average: 165.3 MB
- Peak: 165.5 MB
- Growth: 0.2 MB

### Test 6: Memory Leak Detection

- **Events Processed:** 21,500
- **Duration:** 61.0 seconds

**CPU Usage:**
- Average: 45.40%
- Peak: 87.50%
- P95: 81.23%

**RAM Usage:**
- Average: 166.0 MB
- Peak: 166.0 MB
- Growth: 0.6 MB

### Test 7: Sustained Load (2 min)

- **Events Processed:** 56,000
- **Throughput:** 464.9 events/sec
- **Duration:** 120.3 seconds

**CPU Usage:**
- Average: 4.18%
- Peak: 46.20%
- P95: 30.80%

**RAM Usage:**
- Average: 166.4 MB
- Peak: 167.0 MB
- Growth: -0.6 MB

**Stability:**
- CPU Variation: 223.6%
- RAM Variation: 0.0%

---

✅ **Testing completed successfully**
