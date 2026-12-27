use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub probes_sent: u64,
    pub probes_received: u64,
    pub average_rtt_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_percent: f64,
}

#[derive(Debug, Default, Clone)]
pub struct Telemetry {
    probes_sent: u64,
    probes_received: u64,
    average_rtt_ms: f64,
    jitter_ms: f64,
    previous_rtt_ms: Option<f64>,
}

impl Telemetry {
    pub fn record_probe_sent(&mut self) {
        self.probes_sent = self.probes_sent.saturating_add(1);
    }

    pub fn record_probe_result(&mut self, rtt: Duration) {
        self.probes_received = self.probes_received.saturating_add(1);
        let rtt_ms = rtt.as_secs_f64() * 1_000.0;

        if self.probes_received == 1 {
            self.average_rtt_ms = rtt_ms;
        } else {
            self.average_rtt_ms += (rtt_ms - self.average_rtt_ms) / 8.0;
        }

        if let Some(previous) = self.previous_rtt_ms {
            let variation = (rtt_ms - previous).abs();
            self.jitter_ms += (variation - self.jitter_ms) / 16.0;
        }

        self.previous_rtt_ms = Some(rtt_ms);
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let lost = self.probes_sent.saturating_sub(self.probes_received);
        let packet_loss_percent = if self.probes_sent == 0 {
            0.0
        } else {
            lost as f64 / self.probes_sent as f64 * 100.0
        };

        TelemetrySnapshot {
            probes_sent: self.probes_sent,
            probes_received: self.probes_received,
            average_rtt_ms: self.average_rtt_ms,
            jitter_ms: self.jitter_ms,
            packet_loss_percent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_rtt_jitter_and_loss() {
        let mut telemetry = Telemetry::default();
        telemetry.record_probe_sent();
        telemetry.record_probe_sent();
        telemetry.record_probe_sent();
        telemetry.record_probe_result(Duration::from_millis(40));
        telemetry.record_probe_result(Duration::from_millis(56));

        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.probes_sent, 3);
        assert_eq!(snapshot.probes_received, 2);
        assert!((snapshot.packet_loss_percent - 100.0 / 3.0).abs() < 0.001);
        assert!(snapshot.average_rtt_ms > 40.0);
        assert!(snapshot.jitter_ms > 0.0);
    }

    #[test]
    fn empty_telemetry_is_zeroed() {
        assert_eq!(Telemetry::default().snapshot(), TelemetrySnapshot::default());
    }
}
