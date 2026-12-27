use rustylag_core::Telemetry;

fn main() {
    let telemetry = Telemetry::default().snapshot();

    println!("RustyLag desktop control surface");
    println!("---------------------------------");
    println!("UI integration is scheduled for milestone 4.");
    println!("Probe RTT: {:.1} ms", telemetry.average_rtt_ms);
    println!("Jitter:    {:.1} ms", telemetry.jitter_ms);
    println!("Loss:      {:.1}%", telemetry.packet_loss_percent);
}
