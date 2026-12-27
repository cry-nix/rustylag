use std::{
    io::{self, Write},
    net::Ipv4Addr,
    process::{Command, Stdio},
};

const TABLE_ID: &str = "51820";
const RULE_PRIORITY: &str = "10000";
const PACKET_MARK: &str = "0x52554c";
const NFT_TABLE: &str = "rustylag";

pub struct RoutingGuard {
    tun_name: String,
    tun_address: String,
    game_ip: Ipv4Addr,
    route_added: bool,
    rule_added: bool,
    address_added: bool,
    link_configured: bool,
    nft_table_added: bool,
}

impl RoutingGuard {
    pub fn install(
        tun_name: &str,
        tun_address: &str,
        game_ip: Ipv4Addr,
        game_port: u16,
        uid: u32,
        mtu: u16,
    ) -> io::Result<Self> {
        let mut guard = Self {
            tun_name: tun_name.to_owned(),
            tun_address: tun_address.to_owned(),
            game_ip,
            route_added: false,
            rule_added: false,
            address_added: false,
            link_configured: false,
            nft_table_added: false,
        };

        run_ip(&[
            "addr",
            "add",
            tun_address,
            "dev",
            tun_name,
        ])?;
        guard.address_added = true;

        let mtu_text = mtu.to_string();
        run_ip(&[
            "link",
            "set",
            "dev",
            tun_name,
            "mtu",
            &mtu_text,
            "up",
        ])?;
        guard.link_configured = true;

        let route = format!("{game_ip}/32");
        run_ip(&[
            "route",
            "add",
            &route,
            "dev",
            tun_name,
            "src",
            tun_address.split('/').next().unwrap_or(tun_address),
            "table",
            TABLE_ID,
        ])?;
        guard.route_added = true;

        run_ip(&[
            "rule",
            "add",
            "priority",
            RULE_PRIORITY,
            "fwmark",
            PACKET_MARK,
            "lookup",
            TABLE_ID,
        ])?;
        guard.rule_added = true;

        let script = nft_script(uid, game_ip, game_port);
        run_nft(&script)?;
        guard.nft_table_added = true;

        Ok(guard)
    }

    pub fn print_plan(
        tun_name: &str,
        tun_address: &str,
        game_ip: Ipv4Addr,
        game_port: u16,
        uid: u32,
        mtu: u16,
    ) {
        let route = format!("{game_ip}/32");
        let source = tun_address.split('/').next().unwrap_or(tun_address);
        println!("ip addr add {tun_address} dev {tun_name}");
        println!("ip link set dev {tun_name} mtu {mtu} up");
        println!("ip route add {route} dev {tun_name} src {source} table {TABLE_ID}");
        println!(
            "ip rule add priority {RULE_PRIORITY} fwmark {PACKET_MARK} lookup {TABLE_ID}"
        );
        println!("nft -f - <<'NFT'");
        print!("{}", nft_script(uid, game_ip, game_port));
        println!("NFT");
    }
}

impl Drop for RoutingGuard {
    fn drop(&mut self) {
        if self.nft_table_added {
            let _ = run_nft(&format!("delete table inet {NFT_TABLE}\n"));
        }
        if self.rule_added {
            let _ = run_ip(&["rule", "del", "priority", RULE_PRIORITY]);
        }
        if self.route_added {
            let route = format!("{}/32", self.game_ip);
            let _ = run_ip(&[
                "route",
                "del",
                &route,
                "dev",
                &self.tun_name,
                "table",
                TABLE_ID,
            ]);
        }
        if self.link_configured {
            let _ = run_ip(&["link", "set", "dev", &self.tun_name, "down"]);
        }
        if self.address_added {
            let _ = run_ip(&[
                "addr",
                "del",
                &self.tun_address,
                "dev",
                &self.tun_name,
            ]);
        }
    }
}

pub fn nft_script(uid: u32, game_ip: Ipv4Addr, game_port: u16) -> String {
    format!(
        "table inet {NFT_TABLE} {{\n  chain output {{\n    type route hook output priority mangle; policy accept;\n    meta skuid {uid} ip daddr {game_ip} udp dport {game_port} meta mark set {PACKET_MARK}\n  }}\n}}\n"
    )
}

fn run_ip(args: &[&str]) -> io::Result<()> {
    let output = Command::new("ip").args(args).output()?;
    ensure_success("ip", args, output.status.success(), &output.stderr)
}

fn run_nft(script: &str) -> io::Result<()> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }

    let output = child.wait_with_output()?;
    ensure_success("nft", &["-f", "-"], output.status.success(), &output.stderr)
}

fn ensure_success(
    command: &str,
    args: &[&str],
    success: bool,
    stderr: &[u8],
) -> io::Result<()> {
    if success {
        return Ok(());
    }

    let detail = String::from_utf8_lossy(stderr);
    Err(io::Error::other(format!(
        "{command} {} failed: {}",
        args.join(" "),
        detail.trim()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_rule_matches_only_the_selected_uid_and_udp_destination() {
        let script = nft_script(1007, Ipv4Addr::new(203, 0, 113, 8), 27015);
        assert!(script.contains("meta skuid 1007"));
        assert!(script.contains("ip daddr 203.0.113.8"));
        assert!(script.contains("udp dport 27015"));
        assert!(script.contains("meta mark set 0x52554c"));
    }
}
