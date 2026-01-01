use clap::{Parser, Subcommand};
use md5;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::time::{SystemTime, UNIX_EPOCH};

const HOST: &str = "202.194.116.116";
const AC_ID: &str = "5";
const ALPHA: &str = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

#[derive(Parser)]
#[command(author, version, about = "YTU SRun Portal CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// 以 JSON 格式输出结果
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// 执行登录
    Login {
        #[arg(short, long)]
        user: String,
        #[arg(short, long)]
        password: String,
    },
    /// 自动发现账号并注销
    Logout,
    /// 查看当前在线详情
    Info,
}

#[derive(Serialize, Deserialize, Debug, Default)]
struct SrunResponse {
    #[serde(default)]
    res: String,
    error: String,
    #[serde(default)]
    error_msg: String,
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    online_ip: String,
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    sum_bytes: u64,
    #[serde(default)]
    sum_seconds: u32,
    #[serde(default)]
    user_balance: f64,
}

struct SrunPortal {
    agent: ureq::Agent,
}

impl SrunPortal {
    fn new() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(5))
                .build(),
        }
    }

    fn get_timestamp() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
    }

    fn jsonp_parse(&self, text: &str) -> SrunResponse {
        let re = Regex::new(r"callback\((.*)\)").unwrap();
        if let Some(cap) = re.captures(text) {
            serde_json::from_str(&cap[1]).unwrap_or_else(|_| SrunResponse {
                error: "parse_error".into(),
                res: text.into(),
                ..Default::default()
            })
        } else {
            SrunResponse {
                error: "parse_error".into(),
                res: text.into(),
                ..Default::default()
            }
        }
    }

    fn xencode(&self, msg: &str, key: &str) -> Vec<u8> {
        if msg.is_empty() { return vec![]; }
        
        let sencode = |s: &str, fill_len: bool| -> Vec<u32> {
            let b = s.as_bytes();
            let mut res = vec![];
            for chunk in b.chunks(4) {
                let mut val = 0u32;
                for (i, &byte) in chunk.iter().enumerate() {
                    val |= (byte as u32) << (i * 8);
                }
                res.push(val);
            }
            if fill_len { res.push(b.len() as u32); }
            res
        };

        let lencode = |v: &[u32], key: bool| -> Vec<u8> {
            let mut res = Vec::with_capacity(v.len() * 4);
            for &val in v {
                res.extend_from_slice(&val.to_le_bytes());
            }
            if key && !v.is_empty() {
                let ll = (v.len() - 1) << 2;
                res.truncate(ll);
            }
            res
        };

        let mut v = sencode(msg, true);
        let mut k = sencode(key, false);
        while k.len() < 4 { k.push(0); }
        
        let n = v.len() - 1;
        let mut z = v[n];
        let mut y: u32;
        let c: u32 = 0x9e3779b9;
        let mut d: u32 = 0;
        let mut q = 6 + 52 / (n + 1);

        while q > 0 {
            d = d.wrapping_add(c);
            let e = (d >> 2) & 3;
            for p in 0..n {
                y = v[p + 1];
                let mut m = (z >> 5) ^ (y << 2);
                m = m.wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y));
                m = m.wrapping_add(k[(p & 3) ^ e as usize] ^ z);
                v[p] = v[p].wrapping_add(m);
                z = v[p];
            }
            y = v[0];
            let mut m = (z >> 5) ^ (y << 2);
            m = m.wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y));
            m = m.wrapping_add(k[(n & 3) ^ e as usize] ^ z);
            v[n] = v[n].wrapping_add(m);
            z = v[n];
            q -= 1;
        }

        lencode(&v, false)
    }

    fn get_base64(&self, data: &[u8]) -> String {
        let mut res = String::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i] as usize;
            let b1 = if i + 1 < data.len() { data[i + 1] as usize } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] as usize } else { 0 };

            res.push(ALPHA.chars().nth(b0 >> 2).unwrap());
            res.push(ALPHA.chars().nth(((b0 & 3) << 4) | (b1 >> 4)).unwrap());
            if i + 1 < data.len() {
                res.push(ALPHA.chars().nth(((b1 & 15) << 2) | (b2 >> 6)).unwrap());
            } else {
                res.push('=');
            }
            if i + 2 < data.len() {
                res.push(ALPHA.chars().nth(b2 & 63).unwrap());
            } else {
                res.push('=');
            }
            i += 3;
        }
        res
    }

    fn get_info(&self) -> SrunResponse {
        let url = format!("http://{}/cgi-bin/rad_user_info", HOST);
        let resp = self.agent.get(&url)
            .query("callback", "callback")
            .query("_", &Self::get_timestamp().to_string())
            .call();
        match resp {
            Ok(r) => match r.into_string() {
                Ok(text) => self.jsonp_parse(&text),
                Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
            },
            Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
        }
    }

    fn get_challenge(&self, username: &str) -> SrunResponse {
        let url = format!("http://{}/cgi-bin/get_challenge", HOST);
        let resp = self.agent.get(&url)
            .query("callback", "callback")
            .query("username", username)
            .query("_", &Self::get_timestamp().to_string())
            .call();
        match resp {
            Ok(r) => match r.into_string() {
                Ok(text) => self.jsonp_parse(&text),
                Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
            },
            Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
        }
    }

    fn login(&self, user: &str, pass: &str) -> SrunResponse {
        let cha = self.get_challenge(user);
        if cha.res != "ok" {
            return SrunResponse { error: "challenge_fail".into(), error_msg: "无法获取令牌".into(), ..Default::default() };
        }
        let token = cha.challenge;
        let ip = cha.client_ip;

        // MD5(pass + token)
        let hmd5 = format!("{:x}", md5::compute(format!("{}{}", pass, token)));

        // Info
        let info_json = json!({
            "username": user,
            "password": pass,
            "ip": ip,
            "acid": AC_ID,
            "enc_ver": "srun_bx1"
        }).to_string();
        let info_str = format!("{{SRBX1}}{}", self.get_base64(&self.xencode(&info_json, &token)));

        // Checksum
        let chkstr = format!("{}{}{}{}{}{}{}{}{}{}{}{}{}{}", 
            token, user, token, hmd5, token, AC_ID, token, ip, token, "200", token, "1", token, info_str);
        let mut hasher = Sha1::new();
        hasher.update(chkstr.as_bytes());
        let chksum = format!("{:x}", hasher.finalize());

        let url = format!("http://{}/cgi-bin/srun_portal", HOST);
        let resp = self.agent.get(&url)
            .query("callback", "callback")
            .query("action", "login")
            .query("username", user)
            .query("password", &format!("{{MD5}}{}", hmd5))
            .query("ac_id", AC_ID)
            .query("ip", &ip)
            .query("chksum", &chksum)
            .query("info", &info_str)
            .query("n", "200")
            .query("type", "1")
            .query("os", "Linux")
            .query("name", "Linux")
            .query("_", &Self::get_timestamp().to_string())
            .call();
        match resp {
            Ok(r) => match r.into_string() {
                Ok(text) => self.jsonp_parse(&text),
                Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
            },
            Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
        }
    }

    fn logout(&self, user: &str, ip: &str) -> SrunResponse {
        let url = format!("http://{}/cgi-bin/srun_portal", HOST);
        let resp = self.agent.get(&url)
            .query("callback", "callback")
            .query("action", "logout")
            .query("ac_id", AC_ID)
            .query("username", user)
            .query("ip", ip)
            .query("_", &Self::get_timestamp().to_string())
            .call();
        match resp {
            Ok(r) => match r.into_string() {
                Ok(text) => self.jsonp_parse(&text),
                Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
            },
            Err(e) => SrunResponse { error: "network_error".into(), error_msg: e.to_string(), ..Default::default() },
        }
    }
}

// --- 格式化 ---
fn format_flux(bytes: u64) -> String {
    if bytes > 1024 * 1024 * 1024 { format!("{:.2} GB", bytes as f64 / 1073741824.0) }
    else if bytes > 1024 * 1024 { format!("{:.2} MB", bytes as f64 / 1048576.0) }
    else { format!("{:.2} KB", bytes as f64 / 1024.0) }
}

fn format_time(seconds: u32) -> String {
    let h = seconds / 3600;
    let m = (seconds % 3600) / 60;
    let s = seconds % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

fn main() {
    let cli = Cli::parse();
    let portal = SrunPortal::new();

    match &cli.command {
        Commands::Info => {
            let res = portal.get_info();
            if cli.json {
                println!("{}", serde_json::to_string(&res).unwrap());
            } else if res.error == "ok" {
                println!("状态: 在线\n账号: {}\nIP: {}\n流量: {}\n时长: {}\n余额: {} 元",
                    res.user_name, res.online_ip, format_flux(res.sum_bytes), format_time(res.sum_seconds), res.user_balance);
            } else {
                println!("状态: 离线");
            }
        }
        Commands::Login { user, password } => {
            let res = portal.login(user, password);
            if cli.json {
                println!("{}", serde_json::to_string(&res).unwrap());
            } else if res.error == "ok" {
                println!("登录成功！");
                let info = portal.get_info();
                if info.error == "ok" {
                    println!("当前IP: {} | 余额: {} 元", info.online_ip, info.user_balance);
                }
            } else {
                let msg = if res.error_msg.is_empty() { "未知错误" } else { &res.error_msg };
                println!("登录失败: {}", msg);
            }
        }
        Commands::Logout => {
            let info = portal.get_info();
            if info.error != "ok" {
                if cli.json {
                    println!("{}", serde_json::to_string(&info).unwrap());
                } else {
                    println!("当前未在线。");
                }
                return;
            }
            if !cli.json {
                println!("正在下线账号: {}...", info.user_name);
            }
            let res = portal.logout(&info.user_name, &info.online_ip);
            if cli.json {
                println!("{}", serde_json::to_string(&res).unwrap());
            } else {
                if res.error == "ok" {
                    println!("注销成功。本次统计 -> 流量: {}, 时长: {}", 
                        format_flux(info.sum_bytes), format_time(info.sum_seconds));
                } else {
                    println!("注销失败: {}", res.error_msg);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xencode_and_base64_match_python() {
        let portal = SrunPortal::new();
        let msg = "{\"username\":\"u\",\"password\":\"p\",\"ip\":\"1.2.3.4\",\"acid\":\"5\",\"enc_ver\":\"srun_bx1\"}";
        let key = "token123";

        let encoded = portal.xencode(msg, key);
        let hex: String = encoded.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "3e8646b11bc6e42c8a80be028410e6d80e166a367e53ea177671ebfdbf372ac3adbefab1fd611da90b83790783b1fce98497e1708ba3254cd5211a60d6db1f0edd4cc906f506d1d672f686cef710660d65e9d321"
        );

        let base64 = portal.get_base64(&encoded);
        assert_eq!(
            base64,
            "g/1CbhwCeox8SGDoTVJUILDaOk1QHQ/cnqNlAW478byfwwd6AaPnd+KJr+rJbsz3TRsTM2KkRHzu2h3SjfbsJfj9x+WjVfNaMwOCzwM+1SjpBn9T"
        );
    }
}
