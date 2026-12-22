use std::env;

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub jwt_secret: String,
    pub access_ttl_secs: i64,
    pub refresh_ttl_days: i64,
    pub enforce_rls_role: bool,
    pub public_server_url: String,
    pub public_dir: String,
    pub port: u16,
    pub super_admin_email: Option<String>,
    pub super_admin_password: Option<String>,
    pub reset_super_admin: bool,
    pub super_admin_ip_allowlist: Vec<String>,
}

/// Parses "15m", "30s", "1h", "2d" or a plain number of seconds.
fn parse_ttl(s: &str, default: i64) -> i64 {
    let s = s.trim();
    if s.is_empty() {
        return default;
    }
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    num.parse::<i64>().map(|n| n * mult).unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let jwt_secret = env::var("JWT_SECRET").unwrap_or_default();
        // The Node server fell back to a hard-coded secret. The port refuses to start instead.
        if jwt_secret.len() < 32 {
            return Err("JWT_SECRET must be set to a random string of 32+ characters.".into());
        }
        let database_url = env::var("DATABASE_URL")
            .map(|s| s.trim().to_string())
            .map_err(|_| "DATABASE_URL is not set.".to_string())?;

        Ok(Config {
            database_url,
            jwt_secret,
            access_ttl_secs: parse_ttl(&env::var("JWT_ACCESS_TTL").unwrap_or_default(), 900),
            refresh_ttl_days: env::var("REFRESH_TOKEN_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(14),
            enforce_rls_role: env::var("ENFORCE_RLS_ROLE").map(|v| v == "true").unwrap_or(false),
            public_server_url: env::var("PUBLIC_SERVER_URL").unwrap_or_else(|_| {
                "https://pos-software-production-2ea4918b.up.railway.app".into()
            }),
            public_dir: env::var("PUBLIC_DIR").unwrap_or_else(|_| "public".into()),
            port: env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8080),
            super_admin_email: env::var("SUPER_ADMIN_EMAIL")
                .or_else(|_| env::var("SUPER_ADMIN_USERNAME"))
                .ok()
                .filter(|s| !s.trim().is_empty()),
            super_admin_password: env::var("SUPER_ADMIN_PASSWORD").ok().filter(|s| !s.is_empty()),
            reset_super_admin: env::var("RESET_SUPER_ADMIN").map(|v| v == "true").unwrap_or(false),
            super_admin_ip_allowlist: env::var("SUPER_ADMIN_IP_ALLOWLIST")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        })
    }
}
