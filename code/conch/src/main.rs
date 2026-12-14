//! The `conch` command. Chapter 1 adds `conch plain`: a remote shell with
//! no lock (serve, run) and Nikhil's tap. Chapter 2 adds `conch client`
//! (up to the agreed names) and `conch tap` (a tap that reads packets).
//! Chapter 3 adds the key exchange to `conch client`, and `conch sha256`.
//! Chapter 4 makes `conch client` check the server's signature and
//! known_hosts, and adds `conch mitm`, Nikhil's man in the middle.
//! Chapter 5 seals: `conch client` sends NEWKEYS and its first sealed
//! packet, and `conch tap` prints the sealed bytes (and can flip one).
//! Chapter 6 logs in: `conch client --user NAME` with `--identity FILE`
//! (a key from ssh-keygen) or `--password`.
//! Chapter 7 adds `conch exec`: commands on the box over channels, with
//! OpenSSH's `-p`, `-l`, `-i` and `-o`, so git can use it.
//! Chapter 8 adds a terminal: `conch exec -t` (and `conch exec` with no
//! command, for the shell), and `conch drive`, which plays the person
//! at the keyboard for the book's recorded sessions.
//! Chapter 9 adds the box's side: `conch keygen` (a host key from the
//! operating system's random numbers, in OpenSSH's file formats),
//! `conch keysearch` (Nikhil's search of Dhruv's 32,767 keys) and
//! `conch server`.
//! Chapter 10 adds tunnels to `conch exec`: `-N` with `-L`, `-R` and
//! `-D`, as OpenSSH's `ssh` spells them, and `-J`, a jump host.
//! Chapter 11 adds SFTP: `conch sftp` (Kavya's side: ls, stat,
//! realpath, get, put), `conch sftp-server` (the box's side, one
//! folder) and `conch server --sftp DIR`, which starts it for the
//! "sftp" subsystem.
//! Chapter 12 adds the agent: `conch exec` and `conch sftp` ask the
//! agent named by SSH_AUTH_SOCK to sign when `-i` names a key file
//! locked with a passphrase; `conch agent` is a small agent of its own;
//! `conch server --agent-dir DIR` forwards a client's agent.
//! Chapter 13 adds certificates: `conch cert sign` (as `ssh-keygen -s`
//! does), `conch cert show` (as `ssh-keygen -L` prints) and `conch cert
//! check`; `--cert FILE` for `conch exec` and `conch sftp`; and for
//! `conch server`, `--host-cert`, `--trusted-user-ca`, `--principals`
//! and `--revoked-keys`, OpenSSH's HostCertificate, TrustedUserCAKeys,
//! AuthorizedPrincipalsFile and RevokedKeys.
//! Chapter 16 adds strict KEX to `conch exec`, `conch sftp` and `conch
//! server` (on unless `--no-strict`; `--reset-alone` is Dhruv's
//! one-sided reset), `conch server --login-grace SECONDS`, and `conch
//! terrapin`, Nikhil's tamperer that adds an IGNORE and drops sealed bytes.

use conch::plain::{self, Account};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "usage:
  conch --version
  conch plain serve --password P [--user kavya] [--port 2201]
                    [--dir ch01-what-nikhil-sees/sanwer]
  conch plain run --user U --password P [--port 2201] COMMAND...
  conch plain tap [--port 2230] [--to 2201] [--change OLD=NEW]...
  conch client [--log] [--wait MS] [--no-padding] [--k-as-string]
               [--k-as-mpint] [--kex NAME] [--show-secrets]
               [--transcript FILE]
               [--known-hosts FILE] [--host-key-alias NAME]
               [--seq-from-zero] [--user NAME]
               [--identity KEYFILE] [--password]
               [--save-request FILE] [--replay-request FILE] HOST:PORT
  conch exec --known-hosts FILE -i KEYFILE [--cert FILE] [-p PORT]
             [-l USER] [-n]
             [-o OPTION]... [-c CIPHER] [--log] [--log-rekey]
             [--host-key-alias NAME] [--kex NAME]
             [--no-strict] [--reset-alone]
             [--window BYTES] [--slow MS] [--ignore-window]
             [--parallel] [-t] [--cooked] [--ctrl-c-as-signal]
             [--panic-after MS] [-J [USER@]HOST[:PORT]]
             [-N [-L SPEC]... [-R SPEC]... [-D [BIND:]PORT]...]
             [USER@]HOST [COMMAND...]
       (SPEC is [BIND:]PORT:HOST:HOSTPORT)
  conch drive --keys SCRIPT [--size 80x24] [--term TERM]
              [--stderr FILE] [--record FILE] [--mask TEXT=WITH]...
              -- PROGRAM [ARGS...]
  conch tap LISTEN_PORT TARGET_PORT [--flip N] [--capture FILE]
  conch mitm LISTEN_PORT TARGET_PORT
  conch terrapin LISTEN_PORT TARGET_PORT [--toward K|L] [--no-ignore]
                 [--drop BYTES]
  conch sha256 [FILE...]
  conch keygen -f FILE [-C COMMENT] [--weak-pid PID]
  conch keysearch FILE.pub [--save FILE]
  conch server --host-key FILE --authorized-keys FILE [--port 2223]
               [--log] [--k-as-string] [--k-as-mpint] [--kex NAME]
               [--no-strict] [--login-grace SECONDS] [--calls N]
               [--sftp DIR] [--sftp-log FILE] [--agent-dir DIR]
               [--host-cert FILE] [--trusted-user-ca FILE]
               [--principals FILE] [--revoked-keys FILE]
               [-o OPTION]... [--log-rekey]
  conch sftp --known-hosts FILE -i KEYFILE [--cert FILE] [-p PORT]
             [-l USER] [--log] [-o OPTION]... [-c CIPHER] [--log-rekey]
             [--no-strict]
             [--trace] [--requests N] [--chunk BYTES]
             [--stop-after BYTES] [--resume] [USER@]HOST
             ls DIR | stat PATH | realpath PATH |
             get REMOTE LOCAL | put LOCAL REMOTE
  conch sftp-server --root DIR [--log FILE]
  conch lag LISTEN_PORT TARGET_PORT MS [--calls N]
  conch agent -a SOCKET [--log]
  conch kex-time [N]
  conch cert sign --ca CAKEY -I KEY_ID [-n NAME,...] [--host]
             [-V VALIDITY] [-z SERIAL] [-O OPTION]... FILE.pub
       (VALIDITY as ssh-keygen's -V, dates in UTC: -5m:+13w,
        20261214Z:20270314Z, always:forever; OPTION: clear,
        force-command=CMD, source-address=LIST, permit-pty, ...)
  conch cert show FILE
  conch cert check --ca CA.pub [--host] --name NAME [--from ADDR] FILE
  conch fuzz [--cases N] [--seed S] [--dhruv]
  conch speed [--mib N]
(-i KEYFILE locked with a passphrase: the agent in SSH_AUTH_SOCK signs)
(OPTION, as OpenSSH writes them: Ciphers=LIST, RekeyLimit=BYTES [TIME],
 ServerAliveInterval=S and ServerAliveCountMax=N; for conch server,
 ClientAliveInterval=S and ClientAliveCountMax=N)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("conch {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("exec") => return exec(&args[1..]),
        Some("drive") => return drive(&args[1..]),
        Some("drive-leader") => drive_leader(&args[1..]),
        Some("plain") => plain_command(&args[1..]),
        Some("client") => client(&args[1..]),
        Some("tap") => tap(&args[1..]),
        Some("mitm") => mitm(&args[1..]),
        Some("terrapin") => terrapin(&args[1..]),
        Some("sha256") => sha256(&args[1..]),
        Some("keygen") => keygen(&args[1..]),
        Some("keysearch") => keysearch(&args[1..]),
        Some("server") => server(&args[1..]),
        Some("sftp") => sftp(&args[1..]),
        Some("sftp-server") => sftp_server(&args[1..]),
        Some("lag") => lag(&args[1..]),
        Some("agent") => agent(&args[1..]),
        Some("kex-time") => kex_time(&args[1..]),
        Some("cert") => cert(&args[1..]),
        Some("fuzz") => fuzz(&args[1..]),
        Some("speed") => speed(&args[1..]),
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("conch: error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The flags of one subcommand: `--name value` pairs, then the rest.
struct Flags {
    pairs: Vec<(String, String)>,
    rest: Vec<String>,
}

impl Flags {
    fn parse(args: &[String]) -> Result<Flags, String> {
        let (mut pairs, mut i) = (Vec::new(), 0);
        while i < args.len() && args[i].starts_with("--") {
            let value = args
                .get(i + 1)
                .ok_or(format!("{} needs a value", args[i]))?;
            pairs.push((args[i].clone(), value.clone()));
            i += 2;
        }
        Ok(Flags {
            pairs,
            rest: args[i..].to_vec(),
        })
    }

    fn get(&self, name: &str) -> Option<&str> {
        let found = self.pairs.iter().rev().find(|(n, _)| n == name);
        found.map(|(_, v)| v.as_str())
    }

    fn need(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or(format!("{name} is needed\n{USAGE}"))
    }

    fn port(&self, name: &str, default: u16) -> Result<u16, String> {
        match self.get(name) {
            None => Ok(default),
            Some(p) => p.parse().map_err(|_| format!("{name} {p}: not a port")),
        }
    }

    fn calls(&self) -> Result<Option<usize>, String> {
        match self.get("--calls") {
            None => Ok(None),
            Some(n) => {
                n.parse().map(Some).map_err(|_| "--calls: a count".into())
            }
        }
    }

    /// Rejects a flag the subcommand does not know.
    fn only(&self, known: &[&str]) -> Result<(), String> {
        match self
            .pairs
            .iter()
            .find(|(n, _)| !known.contains(&n.as_str()))
        {
            Some((n, _)) => Err(format!("unknown flag {n}\n{USAGE}")),
            None => Ok(()),
        }
    }
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn listen(port: u16) -> Result<TcpListener, String> {
    TcpListener::bind(local(port)).map_err(|e| format!("{}: {e}", local(port)))
}

fn plain_command(args: &[String]) -> Result<(), String> {
    let what = args.first().map(String::as_str).unwrap_or("");
    let f = Flags::parse(args.get(1..).unwrap_or(&[]))?;
    match what {
        "serve" => {
            f.only(&["--password", "--user", "--port", "--dir", "--calls"])?;
            let account = Account {
                user: f.get("--user").unwrap_or("kavya").to_string(),
                password: f.need("--password")?.to_string(),
            };
            let dir = PathBuf::from(
                f.get("--dir").unwrap_or("ch01-what-nikhil-sees/sanwer"),
            );
            if !dir.is_dir() {
                return Err(format!("{}: no such folder", dir.display()));
            }
            let l = listen(f.port("--port", 2201)?)?;
            println!(
                "plain: the Sanwer box, listening on {}, folder {}, \
                 one account: {}",
                local(f.port("--port", 2201)?),
                dir.display(),
                account.user
            );
            plain::serve(&l, &dir, &account, f.calls()?)
                .map_err(|e| e.to_string())
        }
        "run" => {
            f.only(&["--user", "--password", "--port"])?;
            if f.rest.is_empty() {
                return Err(format!("no command to run\n{USAGE}"));
            }
            let to = local(f.port("--port", 2201)?);
            let (user, password) = (f.need("--user")?, f.need("--password")?);
            let out = plain::run(to, user, password, &f.rest.join(" "))
                .map_err(|e| format!("{to}: {e}"))?;
            use std::io::Write;
            std::io::stdout().write_all(&out).map_err(|e| e.to_string())
        }
        "tap" => {
            f.only(&["--port", "--to", "--change", "--calls"])?;
            let mut changes = Vec::new();
            for (name, value) in &f.pairs {
                if name == "--change" {
                    let (old, new) = value
                        .split_once('=')
                        .ok_or("--change needs OLD=NEW".to_string())?;
                    changes.push((
                        old.as_bytes().to_vec(),
                        new.as_bytes().to_vec(),
                    ));
                }
            }
            let (port, to) = (f.port("--port", 2230)?, f.port("--to", 2201)?);
            let l = listen(port)?;
            println!(
                "tap: Nikhil's shop, listening on {}, passing calls on to {}",
                local(port),
                local(to)
            );
            plain::tap(&l, local(to), &changes, f.calls()?)
                .map_err(|e| e.to_string())
        }
        _ => Err(USAGE.to_string()),
    }
}

fn client(args: &[String]) -> Result<(), String> {
    let mut opts = conch::client::Options {
        addr: String::new(),
        log: false,
        wait: Duration::from_millis(3000),
        no_padding: false,
        k_as: None,
        kex: None,
        show_secrets: false,
        transcript: None,
        known_hosts: None,
        host_key_alias: None,
        seq_from_zero: false,
        user: None,
        identity: None,
        password: false,
        save_request: None,
        replay_request: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => opts.log = true,
            "--no-padding" => opts.no_padding = true,
            "--k-as-string" => opts.k_as = Some(conch::kex::KAs::String),
            "--k-as-mpint" => opts.k_as = Some(conch::kex::KAs::Mpint),
            "--show-secrets" => opts.show_secrets = true,
            "--kex" => {
                let n = it.next().ok_or("--kex needs a name")?;
                opts.kex = Some(n.clone());
            }
            "--seq-from-zero" => opts.seq_from_zero = true,
            "--password" => opts.password = true,
            "--user" => {
                let n = it.next().ok_or("--user needs a name")?;
                opts.user = Some(n.clone());
            }
            "--identity" => {
                let f = it.next().ok_or("--identity needs a key file")?;
                opts.identity = Some(f.clone());
            }
            "--save-request" => {
                let f = it.next().ok_or("--save-request needs a file")?;
                opts.save_request = Some(f.clone());
            }
            "--replay-request" => {
                let f = it.next().ok_or("--replay-request needs a file")?;
                opts.replay_request = Some(f.clone());
            }
            "--known-hosts" => {
                let f = it.next().ok_or("--known-hosts needs a file")?;
                opts.known_hosts = Some(f.clone());
            }
            "--host-key-alias" => {
                let n = it.next().ok_or("--host-key-alias needs a name")?;
                opts.host_key_alias = Some(n.clone());
            }
            "--transcript" => {
                let f = it.next().ok_or("--transcript needs a file")?;
                opts.transcript = Some(f.clone());
            }
            "--wait" => {
                let ms = it.next().and_then(|s| s.parse().ok());
                let ms = ms.ok_or("--wait needs milliseconds")?;
                opts.wait = Duration::from_millis(ms);
            }
            s if !s.starts_with('-') && opts.addr.is_empty() => {
                opts.addr = s.to_string()
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    if opts.addr.is_empty() {
        return Err(USAGE.to_string());
    }
    conch::client::run(&opts)
}

fn tap(args: &[String]) -> Result<(), String> {
    let port = |i: usize| {
        args.get(i)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(USAGE.to_string())
    };
    if args.len() < 2 {
        return Err(USAGE.to_string());
    }
    let f = Flags::parse(&args[2..])?;
    f.only(&["--flip", "--capture"])?;
    if !f.rest.is_empty() {
        return Err(USAGE.to_string());
    }
    let flip = match f.get("--flip") {
        None => None,
        Some(n) => Some(n.parse().map_err(|_| "--flip needs a byte number")?),
    };
    conch::tap::run(port(0)?, port(1)?, flip, f.get("--capture"))
}

/// Like `shasum -a 256`: each file's SHA-256, or standard input's.
/// Chapter 14: the arithmetic of each key exchange alone, no network:
/// Kavya's share, the box's answer, Kavya's finish, timed `n` times.
fn kex_time(args: &[String]) -> Result<(), String> {
    use conch::pqkex::{self, Kavya};
    let n: usize = match args.first() {
        Some(v) => v.parse().map_err(|_| format!("{v}: not a count"))?,
        None => 201,
    };
    let mut rng =
        conch::random::Random::from_env().map_err(|e| e.to_string())?;
    println!("{n} exchanges each, in one process; times in microseconds");
    println!(
        "{:<24} {:>8} {:>8} {:>8} {:>8}",
        "", "share", "answer", "finish", "all"
    );
    for name in [conch::kex::NAME, pqkex::NAME] {
        let mut runs: Vec<[u128; 3]> = Vec::with_capacity(n);
        for _ in 0..n {
            let t = Instant::now();
            let kavya = Kavya::new(name, &mut rng)?;
            let q_c = kavya.share();
            let a = t.elapsed().as_micros();
            let t = Instant::now();
            let (q_s, theirs) = pqkex::answer(name, &q_c, &mut rng, None)?;
            let b = t.elapsed().as_micros();
            let t = Instant::now();
            let ours = kavya.finish(&q_s, None)?;
            let c = t.elapsed().as_micros();
            if ours.k != theirs.k {
                return Err(format!("{name}: the two sides disagree"));
            }
            runs.push([a, b, c]);
        }
        let median = |i: usize| {
            let mut v: Vec<u128> = runs.iter().map(|r| r[i]).collect();
            v.sort();
            v[v.len() / 2]
        };
        let mut all: Vec<u128> =
            runs.iter().map(|r| r[0] + r[1] + r[2]).collect();
        all.sort();
        println!(
            "{name:<24} {:>8} {:>8} {:>8} {:>8}   (median; all: fastest {}, slowest {})",
            median(0),
            median(1),
            median(2),
            all[n / 2],
            all[0],
            all[n - 1]
        );
    }
    Ok(())
}

fn sha256(args: &[String]) -> Result<(), String> {
    use std::io::Read;
    let one = |name: &str, data: Vec<u8>| {
        let h = conch::sha256::sha256(&data);
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        println!("{hex}  {name}");
    };
    if args.is_empty() || args == ["-"] {
        let mut data = Vec::new();
        std::io::stdin()
            .read_to_end(&mut data)
            .map_err(|e| e.to_string())?;
        one("-", data);
        return Ok(());
    }
    for f in args {
        one(f, std::fs::read(f).map_err(|e| format!("{f}: {e}"))?);
    }
    Ok(())
}

fn mitm(args: &[String]) -> Result<(), String> {
    let port = |i: usize| {
        args.get(i)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(USAGE.to_string())
    };
    if args.len() != 2 {
        return Err(USAGE.to_string());
    }
    conch::mitm::run(port(0)?, port(1)?)
}

/// Chapter 16: `conch terrapin`, Nikhil's tamperer for the handshake.
fn terrapin(args: &[String]) -> Result<(), String> {
    let port = |s: Option<&String>| {
        s.and_then(|s| s.parse::<u16>().ok())
            .ok_or(USAGE.to_string())
    };
    let (listen, target) = (port(args.first())?, port(args.get(1))?);
    let mut plan = conch::terrapin::Plan {
        toward_client: true,
        ignore: true,
        drop: 0,
    };
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--no-ignore" => plan.ignore = false,
            "--toward" => match value()?.as_str() {
                "K" => plan.toward_client = true,
                "L" => plan.toward_client = false,
                v => return Err(format!("--toward {v}: K or L")),
            },
            "--drop" => {
                let v = value()?;
                plan.drop = v
                    .parse()
                    .map_err(|_| format!("--drop {v}: not a number"))?
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    conch::terrapin::run(listen, target, plan)
}

/// Chapter 7: `conch exec`. Its flags follow OpenSSH's `ssh` where they
/// can (`-p`, `-l`, `-i`, `-n`, `-o`), because git calls its SSH program
/// that way: `-o SendEnv=GIT_PROTOCOL -p PORT HOST COMMAND`.
fn exec(args: &[String]) -> ExitCode {
    let fail = |e: String| {
        eprintln!("conch: error: {e}");
        ExitCode::from(255)
    };
    let (login, opts, tty, more) = match exec_options(args) {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    let conn = match &more.jump {
        None => conch::connect::login(&login),
        Some(j) => jump(&login, j),
    };
    let conn = match conn {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    if let Some(t) = &more.tunnel {
        return match conch::tunnel::run(conn, t) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    let done = match &tty {
        Some(t) => conch::terminal::run(conn, t),
        None => conch::exec::run(conn, &opts),
    };
    match done {
        Ok(code) => ExitCode::from(code),
        Err(e) => fail(e),
    }
}

/// Chapter 10, -J: log in to the jump host, open one "direct-tcpip"
/// channel to the target's SSH port, and run the target's whole login
/// inside it. The same key and known_hosts file serve both logins.
fn jump(
    target: &conch::connect::Options,
    j: &(Option<String>, String, u16),
) -> Result<conch::connect::Connection, String> {
    let (user, host, port) = j;
    let outer = conch::connect::Options {
        host: host.clone(),
        port: *port,
        user: user.clone().unwrap_or_else(|| target.user.clone()),
        host_key_alias: None,
        ..target.clone()
    };
    let conn = conch::connect::login(&outer)?;
    let to = conch::forward::HostPort::new(&target.host, target.port);
    let pipe = conch::tunnel::jump(conn, to.clone())?;
    let back = pipe.try_clone().map_err(|e| e.to_string())?;
    let inner = conch::connect::Options {
        watcher: "head office",
        ..target.clone()
    };
    let me = format!("Kavya (inside {host}:{port})");
    conch::connect::login_over(
        &inner,
        Box::new(pipe),
        Box::new(back),
        me,
        to.to_string(),
    )
}

/// Chapter 10: what `exec` does besides a command: tunnels, a jump host.
struct More {
    tunnel: Option<conch::tunnel::Options>,
    jump: Option<(Option<String>, String, u16)>,
}

type ExecOptions = (
    conch::connect::Options,
    conch::exec::Options,
    Option<conch::terminal::Options>,
    More,
);

fn exec_options(args: &[String]) -> Result<ExecOptions, String> {
    let mut login = conch::connect::Options {
        host: String::new(),
        port: 22,
        user: std::env::var("USER").unwrap_or_default(),
        identity: String::new(),
        known_hosts: String::new(),
        host_key_alias: None,
        cert: None,
        kex: None,
        strict: conch::strict::Offer::Ask,
        log: false,
        watcher: "Nikhil",
        long: Default::default(),
    };
    let mut more = More {
        tunnel: None,
        jump: None,
    };
    let mut t = conch::tunnel::Options {
        local: Vec::new(),
        remote: Vec::new(),
        socks: Vec::new(),
    };
    let mut no_command = false;
    let mut opts = conch::exec::Options {
        commands: Vec::new(),
        window: conch::channel::WINDOW,
        slow: Duration::ZERO,
        ignore_window: false,
        stdin: true,
        collect: false,
    };
    let (mut user, mut parallel) = (None, false);
    let mut tty = conch::terminal::Options {
        command: None,
        cooked: false,
        ctrl_c_as_signal: false,
        panic_after: None,
    };
    let mut want_tty = false;
    let mut i = 0;
    let value = |i: usize| -> Result<&String, String> {
        args.get(i + 1).ok_or(format!("{} needs a value", args[i]))
    };
    while i < args.len() && args[i].starts_with('-') {
        match args[i].as_str() {
            "--log" => login.log = true,
            "--log-rekey" => login.long.log = true,
            "--no-strict" => login.strict = conch::strict::Offer::No,
            "--reset-alone" => login.strict = conch::strict::Offer::Alone,
            "-n" => opts.stdin = false,
            "--ignore-window" => opts.ignore_window = true,
            "--parallel" => parallel = true,
            "-t" => want_tty = true,
            "--cooked" => tty.cooked = true,
            "--ctrl-c-as-signal" => tty.ctrl_c_as_signal = true,
            "-N" => no_command = true,
            "-L" | "-R" | "-D" | "-J" => {
                let v = value(i)?;
                use conch::forward::{parse_jump, parse_socks, parse_spec};
                match args[i].as_str() {
                    "-L" => t.local.push(parse_spec(v)?),
                    "-R" => {
                        let spec = parse_spec(v)?;
                        if spec.listen.port == 0 {
                            return Err("-R: conch needs a port number".into());
                        }
                        t.remote.push(spec)
                    }
                    "-D" => t.socks.push(parse_socks(v)?),
                    _ => more.jump = Some(parse_jump(v)?),
                }
                i += 1;
            }
            "-p" | "-l" | "-i" | "-o" | "-c" | "--known-hosts" | "--cert"
            | "--kex" | "--host-key-alias" | "--window" | "--slow"
            | "--panic-after" => {
                let v = value(i)?;
                let number = |what: &str| -> Result<u64, String> {
                    v.parse()
                        .map_err(|_| format!("{} {v}: not {what}", args[i]))
                };
                match args[i].as_str() {
                    "-p" => login.port = number("a port")? as u16,
                    "-l" => user = Some(v.clone()),
                    "-i" => login.identity = v.clone(),
                    // OpenSSH options: chapter 15 reads five (rekey.rs);
                    // git sends SendEnv=GIT_PROTOCOL, and git works
                    // without it.
                    "-o" => {
                        login.long.option(v)?;
                    }
                    "-c" => login.long.cipher(v)?,
                    "--known-hosts" => login.known_hosts = v.clone(),
                    "--cert" => login.cert = Some(v.clone()),
                    "--kex" => login.kex = Some(v.clone()),
                    "--host-key-alias" => {
                        login.host_key_alias = Some(v.clone())
                    }
                    "--window" => opts.window = number("a byte count")? as u32,
                    "--panic-after" => {
                        let ms = number("milliseconds")?;
                        tty.panic_after = Some(Duration::from_millis(ms));
                    }
                    _ => {
                        opts.slow =
                            Duration::from_millis(number("milliseconds")?)
                    }
                }
                i += 1;
            }
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
        i += 1;
    }
    let target = args.get(i).ok_or(format!("no host\n{USAGE}"))?;
    let (u, host) = match target.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_string()), h),
        None => (None, target.as_str()),
    };
    login.host = host.to_string();
    if let Some(u) = user.or(u) {
        login.user = u;
    }
    let rest = &args[i + 1..];
    if login.identity.is_empty() || login.known_hosts.is_empty() {
        return Err(format!(
            "-i KEYFILE and --known-hosts FILE are needed\n{USAGE}"
        ));
    }
    let forwards = t.local.len() + t.remote.len() + t.socks.len();
    if no_command {
        if !rest.is_empty() || forwards == 0 {
            return Err("-N needs -L, -R or -D, and no command".into());
        }
        more.tunnel = Some(t);
        return Ok((login, opts, None, more));
    }
    if forwards > 0 {
        return Err("conch forwards ports only with -N (no command)".into());
    }
    // Like ssh: no command means the shell, with a terminal; -t asks
    // for a terminal for a command too.
    if rest.is_empty() || want_tty {
        if parallel {
            return Err("--parallel runs commands without a terminal".into());
        }
        tty.command = (!rest.is_empty()).then(|| rest.join(" "));
        return Ok((login, opts, Some(tty), more));
    }
    if parallel {
        // one command per argument, one channel each
        opts.commands = rest.to_vec();
        opts.collect = true;
        opts.stdin = false;
    } else {
        // like ssh: the words joined by spaces, run by the box's shell
        opts.commands = vec![rest.join(" ")];
    }
    Ok((login, opts, None, more))
}

/// Chapter 8: `conch drive`: plays the person at the keyboard.
fn drive(args: &[String]) -> ExitCode {
    let fail = |e: String| {
        eprintln!("conch: error: {e}");
        ExitCode::from(255)
    };
    match drive_options(args).and_then(|o| conch::drive::run(&o)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => fail(e),
    }
}

/// Used by `conch drive` only: the process that leads the pty.
fn drive_leader(args: &[String]) -> Result<(), String> {
    let (stderr, rest) = match args {
        [flag, file, rest @ ..] if flag == "--stderr" => {
            (Some(file.as_str()), rest)
        }
        _ => (None, args),
    };
    let program = rest.strip_prefix(&["--".to_string()]).unwrap_or(rest);
    conch::drive::leader(stderr, program)
}

fn drive_options(args: &[String]) -> Result<conch::drive::Options, String> {
    let mut o = conch::drive::Options {
        size: conch::pty::WinSize::chars(80, 24),
        term: "xterm-256color".into(),
        script: String::new(),
        stderr: None,
        record: None,
        masks: Vec::new(),
        program: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        let v = args
            .get(i + 1)
            .ok_or(format!("{} needs a value\n{USAGE}", args[i]))?;
        match args[i].as_str() {
            "--size" => o.size = conch::drive::size(v)?,
            "--term" => o.term = v.clone(),
            "--keys" => {
                o.script = std::fs::read_to_string(v)
                    .map_err(|e| format!("{v}: {e}"))?
            }
            "--stderr" => o.stderr = Some(v.clone()),
            "--record" => o.record = Some(v.clone()),
            "--mask" => {
                let (from, to) = v.split_once('=').ok_or("--mask TEXT=WITH")?;
                if !from.is_empty() {
                    o.masks.push((from.into(), to.into()));
                }
            }
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
        i += 2;
    }
    o.program = args.get(i + 1..).unwrap_or(&[]).to_vec();
    if o.program.is_empty() || o.script.is_empty() {
        return Err(format!(
            "--keys SCRIPT and -- PROGRAM are needed\n{USAGE}"
        ));
    }
    Ok(o)
}

/// Chapter 9: `conch keygen -f FILE`: 32 bytes from the operating
/// system, written as ssh-keygen writes a key (FILE and FILE.pub).
/// `--weak-pid PID` is Dhruv's way: the seed made from a process id.
fn keygen(args: &[String]) -> Result<(), String> {
    let (mut file, mut comment, mut pid) =
        (None, "conch-server".to_string(), None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value =
            || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "-f" => file = Some(value()?),
            "-C" => comment = value()?,
            "--weak-pid" => {
                let v = value()?;
                let n: u32 = v
                    .parse()
                    .map_err(|_| format!("--weak-pid {v}: not a number"))?;
                if n == 0 || n > conch::keygen::PIDS {
                    return Err(format!(
                        "--weak-pid: a process id from 1 to {}",
                        conch::keygen::PIDS
                    ));
                }
                pid = Some(n);
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    let file = file.ok_or(format!("-f FILE is needed\n{USAGE}"))?;
    let (seed, source) = match pid {
        None => (
            conch::keygen::os_seed()
                .map_err(|e| format!("/dev/urandom: {e}"))?,
            "32 bytes from the operating system (/dev/urandom)".to_string(),
        ),
        Some(n) => (
            conch::keygen::weak_seed(n),
            format!(
                "Dhruv's way: 32 bytes from a generator started at process id {n}"
            ),
        ),
    };
    let key = conch::keygen::write(&file, &seed, &comment)?;
    let size = |p: &str| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    println!("seed: {source}");
    println!(
        "private key: {file} ({} bytes, only you can read it)",
        size(&file)
    );
    println!(
        "public key:  {file}.pub ({} bytes)",
        size(&format!("{file}.pub"))
    );
    println!("The key fingerprint is {}", key.fingerprint());
    Ok(())
}

/// Chapter 9: Nikhil's search: every key Dhruv's generator can make,
/// from process id 1 to 32,767, against one public key.
fn keysearch(args: &[String]) -> Result<(), String> {
    let (path, save) = match args {
        [p] => (p, None),
        [p, flag, f] if flag == "--save" => (p, Some(f)),
        _ => return Err(USAGE.to_string()),
    };
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (keys, notes) = conch::authorized::parse(&text);
    let target = keys
        .first()
        .ok_or(format!("{path}: no ssh-ed25519 key ({})", notes.join("; ")))?
        .key;
    println!("looking for {}", target.fingerprint());
    let f = conch::keygen::search(&target, conch::keygen::PIDS);
    let ms = f.took.as_millis();
    match f.pid {
        Some(pid) => {
            println!(
                "found it: process id {pid}, after {} keys, in {ms} ms",
                f.tried
            );
            let seed = conch::keygen::weak_seed(pid);
            println!(
                "its private key's seed: {}...",
                conch::wire::hex(&seed[..8])
            );
            if let Some(f) = save {
                conch::keygen::write(f, &seed, "found by Nikhil")?;
                println!("the private key, rebuilt: {f} (and {f}.pub)");
            }
        }
        None => println!(
            "not found in {} keys ({ms} ms): not made Dhruv's way",
            f.tried
        ),
    }
    println!(
        "keys tried per second: {}",
        (f.tried as u128 * 1000) / ms.max(1)
    );
    Ok(())
}

/// Chapter 9: `conch server`, the Sanwer box played by conch.
fn server(args: &[String]) -> Result<(), String> {
    let mut opts = conch::server::Options {
        port: 2223,
        host_key: String::new(),
        authorized_keys: String::new(),
        log: false,
        k_as: None,
        kex: None,
        strict: true,
        login_grace: 120,
        calls: None,
        sftp: None,
        sftp_log: None,
        agent_dir: None,
        host_cert: None,
        trusted_user_ca: None,
        principals: None,
        revoked_keys: None,
        long: Default::default(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value =
            || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--log" => opts.log = true,
            "--k-as-string" => opts.k_as = Some(conch::kex::KAs::String),
            "--k-as-mpint" => opts.k_as = Some(conch::kex::KAs::Mpint),
            "--kex" => opts.kex = Some(value()?),
            "--no-strict" => opts.strict = false,
            "--login-grace" => {
                let v = value()?;
                opts.login_grace = v
                    .parse()
                    .map_err(|_| format!("--login-grace {v}: not seconds"))?
            }
            "--host-key" => opts.host_key = value()?,
            "--authorized-keys" => opts.authorized_keys = value()?,
            "--sftp" => opts.sftp = Some(absolute(&value()?)?),
            "--sftp-log" => opts.sftp_log = Some(absolute(&value()?)?),
            "--agent-dir" => opts.agent_dir = Some(absolute(&value()?)?),
            "--host-cert" => opts.host_cert = Some(value()?),
            "--trusted-user-ca" => opts.trusted_user_ca = Some(value()?),
            "--principals" => opts.principals = Some(value()?),
            "--revoked-keys" => opts.revoked_keys = Some(value()?),
            // Chapter 15: sshd's own words, as `sshd -o` takes them.
            "-o" => {
                let v = value()?;
                if !opts.long.option(&v)? {
                    return Err(format!(
                        "-o {v}: conch-server knows Ciphers, \
                        RekeyLimit, ClientAliveInterval, ClientAliveCountMax"
                    ));
                }
            }
            "--log-rekey" => opts.long.log = true,
            "--port" | "-p" => {
                let v = value()?;
                opts.port =
                    v.parse().map_err(|_| format!("{a} {v}: not a port"))?;
            }
            "--calls" => {
                let v = value()?;
                opts.calls = Some(
                    v.parse().map_err(|_| "--calls: a count".to_string())?,
                );
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    if opts.host_key.is_empty() || opts.authorized_keys.is_empty() {
        return Err(format!(
            "--host-key and --authorized-keys are needed\n{USAGE}"
        ));
    }
    conch::server::run(opts)
}

/// A path made absolute: conch sftp-server runs in the served folder.
fn absolute(p: &str) -> Result<String, String> {
    std::path::absolute(p)
        .map(|a| a.to_string_lossy().into_owned())
        .map_err(|e| format!("{p}: {e}"))
}

/// Chapter 11: `conch sftp`, files over the "sftp" subsystem.
fn sftp(args: &[String]) -> Result<(), String> {
    let mut login = conch::connect::Options {
        host: String::new(),
        port: 22,
        user: std::env::var("USER").unwrap_or_default(),
        identity: String::new(),
        known_hosts: String::new(),
        host_key_alias: None,
        cert: None,
        kex: None,
        strict: conch::strict::Offer::Ask,
        log: false,
        watcher: "Nikhil",
        long: Default::default(),
    };
    let mut opts = conch::sftp_client::Options {
        requests: 64,
        chunk: 32768,
        trace: false,
        stop_after: None,
        resume: false,
    };
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        let flag = args[i].as_str();
        match flag {
            "--log" => login.log = true,
            "--log-rekey" => login.long.log = true,
            "--no-strict" => login.strict = conch::strict::Offer::No,
            "--trace" => opts.trace = true,
            "--resume" => opts.resume = true,
            _ => {
                let v =
                    args.get(i + 1).ok_or(format!("{flag} needs a value"))?;
                let number = || -> Result<u64, String> {
                    v.parse().map_err(|_| format!("{flag} {v}: not a number"))
                };
                match flag {
                    "-p" => login.port = number()? as u16,
                    "-l" => login.user = v.clone(),
                    "-i" => login.identity = v.clone(),
                    "-o" => {
                        login.long.option(v)?;
                    }
                    "-c" => login.long.cipher(v)?,
                    "--known-hosts" => login.known_hosts = v.clone(),
                    "--cert" => login.cert = Some(v.clone()),
                    "--host-key-alias" => {
                        login.host_key_alias = Some(v.clone())
                    }
                    "--requests" => opts.requests = number()?.max(1) as usize,
                    "--chunk" => {
                        let n = number()?;
                        if n == 0 || n > conch::sftp_server::MAX_READ as u64 {
                            return Err(format!(
                                "--chunk: 1 to {} bytes",
                                conch::sftp_server::MAX_READ
                            ));
                        }
                        opts.chunk = n as u32;
                    }
                    "--stop-after" => opts.stop_after = Some(number()?),
                    _ => return Err(format!("unknown flag {flag}\n{USAGE}")),
                }
                i += 1;
            }
        }
        i += 1;
    }
    let target = args.get(i).ok_or(format!("no host\n{USAGE}"))?;
    match target.rsplit_once('@') {
        Some((u, h)) => {
            login.user = u.to_string();
            login.host = h.to_string();
        }
        None => login.host = target.clone(),
    }
    if login.identity.is_empty() || login.known_hosts.is_empty() {
        return Err(format!(
            "-i KEYFILE and --known-hosts FILE are needed\n{USAGE}"
        ));
    }
    use conch::sftp_client::Command;
    let rest: Vec<&str> = args[i + 1..].iter().map(String::as_str).collect();
    let cmd = match rest.as_slice() {
        ["ls", d] => Command::Ls(d.to_string()),
        ["ls"] => Command::Ls(".".to_string()),
        ["stat", p] => Command::Stat(p.to_string()),
        ["realpath", p] => Command::Realpath(p.to_string()),
        ["get", r, l] => Command::Get(r.to_string(), l.to_string()),
        ["put", l, r] => Command::Put(l.to_string(), r.to_string()),
        _ => return Err(format!("which command?\n{USAGE}")),
    };
    let conn = conch::connect::login(&login)?;
    conch::sftp_client::run(conn, &cmd, &opts)
}

/// Chapter 11: `conch sftp-server`, the box's side, on standard input
/// and output (conch-server starts it for the "sftp" subsystem).
fn sftp_server(args: &[String]) -> Result<(), String> {
    let mut opts = conch::sftp_server::Options {
        root: String::new(),
        log: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value =
            || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--root" => opts.root = value()?,
            "--log" => opts.log = Some(value()?),
            _ => return Err(USAGE.to_string()),
        }
    }
    if opts.root.is_empty() {
        return Err(format!("--root is needed\n{USAGE}"));
    }
    conch::sftp_server::run(opts)
}

/// Chapter 11: `conch lag`, distance played by a relay that holds every
/// byte for a fixed time.
fn lag(args: &[String]) -> Result<(), String> {
    let n = |i: usize| -> Result<u64, String> {
        args.get(i)
            .and_then(|s| s.parse().ok())
            .ok_or(USAGE.to_string())
    };
    let f = Flags::parse(&args[args.len().min(3)..])?;
    f.only(&["--calls"])?;
    conch::lag::run(n(0)? as u16, n(1)? as u16, n(2)?, f.calls()?)
}

/// Chapter 12: `conch agent`, a keyring on a Unix socket.
fn agent(args: &[String]) -> Result<(), String> {
    let mut opts = conch::agent::Options {
        socket: String::new(),
        log: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => opts.log = true,
            "-a" => {
                opts.socket = it.next().cloned().ok_or("-a needs a path")?;
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    if opts.socket.is_empty() {
        return Err(format!("-a SOCKET is needed\n{USAGE}"));
    }
    conch::agent::serve(opts)
}

/// Chapter 13: `conch cert sign | show | check`.
fn cert(args: &[String]) -> Result<(), String> {
    use conch::cert::{self, Cert};
    let (what, args) = args.split_first().ok_or(USAGE.to_string())?;
    let mut f = std::collections::HashMap::new();
    let (mut options, mut file, mut host) = (Vec::new(), None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" => host = true,
            "-O" => options.push(it.next().ok_or("-O needs a value")?.clone()),
            "--ca" | "-I" | "-n" | "-V" | "-z" | "--name" | "--from" => {
                let v = it.next().ok_or(format!("{a} needs a value"))?;
                f.insert(a.as_str(), v.clone());
            }
            _ if a.starts_with('-') && a.len() > 1 => {
                return Err(format!("unknown flag {a}\n{USAGE}"));
            }
            _ => file = Some(a.clone()),
        }
    }
    let file = file.ok_or(format!("no FILE\n{USAGE}"))?;
    match what.as_str() {
        "sign" => {
            let ca =
                conch::keyfile::load(f.get("--ca").ok_or("--ca CAKEY")?)?.1;
            let text = std::fs::read_to_string(&file)
                .map_err(|e| format!("{file}: {e}"))?;
            let key = conch::authorized::parse(&text)
                .0
                .first()
                .map(|e| e.key)
                .ok_or(format!("{file}: no ssh-ed25519 key in it"))?;
            let mut rng =
                conch::random::Random::from_env().map_err(|e| e.to_string())?;
            let nonce = rng.bytes(32).map_err(|e| e.to_string())?;
            let role = if host { cert::HOST } else { cert::USER };
            let id = f.get("-I").ok_or("-I KEY_ID is needed")?;
            let mut c = Cert::new(key, role, id, nonce);
            if let Some(n) = f.get("-n") {
                c.principals = n.split(',').map(str::to_string).collect();
            }
            if let Some(z) = f.get("-z") {
                c.serial =
                    z.parse().map_err(|_| format!("-z {z}: a number"))?;
            }
            let now = cert::now()?;
            (c.valid_after, c.valid_before) = cert::validity(
                f.get("-V").map_or("always:forever", |v| v),
                now,
            )?;
            if !host {
                c.extensions = cert::USER_EXTENSIONS
                    .iter()
                    .map(|e| (e.to_string(), Vec::new()))
                    .collect();
            }
            for o in &options {
                match o.split_once('=') {
                    _ if o == "clear" => c.extensions.clear(),
                    Some((n @ ("force-command" | "source-address"), v)) => {
                        c.critical.push((n.into(), cert::wrap_string(v)))
                    }
                    None => c.extensions.push((o.clone(), Vec::new())),
                    Some(_) => return Err(format!("-O {o}: not known")),
                }
            }
            let c = c.sign(&ca.key);
            let out = match file.strip_suffix(".pub") {
                Some(stem) => format!("{stem}-cert.pub"),
                None => format!("{file}-cert.pub"),
            };
            let comment = text.split_whitespace().nth(2).unwrap_or("");
            std::fs::write(&out, cert::file_line(&c, comment))
                .map_err(|e| format!("{out}: {e}"))?;
            let names = if c.principals.is_empty() {
                "no principals".to_string()
            } else {
                format!("for {}", c.principals.join(","))
            };
            println!(
                "Signed {} key {out}: id \"{}\" serial {} {names} valid {}",
                cert::role_name(c.role),
                c.key_id,
                c.serial,
                cert::validity_text(c.valid_after, c.valid_before)
            );
            Ok(())
        }
        "show" => {
            let (c, _) = cert::read_file(&file)?;
            print!("{}", cert::show(&file, &c));
            Ok(())
        }
        "check" => {
            let (c, _) = cert::read_file(&file)?;
            let ca_file = f.get("--ca").ok_or("--ca CA.pub is needed")?;
            let text = std::fs::read_to_string(ca_file)
                .map_err(|e| format!("{ca_file}: {e}"))?;
            let cas: Vec<_> = conch::authorized::parse(&text)
                .0
                .iter()
                .map(|e| e.key)
                .collect();
            let role = if host { cert::HOST } else { cert::USER };
            let name = f.get("--name").ok_or("--name NAME is needed")?.clone();
            let from = match f.get("--from") {
                Some(a) => Some(a.parse().map_err(|_| format!("--from {a}"))?),
                None => None,
            };
            let now = cert::now()?;
            let policy = cert::Policy {
                role,
                cas: &cas,
                names: std::slice::from_ref(&name),
                now,
                from,
                obeys: &["source-address"],
            };
            println!("{file}: ID \"{}\" serial {}", c.key_id, c.serial);
            println!("  now {}", cert::when(now));
            match c.check(&policy) {
                Ok(p) => {
                    println!(
                        "  good: a {} certificate for {p}, signed by CA {}",
                        cert::role_name(c.role),
                        c.ca.fingerprint()
                    );
                    Ok(())
                }
                Err(why) => Err(format!("refused: {why}")),
            }
        }
        _ => Err(USAGE.to_string()),
    }
}

/// Chapter 15: `conch fuzz`: N changed packets and messages for every
/// parser that reads the other end's bytes; crashes counted.
fn fuzz(args: &[String]) -> Result<(), String> {
    let dhruv = args.iter().any(|a| a == "--dhruv");
    let args: Vec<String> =
        args.iter().filter(|a| *a != "--dhruv").cloned().collect();
    let f = Flags::parse(&args)?;
    f.only(&["--cases", "--seed"])?;
    let num = |name: &str, default: u64| -> Result<u64, String> {
        match f.get(name) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("{name} {v}: a number")),
        }
    };
    let (n, seed) = (num("--cases", 200_000)?, num("--seed", 20261214)?);
    let start = std::time::Instant::now();
    let targets = if dhruv {
        vec![conch::fuzz::dhruv()]
    } else {
        conch::fuzz::targets()
    };
    let r = conch::fuzz::run_on(&targets, n, seed);
    println!("conch fuzz: {n} cases from seed {seed}");
    for (name, count) in &r.cases {
        println!("  {count:>7}  {name}");
    }
    let total: u64 = r.crashes.values().map(|c| c.count).sum();
    println!(
        "crashes: {total} in {} place(s), {:.1} s",
        r.crashes.len(),
        start.elapsed().as_secs_f64()
    );
    for (at, c) in &r.crashes {
        println!("  {:>7}  {at}", c.count);
        println!("           first: {}", c.first);
        let cut = &c.input[..c.input.len().min(16)];
        let more = if c.input.len() > 16 { " ..." } else { "" };
        println!(
            "           input: {} bytes: {}{more}",
            c.input.len(),
            conch::wire::hex(cut)
        );
    }
    if total > 0 {
        return Err(format!("{total} crashes"));
    }
    Ok(())
}

/// Chapter 15: `conch speed`: seal and open N MiB of 32 KiB channel
/// packets in memory with each cipher, one direction, no network.
fn speed(args: &[String]) -> Result<(), String> {
    use conch::transport::{AES256_GCM, CHACHA, Direction, Seal};
    let f = Flags::parse(args)?;
    f.only(&["--mib"])?;
    let mib: usize = match f.get("--mib") {
        None => 64,
        Some(v) => v.parse().map_err(|_| format!("--mib {v}: a number"))?,
    };
    let payload = conch::channel::data(0, &vec![b'7'; 32768]);
    let packets = mib * 32;
    println!(
        "conch speed: {packets} packets of {} bytes of payload ({mib} MiB), \
         --release, one thread",
        payload.len()
    );
    for name in [CHACHA, AES256_GCM] {
        let seal = || Seal::new(name, &[1; 64], &[2; 64]);
        let (mut a, mut b) = (Direction::new(3), Direction::new(3));
        a.start(seal()?);
        b.start(seal()?);
        let mut rng = conch::random::Random::seeded(1);
        let mut wire = Vec::with_capacity(payload.len() + 64);
        let t = std::time::Instant::now();
        let mut bytes = 0;
        for _ in 0..packets {
            wire.clear();
            let s = a
                .send(&mut wire, &payload, &mut rng)
                .map_err(|e| e.to_string())?;
            bytes += s.wire.len();
            let r = b.read(&mut &wire[..]).map_err(|e| e.to_string())?;
            assert_eq!(r.packet.payload.len(), payload.len());
        }
        let secs = t.elapsed().as_secs_f64();
        println!(
            "  {name:<30} {bytes} bytes sealed and opened in {:.3} s: \
             {:.1} MiB/s",
            secs,
            mib as f64 / secs
        );
    }
    Ok(())
}
