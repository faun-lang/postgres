//! The PostgreSQL library's connections and transactions, against a server that does what
//! a test needs. The library's own expectations repeat a conversation with a real one.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

/// The statements that each connection was sent.
type Log = Arc<Mutex<Vec<Vec<String>>>>;

fn message(kind: u8, content: &[u8]) -> Vec<u8> {
    let size = u32::try_from(content.len() + 4).unwrap();
    [&[kind], &size.to_be_bytes()[..], content].concat()
}

fn read_content(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let mut content = vec![0; usize::try_from(u32::from_be_bytes(size)).unwrap() - 4];
    stream.read_exact(&mut content)?;
    Ok(content)
}

fn text_before_zero(bytes: &[u8]) -> String {
    let size = bytes.iter().position(|&byte| byte == 0).unwrap();
    String::from_utf8(bytes[..size].to_vec()).unwrap()
}

/// The values of a `Bind`, each with its size before it, as a `DataRow` has them.
fn bound_values(content: &[u8]) -> Vec<Vec<u8>> {
    // Two empty names, no formats and the number of values.
    let count = u16::from_be_bytes([content[4], content[5]]);
    let mut rest = &content[6..];
    let mut values = Vec::new();
    for _ in 0..count {
        let size = i32::from_be_bytes(rest[..4].try_into().unwrap());
        let (value, after) = rest.split_at(4 + usize::try_from(size).unwrap_or(0));
        values.push(value.to_vec());
        rest = after;
    }
    values
}

/// Has a thread converse with each client, and returns the port.
fn listen(
    respond: impl Fn(TcpStream, usize) -> std::io::Result<()> + Send + Sync + 'static,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let respond = Arc::new(respond);
    std::thread::spawn(move || {
        for (connection, stream) in listener.incoming().enumerate() {
            let respond = respond.clone();
            std::thread::spawn(move || {
                // A client that has left ends the connection.
                let _ = respond(stream.unwrap(), connection);
            });
        }
    });
    port
}

fn serve() -> (u16, Log) {
    let log = Log::default();
    let shared = log.clone();
    let port = listen(move |stream, connection| {
        {
            let mut log = shared.lock().unwrap();
            let size = log.len().max(connection + 1);
            log.resize(size, Vec::new());
        }
        converse(stream, connection, &shared)
    });
    (port, log)
}

fn file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("server")
        .join(name)
}

/// Serves as `serve` does, to clients that first ask to encrypt the connection.
fn serve_encrypted() -> u16 {
    let chain = CertificateDer::from_pem_file(file("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(file("server.key")).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![chain], key)
        .unwrap();
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    let config = Arc::new(config);
    listen(move |mut stream, _| {
        answer(&mut stream, b"S")?;
        let connection = ServerConnection::new(config.clone()).unwrap();
        let log = Log::new(Mutex::new(vec![Vec::new()]));
        converse(StreamOwned::new(connection, stream), 0, &log)
    })
}

/// Reads a client's request to encrypt, and answers.
fn answer(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    assert_eq!(read_content(stream)?, [4, 210, 22, 47]);
    stream.write_all(bytes)
}

/// Gives the answer, and is then silent until the client leaves.
fn serve_answer(bytes: &'static [u8]) -> u16 {
    listen(move |mut stream, _| {
        answer(&mut stream, bytes)?;
        std::io::copy(&mut stream, &mut std::io::sink()).map(|_| ())
    })
}

/// Reads up to where the client waits for a reply. Returns the statement that it runs, which
/// is empty for a sign of life, and its values.
fn read_statement(stream: &mut impl Read) -> std::io::Result<(String, Vec<Vec<u8>>)> {
    let mut statement = String::new();
    let mut values = Vec::new();
    loop {
        let mut kind = [0];
        stream.read_exact(&mut kind)?;
        let content = read_content(stream)?;
        match kind[0] {
            b'P' => statement = text_before_zero(&content[1..]),
            b'B' => values = bound_values(&content),
            b'Q' => return Ok((text_before_zero(&content), values)),
            b'S' => return Ok((statement, values)),
            b'D' | b'E' => {}
            _ => return Err(ErrorKind::ConnectionAborted.into()),
        }
    }
}

/// Asks for no password, and replies to each statement by what it is.
fn converse(mut stream: impl Read + Write, connection: usize, log: &Log) -> std::io::Result<()> {
    read_content(&mut stream)?;
    stream.write_all(&[message(b'R', &[0; 4]), message(b'Z', b"I")].concat())?;
    let mut status = b'I';
    loop {
        let (statement, values) = read_statement(&mut stream)?;
        if !statement.is_empty() {
            log.lock().unwrap()[connection].push(statement.clone());
        }
        if statement == "leave" {
            return Ok(());
        }
        if statement != "silence" {
            stream.write_all(&reply(&statement, &values, &mut status))?;
        }
        if statement == "last" {
            return Ok(());
        }
    }
}

fn reply(statement: &str, values: &[Vec<u8>], status: &mut u8) -> Vec<u8> {
    let done = |command: &str| message(b'C', format!("{command}\0").as_bytes());
    let result = match statement {
        "" => Vec::new(),
        "begin" => {
            *status = b'T';
            done("BEGIN")
        }
        "commit" if *status == b'T' => {
            *status = b'I';
            done("COMMIT")
        }
        "commit" | "rollback" => {
            *status = b'I';
            done("ROLLBACK")
        }
        "fail" => {
            *status = if *status == b'I' { b'I' } else { b'E' };
            message(b'E', b"C22012\0Mfailed\0\0")
        }
        "echo" => {
            let column = [&[0, 1], &b"value\0"[..], &[0; 18]].concat();
            let rows = values
                .iter()
                .flat_map(|value| message(b'D', &[&[0, 1], &value[..]].concat()));
            let mut result = message(b'T', &column);
            result.extend(rows);
            result.extend(done(&format!("SELECT {}", values.len())));
            result
        }
        _ => done("DONE"),
    };
    [result, message(b'Z', &[*status])].concat()
}

const EXPECTED: &str = "\
Ok([Row({value: \"é\"}), Row({value: null}), Row({value: \"-1\"})])
Ok(0)
Ok(190)
Ok(0)
True
Error(RolledBack)
Error(NestedTransaction)
Error(OpenTransaction)
Error(TimedOut)
Error(TimedOut)
Error(Disconnected(Truncated))
Error(Closed)
Ok(0)
Ok(0)
";

/// Every transaction is whole and on one connection.
const TRANSACTIONS: [&str; 7] = [
    "begin fail commit",
    "begin leave",
    "begin one commit",
    "begin rollback",
    "begin rollback",
    "begin three rollback",
    "begin two rollback",
];

/// The statements from each `begin` to what ends it.
fn transactions(log: &[Vec<String>]) -> Vec<String> {
    let mut found: Vec<_> = log
        .iter()
        .flat_map(|sent| sent.split_inclusive(|text| text == "commit" || text == "rollback"))
        .filter_map(|sent| {
            let begin = sent.iter().position(|text| text == "begin")?;
            Some(sent[begin..].join(" "))
        })
        .collect();
    found.sort();
    found
}

fn run(program: &str, arguments: &[String]) -> String {
    let ran = Command::new("faun")
        .args(["run", program, "--"])
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8(ran.stdout).unwrap()
}

#[test]
fn postgres_client_shares_and_replaces_connections() {
    let (port, log) = serve();
    assert_eq!(run("client.fn", &[port.to_string()]), EXPECTED);
    assert_eq!(transactions(&log.lock().unwrap()), TRANSACTIONS);
}

#[test]
fn postgres_client_sends_nothing_to_unproven_server() {
    let root = std::fs::read_to_string(file("root.pem")).unwrap();
    // One that does not encrypt, one that is silent, two whose messages are not encrypted,
    // and one that says something else.
    let others = [
        &b"N"[..],
        b"S",
        b"SR\0\0\0\x08\0\0\0\0",
        b"R\0\0\0\x08\0\0\0\0",
    ]
    .map(|bytes| serve_answer(bytes).to_string());
    let arguments = [vec![root, serve_encrypted().to_string()], others.to_vec()].concat();
    assert_eq!(
        run("encrypted.fn", &arguments),
        "\
Ok(Ok([100000])) Ok(20)
Error(EncryptionFailed(UntrustedCertificate(WrongName)))
Error(EncryptionFailed(UntrustedCertificate(UnknownIssuer)))
Error(EncryptionRefused)
Error(TimedOut)
Error(EncryptionFailed(UnexpectedMessage))
Error(Disconnected(Malformed))
"
    );
}
