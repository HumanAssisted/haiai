//! Lookups of agent records in DNS, through the resolver that the user chooses.
//!
//! A lookup that fails is an error. No other resolver is asked instead, because
//! that would tell a third party which names this machine looks up.

use std::error::Error as _;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;
use jacs::crypt::hash::{hash_bytes, hash_public_key};
use jacs::dns::bootstrap::{
    build_dns_record, emit_plain_bind, parse_agent_txt, pubkey_digest_b64, record_owner,
    validate_agent_domain, DigestEncoding,
};
use serde_json::Value;
use url::{Host, Url};

use crate::client::{same_origin_redirect_policy, DEFAULT_DNS_RESOLVER, DEFAULT_TIMEOUT_SECS};
use crate::error::{HaiError, Result};
use crate::key_format::extract_public_key_bytes;

/// Environment variable with the resolver for every DNS check: `system`, or the
/// `https://` URL of a DNS-over-HTTPS server. Blank counts as unset.
pub const DNS_RESOLVER_ENV: &str = "HAI_DNS_RESOLVER";

/// Time limit for each registry or DNS request.
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(DEFAULT_TIMEOUT_SECS);

/// Most bytes of a DNS answer. DNS itself allows 64 KiB for all records of a
/// name, and JSON makes the text longer.
const MAX_ANSWER_BYTES: usize = 256 * 1024;

const MAX_REDIRECTS: usize = 2;

/// The type of a TXT record (RFC 1035, section 3.2.2).
const TXT: u64 = 16;

/// Who answers the DNS lookups of agent records.
///
/// Parse it from `system` or from the URL of a server that answers DNS queries
/// in JSON, such as [`DEFAULT_DNS_RESOLVER`].
#[derive(Clone, PartialEq, Eq)]
pub struct DnsResolver(Kind);

#[derive(Clone, PartialEq, Eq)]
enum Kind {
    System,
    Https(Url),
}

impl DnsResolver {
    /// The resolver that this machine is configured with. It also knows the
    /// private names of its network.
    pub const fn system() -> Self {
        Self(Kind::System)
    }

    /// The public DNS-over-HTTPS server at [`DEFAULT_DNS_RESOLVER`].
    pub fn public_https() -> Self {
        DEFAULT_DNS_RESOLVER
            .parse()
            .expect("the default resolver is an https URL")
    }

    /// The resolver that [`DNS_RESOLVER_ENV`] names. An unusable value is an
    /// error, so that a typing mistake cannot send lookups somewhere else.
    pub fn from_env() -> Result<Option<Self>> {
        let Some(value) = std::env::var_os(DNS_RESOLVER_ENV) else {
            return Ok(None);
        };
        let value = value.to_string_lossy();
        if value.trim().is_empty() {
            return Ok(None);
        }
        value.parse().map(Some)
    }

    /// The TXT records at `_v1.agent.jacs.{domain}`.
    pub(crate) async fn agent_records(&self, domain: &str) -> Result<TxtAnswer> {
        let name = record_owner(&domain_name(domain)?);
        let lookup = async {
            match &self.0 {
                Kind::System => system_lookup(&name).await,
                Kind::Https(url) => https_lookup(url, &name).await,
            }
        };
        tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
            .await
            .unwrap_or_else(|_| {
                let limit = LOOKUP_TIMEOUT.as_secs();
                Err(lookup_failed(format!("no answer within {limit} seconds")))
            })
    }
}

impl FromStr for DnsResolver {
    type Err = HaiError;

    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim();
        if value.eq_ignore_ascii_case("system") {
            return Ok(Self::system());
        }
        let url = Url::parse(value).ok().filter(|url| {
            if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
                return false;
            }
            match url.scheme() {
                "https" => url.has_host(),
                // Nothing leaves the machine.
                "http" => match url.host() {
                    Some(Host::Domain(name)) => name == "localhost",
                    Some(Host::Ipv4(address)) => address.is_loopback(),
                    Some(Host::Ipv6(address)) => address.is_loopback(),
                    None => false,
                },
                _ => false,
            }
        });
        match url {
            Some(url) => Ok(Self(Kind::Https(url))),
            None => Err(HaiError::Validation {
                field: "dns_resolver".into(),
                message: format!(
                    "the DNS resolver ({DNS_RESOLVER_ENV} or the option of this client) must be \
                     `system` or the https:// URL of a DNS-over-HTTPS server"
                ),
            }),
        }
    }
}

/// Without the path of a server, which can hold an account id.
impl fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Kind::System => f.write_str("DnsResolver(system)"),
            Kind::Https(url) => write!(f, "DnsResolver({})", url.origin().ascii_serialization()),
        }
    }
}

/// The TXT records at a name.
#[derive(Debug)]
pub(crate) struct TxtAnswer {
    pub(crate) records: Vec<String>,
    /// Whether the resolver validated the answer with DNSSEC. `None` if it does
    /// not say so in a way that can be trusted.
    pub(crate) dnssec: Option<bool>,
}

/// The DNS record of an agent for a domain as one zone-file line, from the
/// agent's document.
///
/// The record holds a digest of the raw public key, and an agent document has no
/// key. So the PEM key must be added to it as `jacsPublicKey`. It must be the key
/// that the signature of the document names, if there is a signature.
pub fn record_for_document(agent_json: &str, domain: &str, ttl: u32) -> Result<String> {
    let refuse = |message: &str| HaiError::Validation {
        field: "agent document".into(),
        message: message.into(),
    };
    let document: Value = serde_json::from_str(agent_json)?;
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let agent_id = match text(&document["jacsId"]) {
        id if id.is_empty() => text(&document["agentId"]),
        id => id,
    };
    let key = text(&document["jacsPublicKey"]);
    if key.is_empty() {
        return Err(refuse(
            "the PEM key of the agent is missing (jacsPublicKey)",
        ));
    }
    let key = extract_public_key_bytes(&key)?;
    if let Some(signature) = document.get("jacsSignature").filter(|v| !v.is_null()) {
        let signed_with = signature
            .get("publicKeyHash")
            .and_then(Value::as_str)
            .filter(|hash| !hash.is_empty())
            .ok_or_else(|| refuse("jacsSignature.publicKeyHash is missing or not a string"))?;
        let is_v2 = signature
            .get("signatureContentVersion")
            .and_then(Value::as_str)
            == Some("jacs-signature-v2");
        // Match JACS key_resolution.rs: legacy normalized hash is always accepted;
        // raw-key SHA-256 is accepted only on v2 envelopes (exact match).
        let matches_legacy = signed_with == hash_public_key(&key);
        let matches_v2_raw = is_v2 && signed_with == hash_bytes(&key);
        if !matches_legacy && !matches_v2_raw {
            return Err(refuse(
                "jacsPublicKey is not the key that signed the document",
            ));
        }
    }

    let domain = domain_name(domain)?;
    let digest = pubkey_digest_b64(&key);
    let record = build_dns_record(&domain, ttl, &agent_id, &digest, DigestEncoding::Base64);
    let readable = parse_agent_txt(&record.txt).is_ok_and(|read| read.jacs_agent_id == agent_id);
    if !readable || agent_id.contains(['"', '\\']) {
        return Err(refuse("jacsId is missing or is not an agent ID"));
    }
    Ok(emit_plain_bind(&record))
}

/// The bare name that DNS records and URLs use. JACS checks it.
pub(crate) fn domain_name(domain: &str) -> Result<String> {
    // DNS holds international names in their ASCII form.
    let ascii = match domain.is_ascii() {
        true => domain.to_string(),
        false => Host::parse(domain).map_or_else(|_| domain.to_string(), |host| host.to_string()),
    };
    validate_agent_domain(&ascii).map_err(|error| HaiError::Validation {
        field: "domain".into(),
        message: error.to_string(),
    })?;
    let name = ascii.trim_end_matches('.').to_ascii_lowercase();
    // A URL with a host such as `2130706433` or `0x7f.1` leads to an address.
    if let Ok(Host::Ipv4(_) | Host::Ipv6(_)) = Host::parse(&name) {
        return Err(HaiError::Validation {
            field: "domain".into(),
            message: format!("{name} is an IP address, not a DNS name"),
        });
    }
    Ok(name)
}

fn lookup_failed(reason: impl fmt::Display) -> HaiError {
    HaiError::Provider(format!("DNS lookup failed: {reason}"))
}

/// The innermost cause says more than "error sending request", and it does not
/// repeat the URL.
pub(crate) fn cause_of(error: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    if error.source().is_none() {
        return "the request failed".into();
    }
    cause.to_string()
}

async fn system_lookup(name: &str) -> Result<TxtAnswer> {
    let failed = |reason: String| {
        lookup_failed(format!(
            "{reason}. The resolver of this machine was asked; {DNS_RESOLVER_ENV} can name a \
             DNS-over-HTTPS server instead"
        ))
    };
    let (config, options) =
        hickory_resolver::system_conf::read_system_conf().map_err(|e| failed(e.to_string()))?;
    lookup_with(config, options, name)
        .await
        .map_err(|e| failed(e.to_string()))
}

async fn lookup_with(
    config: ResolverConfig,
    options: ResolverOpts,
    name: &str,
) -> std::result::Result<TxtAnswer, hickory_resolver::net::NetError> {
    let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()?;
    let records = match resolver.txt_lookup(name).await {
        Ok(answer) => answer
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                // One value in pieces of up to 255 bytes. JACS records are text.
                RData::TXT(txt) => String::from_utf8(txt.txt_data.concat()).ok(),
                _ => None,
            })
            .collect(),
        Err(error) if error.is_no_records_found() => Vec::new(),
        Err(error) => return Err(error),
    };
    // The answer of a resolver that is asked without encryption proves nothing.
    Ok(TxtAnswer {
        records,
        dnssec: None,
    })
}

async fn https_lookup(resolver: &Url, name: &str) -> Result<TxtAnswer> {
    let mut builder =
        reqwest::Client::builder().redirect(same_origin_redirect_policy(MAX_REDIRECTS));
    if resolver.scheme() == "http" {
        // Loopback HTTP resolvers must never be routed through an external proxy.
        builder = builder.no_proxy();
    }
    let client = builder.build()?;
    let mut url = resolver.clone();
    url.query_pairs_mut()
        .append_pair("name", name)
        .append_pair("type", "TXT");
    let request = client.get(url).header("Accept", "application/dns-json");
    let transport = |error: reqwest::Error| lookup_failed(cause_of(&error));
    let mut response = request.send().await.map_err(transport)?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        return Err(HaiError::Provider(format!(
            "DNS lookup returned HTTP {status}"
        )));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ANSWER_BYTES {
            return Err(HaiError::Provider("DNS response is too large".into()));
        }
    }
    let body: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| HaiError::Provider(format!("Failed to parse DNS response: {e}")))?;

    // 0 is an answer, 3 means that the name does not exist. Anything else, such
    // as a failed DNSSEC check, says nothing about the record.
    match body["Status"].as_u64() {
        Some(0 | 3) => {}
        Some(status) => {
            return Err(HaiError::Provider(format!(
                "DNS lookup returned status {status}"
            )))
        }
        None => {
            return Err(HaiError::Provider(
                "DNS response has no status, so it is not an answer".into(),
            ))
        }
    }

    // An answer also lists the aliases that lead to the record.
    let answers = body["Answer"].as_array().into_iter().flatten();
    let records = answers
        .filter(|answer| answer["type"].as_u64() == Some(TXT))
        .filter_map(|answer| join_txt_pieces(answer["data"].as_str()?))
        .collect();
    Ok(TxtAnswer {
        records,
        dnssec: Some(body["AD"].as_bool().unwrap_or(false)),
    })
}

/// The value of a TXT record from its text form, or `None` if it is not text.
///
/// DNS holds a long value in pieces of up to 255 characters. Some resolvers
/// join them, others send `"first piece" "second piece"` as in a zone file,
/// where `\"` stands for a quote and `\DDD` for the byte with that number
/// (RFC 1035, section 5.1).
pub(crate) fn join_txt_pieces(data: &str) -> Option<String> {
    if !data.starts_with('"') {
        return Some(data.to_string());
    }
    let mut value = Vec::new();
    let mut in_piece = false;
    let mut rest = data.as_bytes();
    while let [byte, after @ ..] = rest {
        rest = after;
        match byte {
            b'"' => in_piece = !in_piece,
            _ if !in_piece => {}
            b'\\' => match rest {
                [a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', after @ ..] => {
                    let digits = [a, b, c].map(|digit| u32::from(digit - b'0'));
                    let number = digits[0] * 100 + digits[1] * 10 + digits[2];
                    value.push(u8::try_from(number).ok()?);
                    rest = after;
                }
                [escaped, after @ ..] => {
                    value.push(*escaped);
                    rest = after;
                }
                [] => {}
            },
            _ => value.push(*byte),
        }
    }
    String::from_utf8(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::config::NameServerConfig;
    use hickory_resolver::proto::op::{Message, OpCode, ResponseCode};
    use hickory_resolver::proto::rr::{rdata, Record};

    #[test]
    fn resolver_is_the_machine_or_an_encrypted_server() {
        for value in ["system", " System "] {
            assert_eq!(value.parse::<DnsResolver>().unwrap(), DnsResolver::system());
        }
        for url in [
            DEFAULT_DNS_RESOLVER,
            "https://dns.example.com/account?x=1",
            "http://127.0.0.1:8053/resolve",
            "http://[::1]:8053/resolve",
            "http://localhost:8053/resolve",
        ] {
            assert_ne!(url.parse::<DnsResolver>().unwrap(), DnsResolver::system());
        }
        for value in [
            "",
            "google",
            "8.8.8.8",
            "http://dns.google/resolve",
            "http://localhost.example.com/resolve",
            "file:///etc/hosts",
        ] {
            let error = value.parse::<DnsResolver>().unwrap_err().to_string();
            assert!(error.contains(DNS_RESOLVER_ENV), "{value}: {error}");
        }
        let resolver: DnsResolver = "https://dns.example.com/account".parse().unwrap();
        assert!(!format!("{resolver:?}").contains("account"));
    }

    #[test]
    fn environment_names_the_resolver() {
        let _guard = crate::test_support::env_lock();
        let before = std::env::var_os(DNS_RESOLVER_ENV);
        std::env::remove_var(DNS_RESOLVER_ENV);
        assert_eq!(DnsResolver::from_env().unwrap(), None);
        std::env::set_var(DNS_RESOLVER_ENV, " ");
        assert_eq!(DnsResolver::from_env().unwrap(), None);
        std::env::set_var(DNS_RESOLVER_ENV, "system");
        assert_eq!(
            DnsResolver::from_env().unwrap(),
            Some(DnsResolver::system())
        );
        std::env::set_var(DNS_RESOLVER_ENV, DEFAULT_DNS_RESOLVER);
        let public = Some(DnsResolver::public_https());
        assert_eq!(DnsResolver::from_env().unwrap(), public);
        // A typing mistake must not send the lookup somewhere else.
        std::env::set_var(DNS_RESOLVER_ENV, "sytem");
        assert!(DnsResolver::from_env().is_err());
        match before {
            Some(value) => std::env::set_var(DNS_RESOLVER_ENV, value),
            None => std::env::remove_var(DNS_RESOLVER_ENV),
        }
    }

    #[test]
    fn document_with_its_key_gives_the_shared_record() {
        let vectors = include_str!("../../../fixtures/dns_record_vectors.json");
        let vectors: Value = serde_json::from_str(vectors).unwrap();
        let domain = vectors["domain"].as_str().unwrap();
        let line = |document: &Value| record_for_document(&document.to_string(), domain, 3600);
        for list in ["valid", "valid_spki"] {
            for agent in vectors[list].as_array().unwrap() {
                let document = serde_json::json!({
                    "jacsId": agent["agent_id"],
                    "jacsPublicKey": agent["public_key_pem"],
                    "jacsSignature": {"publicKeyHash": agent["signature_public_key_hash"]},
                });
                let expected = agent["zone_line"].as_str().unwrap();
                assert_eq!(line(&document).unwrap(), expected);

                let mut other = document.clone();
                other["jacsId"] = Value::Null;
                other["agentId"] = agent["agent_id"].clone();
                assert_eq!(line(&other).unwrap(), expected);
                for (field, value) in [
                    ("jacsPublicKey", Value::Null),
                    ("jacsPublicKey", "no key".into()),
                    ("jacsSignature", serde_json::json!({"publicKeyHash": "00"})),
                    ("jacsId", Value::Null),
                    ("jacsId", "a; v=jacs".into()),
                    ("jacsId", "a\" \"b".into()),
                ] {
                    let mut wrong = document.clone();
                    wrong[field] = value.clone();
                    assert!(line(&wrong).is_err(), "{field}: {value}");
                }
            }
        }
    }

    #[test]
    fn domain_names_are_bare() {
        assert_eq!(
            domain_name("Agent.Example.com.").unwrap(),
            "agent.example.com"
        );
        assert_eq!(
            domain_name("m\u{fc}nchen.example").unwrap(),
            "xn--mnchen-3ya.example"
        );
        // Names of a private network are fine.
        assert_eq!(
            domain_name("agent.corp.internal").unwrap(),
            "agent.corp.internal"
        );
        for domain in [
            "",
            "https://example.com",
            "example.com/x",
            "a@b",
            "127.0.0.1",
            "2130706433",
            "0x7f.1",
            "a..b",
            "\u{ff11}27.0.0.1",
        ] {
            assert!(domain_name(domain).is_err(), "{domain}");
        }
    }

    #[test]
    fn txt_pieces_are_joined_and_unescaped() {
        for (data, value) in [
            ("v=jacs; a=b", Some("v=jacs; a=b")),
            (r"v=jacs\; a", Some(r"v=jacs\; a")),
            (r#""v=jacs; " "a=b""#, Some("v=jacs; a=b")),
            // Between pieces a backslash means nothing.
            (r#""a" \"b" "c""#, Some("abc")),
            (r#""a\"b\\c""#, Some(r#"a"b\c"#)),
            (r#""v\061jacs\059 \195\188""#, Some("v=jacs; \u{fc}")),
            (r#""a\1b""#, Some("a1b")),
            (r#""\999""#, None),
            (r#""\255""#, None),
            (r#""a\"#, Some("a")),
        ] {
            assert_eq!(join_txt_pieces(data).as_deref(), value, "{data}");
        }
    }

    /// A name server on this machine that sends `answers` with `code`.
    async fn name_server(
        code: ResponseCode,
        answers: Vec<RData>,
    ) -> (ResolverConfig, ResolverOpts) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            while let Ok((length, peer)) = socket.recv_from(&mut packet).await {
                let query = Message::from_vec(&packet[..length]).unwrap();
                let mut response = Message::response(query.metadata.id, OpCode::Query);
                response.metadata.response_code = code;
                response.add_queries(query.queries.clone());
                for data in &answers {
                    let name = query.queries[0].name().clone();
                    response.add_answer(Record::from_rdata(name, 60, data.clone()));
                }
                let bytes = response.to_vec().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        });
        let mut server = NameServerConfig::udp(address.ip());
        server.connections[0].port = address.port();
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_secs(5);
        options.attempts = 1;
        (
            ResolverConfig::from_parts(None, vec![], vec![server]),
            options,
        )
    }

    #[tokio::test]
    async fn name_server_of_the_machine_is_asked() {
        let txt = |pieces: &[&[u8]]| RData::TXT(rdata::TXT::from_bytes(pieces.to_vec()));
        let answers = vec![
            txt(&[b"v=jacs; ", b"a=b"]),
            txt(&[b"\xff"]),
            txt(&[b"other"]),
        ];
        let name = record_owner("agent.corp.internal");
        let (config, options) = name_server(ResponseCode::NoError, answers).await;
        let answer = lookup_with(config, options, &name).await.unwrap();
        assert_eq!(answer.records, ["v=jacs; a=b", "other"]);
        assert_eq!(answer.dnssec, None);

        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            let (config, options) = name_server(code, Vec::new()).await;
            let answer = lookup_with(config, options, &name).await.unwrap();
            assert!(answer.records.is_empty(), "{code}");
        }
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let (config, options) = name_server(code, Vec::new()).await;
            let answer = lookup_with(config, options, &name).await;
            assert!(
                answer.is_err(),
                "{code}: a failed lookup is not a missing record"
            );
        }
    }

    #[tokio::test]
    async fn only_txt_records_of_an_answer_count() {
        let server = httpmock::MockServer::start();
        server.mock(|when, then| {
            when.path("/resolve")
                .query_param("name", "_v1.agent.jacs.agent.example.com.")
                .query_param("account", "7")
                .query_param("type", "TXT");
            then.status(200)
                .json_body(serde_json::json!({"Status": 0, "AD": true, "Answer": [
                    {"type": 5, "data": "alias.example.com."},
                    {"type": 16, "data": "v=jacs"},
                    {"type": 46, "data": "txt 8 2 300"},
                    {"data": "no type"},
                ]}));
        });
        let resolver: DnsResolver = server.url("/resolve?account=7").parse().unwrap();
        let answer = resolver.agent_records("agent.example.com").await.unwrap();
        assert_eq!(answer.records, ["v=jacs"]);
        assert_eq!(answer.dnssec, Some(true));
    }

    #[tokio::test]
    async fn failed_lookup_does_not_go_elsewhere_and_hides_the_url() {
        let resolver: DnsResolver = "http://127.0.0.1:9/account".parse().unwrap();
        let error = resolver
            .agent_records("agent.example.com")
            .await
            .unwrap_err();
        let error = error.to_string();
        assert!(error.contains("DNS lookup failed"), "{error}");
        assert!(!error.contains("account"), "{error}");
    }

    #[test]
    fn resolver_rejects_userinfo_and_fragments() {
        for bad in [
            "https://user:pass@dns.example.com/resolve",
            "https://user@dns.example.com/resolve",
            "https://dns.example.com/resolve#frag",
            "http://user@127.0.0.1:8080/resolve",
            "http://127.0.0.1:8080/resolve#frag",
        ] {
            assert!(bad.parse::<DnsResolver>().is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn record_for_document_accepts_v2_raw_public_key_hash_and_rejects_missing_hash() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/dns_record_vectors.json"))
                .unwrap();
        let valid = &vectors["valid"][0];
        let pem = valid["public_key_pem"].as_str().unwrap();
        let raw = extract_public_key_bytes(pem).unwrap();

        let v2_doc = serde_json::json!({
            "jacsId": valid["agent_id"],
            "jacsPublicKey": pem,
            "jacsSignature": {
                "signatureContentVersion": "jacs-signature-v2",
                "publicKeyHash": hash_bytes(&raw),
            }
        });
        assert!(record_for_document(&v2_doc.to_string(), "agent.example.com", 3600).is_ok());

        // Without signatureContentVersion == "jacs-signature-v2", raw hash is rejected
        // (matching JACS key_resolution.rs).
        let v1_raw_hash_doc = serde_json::json!({
            "jacsId": valid["agent_id"],
            "jacsPublicKey": pem,
            "jacsSignature": {
                "publicKeyHash": hash_bytes(&raw),
            }
        });
        assert!(
            record_for_document(&v1_raw_hash_doc.to_string(), "agent.example.com", 3600).is_err()
        );

        let missing_hash_doc = serde_json::json!({
            "jacsId": valid["agent_id"],
            "jacsPublicKey": pem,
            "jacsSignature": {}
        });
        assert!(
            record_for_document(&missing_hash_doc.to_string(), "agent.example.com", 3600).is_err()
        );
    }
}
