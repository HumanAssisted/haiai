//! `haiai publish`: write the public identity of an agent for a domain, or
//! check what the domain serves. The work is done in [`haiai::publish`].

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::ValueEnum;
use haiai::publish::{CheckOptions, CheckReport, PartStatus, PublicIdentity, Publication};
use haiai::LocalJacsProvider;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DnsProvider {
    /// One line of a zone file
    Plain,
    Route53,
    Gcloud,
    Azure,
    Cloudflare,
}

impl DnsProvider {
    /// The name under which JACS keeps the command for this provider.
    fn key(self) -> &'static str {
        match self {
            Self::Plain => "bind",
            Self::Route53 => "route53",
            Self::Gcloud => "gcloud",
            Self::Azure => "azure",
            Self::Cloudflare => "cloudflare",
        }
    }
}

/// Write the files and print the DNS record. If a card is requested and cannot
/// be signed, nothing is written: new files beside an old card would not match.
pub fn handle_publish(
    storage: Option<&str>,
    domain: Option<&str>,
    out: &Path,
    a2a: Option<PathBuf>,
    provider: Option<DnsProvider>,
    json_out: bool,
    unlock: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let identity = PublicIdentity::load(None, storage, domain)?;
    let sign_card = |file: PathBuf| {
        if let Some(reason) = identity.card_refusal() {
            anyhow::bail!(reason);
        }
        let service = std::fs::read_to_string(&file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        unlock()?;
        let provider = LocalJacsProvider::from_config_path(None, storage)
            .context("failed to load the agent for signing")?;
        Ok(provider.a2a_documents(&service)?)
    };
    let documents = a2a.map(sign_card).transpose().context(
        "The Agent Card was not signed, so nothing was written. Without --a2a the other files \
         are written",
    )?;

    let publication = identity.publish(out, documents)?;
    let command = provider.and_then(|provider| {
        let commands = &publication.provider_commands;
        commands.get(provider.key()).map(|text| (provider, text))
    });

    if json_out {
        let mut result = serde_json::to_value(&publication)?;
        if let Some((_, command)) = command {
            result["provider_command"] = json!(command);
        }
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_publication(&publication, command);
    }
    Ok(())
}

fn print_publication(publication: &Publication, command: Option<(DnsProvider, &String)>) {
    let domain = &publication.domain;
    println!("Agent {} at {domain}", publication.agent_id);
    println!("\nWrote to {}:", publication.out.display());
    for file in &publication.files {
        println!("  {file}");
    }
    println!("\nWeb identity: {}", publication.did);
    let card = &publication.agent_card;
    match &card.reason {
        Some(reason) if !card.written => {
            println!(
                "Agent Card:   not written. {}.",
                reason.trim_end_matches('.')
            )
        }
        _ => println!("Agent Card:   written and signed"),
    }
    for note in &publication.notes {
        println!("\nNote: {note}");
    }

    let record = &publication.dns_record;
    println!("\nDNS record:");
    println!("  Name:  {}", record.name);
    println!("  Type:  {}", record.record_type);
    println!("  Value: {}", record.value);
    if let Some((provider, command)) = command {
        let name = provider.to_possible_value();
        let name = name.as_ref().map_or("", |name| name.get_name());
        println!("\nFor {name}:\n{}", command.trim_end());
    }

    println!("\nNext steps:");
    println!("  1. Upload what is in the folder to the root of https://{domain}/");
    println!("     The folder .well-known is hidden. Take it along.");
    println!("  2. Add the DNS record.");
    println!("  3. Run: haiai publish --domain {domain} --check");
}

/// Check what the domain serves. Returns the exit code: 0 only if all is ok.
pub async fn handle_check(
    storage: Option<&str>,
    domain: Option<&str>,
    options: &CheckOptions,
    json_out: bool,
) -> anyhow::Result<i32> {
    let identity = PublicIdentity::load(None, storage, domain)?;
    let report = match test_server_port()? {
        Some(port) => identity.check_with_local_server(port).await?,
        None => identity.check(options).await?,
    };
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }
    Ok(i32::from(!report.ok))
}

/// The port of a stand-in for DNS and the web on this machine. Only debug
/// builds read it, so a released binary always asks the real servers.
fn test_server_port() -> anyhow::Result<Option<u16>> {
    if !cfg!(debug_assertions) {
        return Ok(None);
    }
    let port = std::env::var("HAIAI_TEST_PUBLISH_PORT").ok();
    port.map(|port| {
        port.parse()
            .context("HAIAI_TEST_PUBLISH_PORT is not a port")
    })
    .transpose()
}

fn print_report(report: &CheckReport) {
    println!("Agent {} at {}\n", report.agent_id, report.domain);
    for check in &report.checks {
        let status = match check.status {
            PartStatus::Ok => "ok",
            PartStatus::Failed => "FAILED",
            PartStatus::NotPublished => "not published",
        };
        println!("{:<14} {}: {}", status, check.part, check.message);
        println!("{:<14} {}", "", check.target);
        if let Some(next_step) = &check.next_step {
            println!("{:<14} Next: {next_step}.", "");
        }
    }
    match report.dnssec {
        Some(true) => println!("\nThe DNS answer is protected by DNSSEC."),
        Some(false) => println!(
            "\nThe DNS answer is not protected by DNSSEC. That is no failure, but some verifiers \
             ask for it."
        ),
        None => println!(
            "\nDNSSEC was not checked. A DNS-over-HTTPS server can do it: --dns-resolver {}",
            haiai::DEFAULT_DNS_RESOLVER
        ),
    }
    println!(
        "\n{}",
        if report.ok {
            "The identity is published correctly."
        } else {
            "The identity is not published correctly yet."
        }
    );
}
