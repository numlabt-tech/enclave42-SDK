//! Thin CLI entry point for dcap_runtime. All logic lives in lib.rs
//! (see its module docs for the full design rationale) so that
//! tests/*.rs integration tests can exercise it directly, without a
//! subprocess. This file is deliberately only: argv parsing, reading
//! the quote file, and the stdout-JSON/exit-code contract.

use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use dcap_runtime::{cap_detail, run, Outcome};

fn print_and_exit(outcome: &Outcome) -> ! {
    match serde_json::to_string(outcome) {
        Ok(json) => println!("{json}"),
        Err(_) => {
            // Serialization of our own, entirely-controlled struct
            // should never fail -- but if it somehow did, still emit a
            // minimal, valid, fail-closed JSON line rather than nothing.
            println!(r#"{{"verified":false,"reason_code":"INTERNAL_ERROR","collateral_source":"none"}}"#);
        }
    }
    std::process::exit(if outcome.verified { 0 } else { 1 });
}

fn parse_args() -> anyhow::Result<(String, u64)> {
    let args: Vec<String> = env::args().collect();
    let mut quote_file: Option<String> = None;
    let mut now_secs: Option<u64> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--quote-file" => {
                i += 1;
                quote_file = Some(args.get(i).cloned().ok_or_else(|| anyhow::anyhow!("--quote-file requires a value"))?);
            }
            "--now-secs" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| anyhow::anyhow!("--now-secs requires a value"))?;
                now_secs = Some(raw.parse::<u64>().map_err(|e| anyhow::anyhow!("--now-secs must be a u64: {e}"))?);
            }
            other => anyhow::bail!("unrecognized argument: {other}"),
        }
        i += 1;
    }

    let quote_file = quote_file.ok_or_else(|| anyhow::anyhow!("--quote-file is required"))?;
    let now_secs = now_secs.unwrap_or_else(|| {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    });
    Ok((quote_file, now_secs))
}

#[tokio::main]
async fn main() {
    let (quote_file, now_secs) = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            print_and_exit(&Outcome {
                verified: false,
                status: None,
                reason_code: "INVALID_ARGUMENTS",
                detail: Some(cap_detail(e.to_string())),
                collateral_source: "none",
                report_data_hex: None,
                td_attributes_hex: None,
                mr_td_hex: None,
                rt_mr0_hex: None,
                rt_mr1_hex: None,
                rt_mr2_hex: None,
                rt_mr3_hex: None,
            });
        }
    };

    let raw_quote = match fs::read(&quote_file) {
        Ok(bytes) => bytes,
        Err(e) => {
            print_and_exit(&Outcome {
                verified: false,
                status: None,
                reason_code: "QUOTE_FILE_UNREADABLE",
                detail: Some(cap_detail(e.to_string())),
                collateral_source: "none",
                report_data_hex: None,
                td_attributes_hex: None,
                mr_td_hex: None,
                rt_mr0_hex: None,
                rt_mr1_hex: None,
                rt_mr2_hex: None,
                rt_mr3_hex: None,
            });
        }
    };

    let outcome = run(&raw_quote, now_secs).await;
    print_and_exit(&outcome);
}
