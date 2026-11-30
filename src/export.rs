//! Export discovered subdomain results to JSON, CSV, or plain text.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use anyhow::{Context, Result};
use clap::ValueEnum;

use crate::scanner::ScanResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Json,
    Csv,
    Txt,
}

impl OutputFormat {
    pub const ALL: [Self; 3] = [Self::Json, Self::Csv, Self::Txt];

    pub const fn ext(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Txt => "txt",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
            Self::Txt => "Plain Text",
        }
    }

    pub fn infer_from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("json") => Some(Self::Json),
            Some("csv") => Some(Self::Csv),
            Some("txt" | "log") => Some(Self::Txt),
            _ => None,
        }
    }
}

pub fn export_results(path: &Path, format: OutputFormat, results: &[ScanResult]) -> Result<()> {
    let file =
        File::create(path).with_context(|| format!("failed to create '{}'", path.display()))?;
    let mut writer = BufWriter::new(file);
    write_results(&mut writer, format, results)?;
    writer.flush()?;
    Ok(())
}

pub fn write_results<W: Write>(
    writer: &mut W,
    format: OutputFormat,
    results: &[ScanResult],
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, results)?;
            writeln!(writer)?;
        }
        OutputFormat::Csv => {
            writeln!(writer, "hostname,a,aaaa,cname,txt,mx,ns,latency_ms,discovered_at")?;
            for r in results {
                let a = r.a.iter().map(ToString::to_string).collect::<Vec<_>>().join(";");
                let aaaa = r.aaaa.iter().map(ToString::to_string).collect::<Vec<_>>().join(";");
                let cname = r.cname.as_deref().unwrap_or("");
                let txt = r.txt.join(";");
                let mx = r.mx.iter().map(ToString::to_string).collect::<Vec<_>>().join(";");
                let ns = r.ns.join(";");
                writeln!(
                    writer,
                    "{},{},{},{},{},{},{},{},{}",
                    csv_escape(&r.hostname),
                    csv_escape(&a),
                    csv_escape(&aaaa),
                    csv_escape(cname),
                    csv_escape(&txt),
                    csv_escape(&mx),
                    csv_escape(&ns),
                    r.latency_ms,
                    csv_escape(&r.discovered_at.to_rfc3339()),
                )?;
            }
        }
        OutputFormat::Txt => {
            for r in results {
                writeln!(writer, "{}", r.format_plain_line())?;
            }
        }
    }
    Ok(())
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::net::Ipv4Addr;

    #[test]
    fn exports_json_csv_and_txt() {
        let sample = vec![ScanResult {
            hostname: "api.example.com".into(),
            a: vec![Ipv4Addr::new(104, 18, 22, 46)],
            aaaa: vec![],
            cname: Some("edge.example.net".into()),
            txt: vec!["v=spf1, include:a \"quoted\"".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 12,
            discovered_at: Utc::now(),
        }];

        let mut json_buf = Vec::new();
        write_results(&mut json_buf, OutputFormat::Json, &sample).unwrap();
        let json_str = String::from_utf8(json_buf).unwrap();
        assert!(json_str.contains("api.example.com"));
        assert!(json_str.contains("104.18.22.46"));

        let mut csv_buf = Vec::new();
        write_results(&mut csv_buf, OutputFormat::Csv, &sample).unwrap();
        let csv_str = String::from_utf8(csv_buf).unwrap();
        assert!(csv_str.starts_with("hostname,a,aaaa,cname,txt,mx,ns,latency_ms,discovered_at\n"));
        assert!(csv_str.contains("\"v=spf1, include:a \"\"quoted\"\"\""));

        let mut txt_buf = Vec::new();
        write_results(&mut txt_buf, OutputFormat::Txt, &sample).unwrap();
        let txt_str = String::from_utf8(txt_buf).unwrap();
        assert!(txt_str.contains("api.example.com"));
    }
}
