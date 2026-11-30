//! Minimal, zero-unsafe RFC 1035 / RFC 3596 DNS wire-protocol encoder and decoder.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum compression pointer hops allowed while decoding a DNS name.
/// Prevents infinite loops on malformed or malicious responses.
const MAX_POINTER_JUMPS: usize = 32;

/// Maximum wire-format length of a single DNS label.
const MAX_LABEL_LEN: usize = 63;

/// Maximum wire-format length of an entire DNS name.
const MAX_NAME_LEN: usize = 255;

/// DNS class IN (Internet).
const CLASS_IN: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Ns = 2,
    Cname = 5,
    Mx = 15,
    Txt = 16,
    Aaaa = 28,
}

impl RecordType {
    pub const ALL: [Self; 6] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Txt,
        Self::Mx,
        Self::Ns,
    ];

    pub fn from_u16(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::A),
            2 => Some(Self::Ns),
            5 => Some(Self::Cname),
            15 => Some(Self::Mx),
            16 => Some(Self::Txt),
            28 => Some(Self::Aaaa),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
            Self::Mx => "MX",
            Self::Ns => "NS",
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    NoError,
    FormatError,
    ServerFailure,
    NxDomain,
    NotImplemented,
    Refused,
    Other(u8),
}

impl ResponseCode {
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NxDomain,
            4 => Self::NotImplemented,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MxRecord {
    pub preference: u16,
    pub exchange: String,
}

impl fmt::Display for MxRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.preference, self.exchange)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Txt(String),
    Mx(MxRecord),
    Ns(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub truncated: bool,
    pub rcode: ResponseCode,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("invalid domain name: {0}")]
    InvalidName(String),
    #[error("DNS packet truncated or shorter than expected")]
    Truncated,
    #[error("not a DNS response packet")]
    NotAResponse,
    #[error("invalid DNS compression pointer")]
    InvalidPointer,
    #[error("compression pointer loop detected")]
    PointerLoop,
    #[error("malformed RDATA for {0} record")]
    MalformedRdata(&'static str),
}

/// Encode a standard recursive DNS query packet for `domain` and `qtype`.
pub fn encode_query(id: u16, domain: &str, qtype: RecordType) -> Result<Vec<u8>, WireError> {
    let mut buf = Vec::with_capacity(64);

    // 12-byte header:
    // ID (2), Flags (2: RD = 0x0100), QDCOUNT (2: 1), ANCOUNT (2: 0), NSCOUNT (2: 0), ARCOUNT (2: 0)
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());

    encode_name(domain, &mut buf)?;
    buf.extend_from_slice(&(qtype as u16).to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());

    Ok(buf)
}

/// Encode a DNS domain name into wire-format labels terminated by a zero byte.
pub fn encode_name(domain: &str, out: &mut Vec<u8>) -> Result<(), WireError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(WireError::InvalidName("empty domain".into()));
    }

    let start_len = out.len();
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(WireError::InvalidName(format!(
                "empty label in '{domain}'"
            )));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(WireError::InvalidName(format!(
                "label '{label}' exceeds {MAX_LABEL_LEN} bytes"
            )));
        }
        if !label.is_ascii() {
            return Err(WireError::InvalidName(format!(
                "non-ASCII label '{label}'"
            )));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);

    if out.len() - start_len > MAX_NAME_LEN {
        return Err(WireError::InvalidName(format!(
            "encoded name exceeds {MAX_NAME_LEN} bytes"
        )));
    }
    Ok(())
}

/// Decode a DNS response packet.
pub fn decode_response(packet: &[u8]) -> Result<DnsResponse, WireError> {
    if packet.len() < 12 {
        return Err(WireError::Truncated);
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    if !is_response {
        return Err(WireError::NotAResponse);
    }

    let truncated = (flags & 0x0200) != 0;
    let rcode = ResponseCode::from_u8((flags & 0x000F) as u8);

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12;

    // Skip question section
    for _ in 0..qdcount {
        let (_, next) = decode_name(packet, pos)?;
        pos = next.checked_add(4).ok_or(WireError::Truncated)?;
        if pos > packet.len() {
            return Err(WireError::Truncated);
        }
    }

    // Parse answer section
    let mut answers = Vec::with_capacity(ancount.min(32));
    for _ in 0..ancount {
        let (name, next) = decode_name(packet, pos)?;
        pos = next;
        if pos + 10 > packet.len() {
            return Err(WireError::Truncated);
        }

        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;

        if pos + rdlength > packet.len() {
            return Err(WireError::Truncated);
        }
        let rdata_start = pos;
        let rdata = &packet[rdata_start..rdata_start + rdlength];
        pos += rdlength;

        if rclass != CLASS_IN {
            continue;
        }

        let Some(rec_type) = RecordType::from_u16(rtype) else {
            continue;
        };

        let data = match rec_type {
            RecordType::A => {
                if rdata.len() != 4 {
                    return Err(WireError::MalformedRdata("A"));
                }
                RecordData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
            }
            RecordType::Aaaa => {
                if rdata.len() != 16 {
                    return Err(WireError::MalformedRdata("AAAA"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                RecordData::Aaaa(Ipv6Addr::from(octets))
            }
            RecordType::Cname => {
                let (target, _) = decode_name(packet, rdata_start)?;
                RecordData::Cname(target)
            }
            RecordType::Ns => {
                let (target, _) = decode_name(packet, rdata_start)?;
                RecordData::Ns(target)
            }
            RecordType::Mx => {
                if rdata.len() < 3 {
                    return Err(WireError::MalformedRdata("MX"));
                }
                let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
                let (exchange, _) = decode_name(packet, rdata_start + 2)?;
                RecordData::Mx(MxRecord {
                    preference,
                    exchange,
                })
            }
            RecordType::Txt => {
                let mut text = String::new();
                let mut idx = 0;
                while idx < rdata.len() {
                    let seg_len = rdata[idx] as usize;
                    idx += 1;
                    if idx + seg_len > rdata.len() {
                        return Err(WireError::MalformedRdata("TXT"));
                    }
                    text.push_str(&String::from_utf8_lossy(&rdata[idx..idx + seg_len]));
                    idx += seg_len;
                }
                RecordData::Txt(text)
            }
        };

        answers.push(DnsAnswer { name, ttl, data });
    }

    Ok(DnsResponse {
        id,
        truncated,
        rcode,
        answers,
    })
}

/// Decode a DNS domain name starting at `offset`, safely following RFC 1035 compression pointers.
/// Returns `(decoded_name, next_offset_in_original_stream)`.
pub fn decode_name(packet: &[u8], offset: usize) -> Result<(String, usize), WireError> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(WireError::Truncated);
        }

        let len = packet[pos];
        if len == 0 {
            if next_offset.is_none() {
                next_offset = Some(pos + 1);
            }
            break;
        }

        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(WireError::Truncated);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return Err(WireError::InvalidPointer);
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(WireError::PointerLoop);
            }
            pos = ptr;
            continue;
        }

        if (len & 0xC0) != 0 {
            return Err(WireError::InvalidPointer);
        }

        let label_len = len as usize;
        pos += 1;
        if pos + label_len > packet.len() {
            return Err(WireError::Truncated);
        }
        total_len += label_len + 1;
        if total_len > MAX_NAME_LEN {
            return Err(WireError::InvalidName("decoded name too long".into()));
        }
        labels.push(String::from_utf8_lossy(&packet[pos..pos + label_len]).into_owned());
        pos += label_len;
    }

    Ok((labels.join("."), next_offset.unwrap_or(pos)))
}

/// Build a DNS wire response packet for a single question (used by MockDnsServer and unit tests).
pub fn encode_response(
    id: u16,
    qname: &str,
    qtype: RecordType,
    rcode: ResponseCode,
    records: &[RecordData],
) -> Result<Vec<u8>, WireError> {
    let mut buf = Vec::with_capacity(128);
    let rcode_bits: u16 = match rcode {
        ResponseCode::NoError => 0,
        ResponseCode::FormatError => 1,
        ResponseCode::ServerFailure => 2,
        ResponseCode::NxDomain => 3,
        ResponseCode::NotImplemented => 4,
        ResponseCode::Refused => 5,
        ResponseCode::Other(v) => (v & 0x0F) as u16,
    };

    // QR=1 (0x8000), AA=1 (0x0400), RD=1 (0x0100), RA=1 (0x0080)
    let flags = 0x8580u16 | rcode_bits;
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&(records.len() as u16).to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());

    // Question
    let qname_offset = buf.len();
    encode_name(qname, &mut buf)?;
    buf.extend_from_slice(&(qtype as u16).to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());

    // Answers using compression pointer back to qname_offset
    let ptr = 0xC000u16 | (qname_offset as u16);
    for rec in records {
        buf.extend_from_slice(&ptr.to_be_bytes());
        let (rtype, rdata) = encode_rdata(rec)?;
        buf.extend_from_slice(&(rtype as u16).to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        buf.extend_from_slice(&300u32.to_be_bytes()); // TTL
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(&rdata);
    }

    Ok(buf)
}

fn encode_rdata(rec: &RecordData) -> Result<(RecordType, Vec<u8>), WireError> {
    match rec {
        RecordData::A(ip) => Ok((RecordType::A, ip.octets().to_vec())),
        RecordData::Aaaa(ip) => Ok((RecordType::Aaaa, ip.octets().to_vec())),
        RecordData::Cname(target) => {
            let mut v = Vec::new();
            encode_name(target, &mut v)?;
            Ok((RecordType::Cname, v))
        }
        RecordData::Ns(target) => {
            let mut v = Vec::new();
            encode_name(target, &mut v)?;
            Ok((RecordType::Ns, v))
        }
        RecordData::Mx(mx) => {
            let mut v = Vec::new();
            v.extend_from_slice(&mx.preference.to_be_bytes());
            encode_name(&mx.exchange, &mut v)?;
            Ok((RecordType::Mx, v))
        }
        RecordData::Txt(text) => {
            let mut v = Vec::new();
            for chunk in text.as_bytes().chunks(255) {
                v.push(chunk.len() as u8);
                v.extend_from_slice(chunk);
            }
            if text.is_empty() {
                v.push(0);
            }
            Ok((RecordType::Txt, v))
        }
    }
}

/// Extract the first question `(qname, qtype)` and header ID from a raw DNS query packet.
pub fn decode_query_question(packet: &[u8]) -> Result<(u16, String, RecordType), WireError> {
    if packet.len() < 12 {
        return Err(WireError::Truncated);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let (qname, next) = decode_name(packet, 12)?;
    if next + 4 > packet.len() {
        return Err(WireError::Truncated);
    }
    let qtype_raw = u16::from_be_bytes([packet[next], packet[next + 1]]);
    let qtype = RecordType::from_u16(qtype_raw)
        .ok_or(WireError::MalformedRdata("unsupported QTYPE"))?;
    Ok((id, qname, qtype))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_record_types() {
        let records = vec![
            RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
            RecordData::Aaaa(Ipv6Addr::new(0x2606, 0x2800, 0x220, 0x1, 0, 0, 0, 1)),
            RecordData::Cname("edge.example.net".into()),
            RecordData::Txt("v=spf1 include:_spf.example.com ~all".into()),
            RecordData::Mx(MxRecord {
                preference: 10,
                exchange: "mail.example.com".into(),
            }),
            RecordData::Ns("ns1.example.com".into()),
        ];

        let pkt = encode_response(
            0x1234,
            "www.example.com",
            RecordType::A,
            ResponseCode::NoError,
            &records,
        )
        .expect("encode response");

        let decoded = decode_response(&pkt).expect("decode response");
        assert_eq!(decoded.id, 0x1234);
        assert_eq!(decoded.rcode, ResponseCode::NoError);
        assert!(!decoded.truncated);
        assert_eq!(decoded.answers.len(), records.len());
        for (ans, expected) in decoded.answers.iter().zip(records.iter()) {
            assert_eq!(ans.name, "www.example.com");
            assert_eq!(&ans.data, expected);
        }
    }

    #[test]
    fn detects_compression_pointer_loop() {
        // 12-byte header + 2-byte pointer pointing to itself at offset 12 (0xC00C)
        let mut pkt = vec![0u8; 14];
        pkt[2] = 0x80; // QR = 1
        pkt[5] = 1; // QDCOUNT = 1
        pkt[12] = 0xC0;
        pkt[13] = 0x0C;

        let err = decode_response(&pkt).unwrap_err();
        assert!(matches!(err, WireError::PointerLoop));
    }

    #[test]
    fn rejects_invalid_names() {
        let mut out = Vec::new();
        assert!(encode_name("", &mut out).is_err());
        assert!(encode_name("a..b.com", &mut out).is_err());
        let long_label = "a".repeat(64);
        assert!(encode_name(&format!("{long_label}.com"), &mut out).is_err());
    }
}
