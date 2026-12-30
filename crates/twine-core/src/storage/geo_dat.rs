//! Zero-dependency pure-Rust reader for `V2Ray` / `Xray` `geosite.dat` and `geoip.dat` protobuf files.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde_json::{Map, Value, json};

/// Safety cap for `.dat` file reads (128 MiB) to guard against malformed/corrupt inputs.
const MAX_DAT_BYTES: u64 = 128 * 1024 * 1024;

/// Summary of a single category/country inside a `.dat` database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoTagSummary {
    /// Lowercase normalized category or country code (e.g. `"category-ru"`, `"discord"`, `"ru"`).
    pub tag: String,
    /// Number of domain or CIDR entries inside this tag.
    pub count: usize,
}

/// Domain rules extracted from a single `geosite.dat` category.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoSiteRules {
    /// Exact full-domain matches (`Domain.Type.Full`).
    pub domains: Vec<String>,
    /// Domain suffix matches (`Domain.Type.RootDomain`).
    pub domain_suffixes: Vec<String>,
    /// Substring keyword matches (`Domain.Type.Plain`).
    pub domain_keywords: Vec<String>,
    /// Regular expression matches (`Domain.Type.Regex`).
    pub domain_regexes: Vec<String>,
}

impl GeoSiteRules {
    /// Returns `true` if no domain matchers were extracted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.domain_keywords.is_empty()
            && self.domain_regexes.is_empty()
    }
}

/// Lists all categories and domain counts inside a `geosite.dat` file (sorted alphabetically).
pub fn list_geosite_tags(path: &Path) -> io::Result<Vec<GeoTagSummary>> {
    let data = read_dat_bounded(path)?;
    list_tags_from_bytes(&data, 2)
}

/// Lists all country/service codes and CIDR counts inside a `geoip.dat` file (sorted alphabetically).
pub fn list_geoip_tags(path: &Path) -> io::Result<Vec<GeoTagSummary>> {
    let data = read_dat_bounded(path)?;
    list_tags_from_bytes(&data, 2)
}

/// Extracts domain matchers for `tag` (case-insensitive) from a `geosite.dat` file.
pub fn extract_geosite_tag(path: &Path, tag: &str) -> io::Result<Option<GeoSiteRules>> {
    let data = read_dat_bounded(path)?;
    extract_geosite_from_bytes(&data, tag)
}

/// Extracts CIDR strings for `tag` (case-insensitive) from a `geoip.dat` file.
pub fn extract_geoip_tag(path: &Path, tag: &str) -> io::Result<Option<Vec<String>>> {
    let data = read_dat_bounded(path)?;
    extract_geoip_from_bytes(&data, tag)
}

/// Converts [`GeoSiteRules`] into a `sing-box` headless rule-set JSON source (`version: 3`).
#[must_use]
pub fn geosite_to_srs_source_json(rules: &GeoSiteRules) -> Value {
    let mut rule = Map::new();
    if !rules.domains.is_empty() {
        rule.insert("domain".to_owned(), json!(rules.domains));
    }
    if !rules.domain_suffixes.is_empty() {
        rule.insert("domain_suffix".to_owned(), json!(rules.domain_suffixes));
    }
    if !rules.domain_keywords.is_empty() {
        rule.insert("domain_keyword".to_owned(), json!(rules.domain_keywords));
    }
    if !rules.domain_regexes.is_empty() {
        rule.insert("domain_regex".to_owned(), json!(rules.domain_regexes));
    }
    json!({
        "version": 3,
        "rules": [Value::Object(rule)]
    })
}

/// Converts CIDR strings into a `sing-box` headless rule-set JSON source (`version: 3`).
#[must_use]
pub fn geoip_to_srs_source_json(cidrs: &[String]) -> Value {
    json!({
        "version": 3,
        "rules": [{ "ip_cidr": cidrs }]
    })
}

fn read_dat_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_DAT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geo database exceeds max size ({MAX_DAT_BYTES} bytes)"),
        ));
    }
    fs::read(path)
}

fn list_tags_from_bytes(data: &[u8], item_field: u64) -> io::Result<Vec<GeoTagSummary>> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut pos = 0;
    while pos < data.len() {
        let (field, wire) = read_tag(data, &mut pos)?;
        if field == 1 && wire == 2 {
            let entry = read_len_delimited(data, &mut pos)?;
            let (code, count) = parse_entry_summary(entry, item_field)?;
            if !code.is_empty() {
                *counts.entry(code).or_insert(0) += count;
            }
        } else {
            skip_field(data, &mut pos, wire)?;
        }
    }
    Ok(counts
        .into_iter()
        .map(|(tag, count)| GeoTagSummary { tag, count })
        .collect())
}

fn parse_entry_summary(entry: &[u8], item_field: u64) -> io::Result<(String, usize)> {
    let mut pos = 0;
    let mut code = String::new();
    let mut count = 0usize;
    while pos < entry.len() {
        let (field, wire) = read_tag(entry, &mut pos)?;
        if field == 1 && wire == 2 {
            let bytes = read_len_delimited(entry, &mut pos)?;
            code = String::from_utf8_lossy(bytes).trim().to_ascii_lowercase();
        } else if field == item_field && wire == 2 {
            let _ = read_len_delimited(entry, &mut pos)?;
            count += 1;
        } else {
            skip_field(entry, &mut pos, wire)?;
        }
    }
    Ok((code, count))
}

fn extract_geosite_from_bytes(data: &[u8], target_tag: &str) -> io::Result<Option<GeoSiteRules>> {
    let needle = target_tag.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Ok(None);
    }

    let mut rules = GeoSiteRules::default();
    let mut found = false;
    let mut pos = 0;
    while pos < data.len() {
        let (field, wire) = read_tag(data, &mut pos)?;
        if field == 1 && wire == 2 {
            let entry = read_len_delimited(data, &mut pos)?;
            if entry_matches_code(entry, &needle)? {
                found = true;
                parse_geosite_domains(entry, &mut rules)?;
            }
        } else {
            skip_field(data, &mut pos, wire)?;
        }
    }
    Ok(found.then_some(rules))
}

fn extract_geoip_from_bytes(data: &[u8], target_tag: &str) -> io::Result<Option<Vec<String>>> {
    let needle = target_tag.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Ok(None);
    }

    let mut cidrs = Vec::new();
    let mut found = false;
    let mut pos = 0;
    while pos < data.len() {
        let (field, wire) = read_tag(data, &mut pos)?;
        if field == 1 && wire == 2 {
            let entry = read_len_delimited(data, &mut pos)?;
            if entry_matches_code(entry, &needle)? {
                found = true;
                parse_geoip_cidrs(entry, &mut cidrs)?;
            }
        } else {
            skip_field(data, &mut pos, wire)?;
        }
    }
    Ok(found.then_some(cidrs))
}

fn entry_matches_code(entry: &[u8], needle_lower: &str) -> io::Result<bool> {
    let mut pos = 0;
    while pos < entry.len() {
        let (field, wire) = read_tag(entry, &mut pos)?;
        if field == 1 && wire == 2 {
            let bytes = read_len_delimited(entry, &mut pos)?;
            if let Ok(s) = std::str::from_utf8(bytes) {
                return Ok(s.trim().eq_ignore_ascii_case(needle_lower));
            }
            return Ok(false);
        }
        skip_field(entry, &mut pos, wire)?;
    }
    Ok(false)
}

fn parse_geosite_domains(entry: &[u8], out: &mut GeoSiteRules) -> io::Result<()> {
    let mut pos = 0;
    while pos < entry.len() {
        let (field, wire) = read_tag(entry, &mut pos)?;
        if field == 2 && wire == 2 {
            let dom = read_len_delimited(entry, &mut pos)?;
            let mut q = 0;
            let mut dom_type: u64 = 0; // Plain is protobuf default (0).
            let mut value = String::new();
            while q < dom.len() {
                let (df, dw) = read_tag(dom, &mut q)?;
                if df == 1 && dw == 0 {
                    dom_type = read_varint(dom, &mut q)?;
                } else if df == 2 && dw == 2 {
                    let bytes = read_len_delimited(dom, &mut q)?;
                    String::from_utf8_lossy(bytes).trim().clone_into(&mut value);
                } else {
                    skip_field(dom, &mut q, dw)?;
                }
            }
            if !value.is_empty() {
                match dom_type {
                    0 => out.domain_keywords.push(value),
                    1 => out.domain_regexes.push(value),
                    2 => out.domain_suffixes.push(value),
                    3 => out.domains.push(value),
                    _ => {}
                }
            }
        } else {
            skip_field(entry, &mut pos, wire)?;
        }
    }
    Ok(())
}

fn parse_geoip_cidrs(entry: &[u8], out: &mut Vec<String>) -> io::Result<()> {
    let mut pos = 0;
    while pos < entry.len() {
        let (field, wire) = read_tag(entry, &mut pos)?;
        if field == 2 && wire == 2 {
            let cidr = read_len_delimited(entry, &mut pos)?;
            let mut q = 0;
            let mut ip_bytes: &[u8] = &[];
            let mut prefix: u64 = 0;
            while q < cidr.len() {
                let (cf, cw) = read_tag(cidr, &mut q)?;
                if cf == 1 && cw == 2 {
                    ip_bytes = read_len_delimited(cidr, &mut q)?;
                } else if cf == 2 && cw == 0 {
                    prefix = read_varint(cidr, &mut q)?;
                } else {
                    skip_field(cidr, &mut q, cw)?;
                }
            }
            match ip_bytes.len() {
                4 if prefix <= 32 => {
                    let ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
                    out.push(format!("{ip}/{prefix}"));
                }
                16 if prefix <= 128 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(ip_bytes);
                    let ip = Ipv6Addr::from(octets);
                    out.push(format!("{ip}/{prefix}"));
                }
                _ => {}
            }
        } else {
            skip_field(entry, &mut pos, wire)?;
        }
    }
    Ok(())
}

fn read_tag(data: &[u8], pos: &mut usize) -> io::Result<(u64, u64)> {
    let raw = read_varint(data, pos)?;
    Ok((raw >> 3, raw & 0x07))
}

fn read_varint(data: &[u8], pos: &mut usize) -> io::Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let Some(&byte) = data.get(*pos) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated protobuf varint",
            ));
        };
        *pos += 1;
        if shift >= 64 || (shift == 63 && byte > 1) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protobuf varint overflow",
            ));
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn read_len_delimited<'a>(data: &'a [u8], pos: &mut usize) -> io::Result<&'a [u8]> {
    let len_u64 = read_varint(data, pos)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "protobuf length overflow"))?;
    let remaining = data.len().saturating_sub(*pos);
    if len > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated protobuf length-delimited field",
        ));
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_field(data: &[u8], pos: &mut usize, wire: u64) -> io::Result<()> {
    match wire {
        0 => {
            let _ = read_varint(data, pos)?;
            Ok(())
        }
        1 => advance(data, pos, 8),
        2 => {
            let _ = read_len_delimited(data, pos)?;
            Ok(())
        }
        5 => advance(data, pos, 4),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported protobuf wire type {other}"),
        )),
    }
}

fn advance(data: &[u8], pos: &mut usize, count: usize) -> io::Result<()> {
    if count > data.len().saturating_sub(*pos) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated protobuf fixed field",
        ));
    }
    *pos += count;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn push_varint(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_bytes_field(out: &mut Vec<u8>, field_num: u64, payload: &[u8]) {
        push_varint(out, (field_num << 3) | 2);
        push_varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    fn push_varint_field(out: &mut Vec<u8>, field_num: u64, val: u64) {
        push_varint(out, field_num << 3);
        push_varint(out, val);
    }

    fn encode_domain(dom_type: u64, value: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        if dom_type != 0 {
            push_varint_field(&mut buf, 1, dom_type);
        }
        push_bytes_field(&mut buf, 2, value.as_bytes());
        buf
    }

    fn encode_cidr(ip: &[u8], prefix: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        push_bytes_field(&mut buf, 1, ip);
        push_varint_field(&mut buf, 2, prefix);
        buf
    }

    #[test]
    fn parses_synthetic_geosite_and_geoip_protobuf() {
        // GeoSiteList
        let mut site_entry = Vec::new();
        push_bytes_field(&mut site_entry, 1, b"DISCORD");
        push_bytes_field(&mut site_entry, 2, &encode_domain(0, "discordkw"));
        push_bytes_field(&mut site_entry, 2, &encode_domain(1, r"^cdn\d+\.discord"));
        push_bytes_field(&mut site_entry, 2, &encode_domain(2, "discord.com"));
        push_bytes_field(&mut site_entry, 2, &encode_domain(3, "gateway.discord.gg"));
        let mut geosite_list = Vec::new();
        push_bytes_field(&mut geosite_list, 1, &site_entry);

        let tags = list_tags_from_bytes(&geosite_list, 2).expect("list geosite tags");
        assert_eq!(
            tags,
            vec![GeoTagSummary {
                tag: "discord".to_owned(),
                count: 4
            }]
        );

        let rules = extract_geosite_from_bytes(&geosite_list, "discord")
            .expect("extract discord")
            .expect("discord exists");
        assert_eq!(rules.domain_keywords, vec!["discordkw"]);
        assert_eq!(rules.domain_regexes, vec![r"^cdn\d+\.discord"]);
        assert_eq!(rules.domain_suffixes, vec!["discord.com"]);
        assert_eq!(rules.domains, vec!["gateway.discord.gg"]);

        let srs_json = geosite_to_srs_source_json(&rules);
        assert_eq!(srs_json["version"], 3);
        assert_eq!(srs_json["rules"][0]["domain_suffix"][0], "discord.com");

        // GeoIPList (IPv4 + IPv6)
        let mut ip_entry = Vec::new();
        push_bytes_field(&mut ip_entry, 1, b"RU");
        push_bytes_field(&mut ip_entry, 2, &encode_cidr(&[77, 88, 0, 0], 16));
        let mut v6 = [0u8; 16];
        v6[0] = 0x2a;
        v6[1] = 0x02;
        v6[2] = 0x06;
        v6[3] = 0xb8;
        push_bytes_field(&mut ip_entry, 2, &encode_cidr(&v6, 32));
        let mut geoip_list = Vec::new();
        push_bytes_field(&mut geoip_list, 1, &ip_entry);

        let ip_tags = list_tags_from_bytes(&geoip_list, 2).expect("list geoip tags");
        assert_eq!(
            ip_tags,
            vec![GeoTagSummary {
                tag: "ru".to_owned(),
                count: 2
            }]
        );
        let cidrs = extract_geoip_from_bytes(&geoip_list, "RU")
            .expect("extract ru")
            .expect("ru exists");
        assert_eq!(cidrs, vec!["77.88.0.0/16", "2a02:6b8::/32"]);
        let ip_srs = geoip_to_srs_source_json(&cidrs);
        assert_eq!(ip_srs["version"], 3);
        assert_eq!(ip_srs["rules"][0]["ip_cidr"][0], "77.88.0.0/16");
    }

    #[test]
    fn handles_truncated_and_corrupt_dat_without_panicking() {
        for bad in [
            &[0x0au8][..],
            &[0x0a, 0xff, 0xff, 0xff, 0xff][..],
            &[
                0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
            ][..],
            &[0x0b][..], // unsupported wire type 3
        ] {
            assert!(list_tags_from_bytes(bad, 2).is_err());
            assert!(extract_geosite_from_bytes(bad, "ru").is_err());
            assert!(extract_geoip_from_bytes(bad, "ru").is_err());
        }
    }

    #[test]
    fn reads_real_vendor_dat_files() {
        let cores = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("vendor")
            .join("cores");
        let gs = cores.join("geosite.dat");
        if gs.is_file() {
            let tags = list_geosite_tags(&gs).expect("read vendor geosite.dat");
            assert!(
                tags.len() > 500,
                "expected >500 categories, got {}",
                tags.len()
            );
            assert!(tags.iter().any(|t| t.tag == "category-ru"));
            assert!(tags.iter().any(|t| t.tag == "discord"));
            let discord = extract_geosite_tag(&gs, "discord")
                .expect("extract discord")
                .expect("discord present");
            assert!(!discord.is_empty());
        }
        let gi = cores.join("geoip.dat");
        if gi.is_file() {
            let tags = list_geoip_tags(&gi).expect("read vendor geoip.dat");
            assert_ne!(tags, []);
        }
    }
}
