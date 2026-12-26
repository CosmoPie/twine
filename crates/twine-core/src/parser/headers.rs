//! HTTP subscription response header parser (`Subscription-Userinfo`, `profile-title`, `announce`, etc.).

use crate::model::{SubscriptionMeta, SubscriptionUserInfo};

use super::decode_base64_utf8;

/// Parses provider metadata from HTTP response headers (case-insensitive header names).
#[must_use]
pub fn parse_subscription_headers<K, V>(headers: &[(K, V)]) -> SubscriptionMeta
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut meta = SubscriptionMeta::default();

    for (key, value) in headers {
        let name = key.as_ref().trim().to_ascii_lowercase();
        let val = value.as_ref().trim();
        if val.is_empty() {
            continue;
        }

        match name.as_str() {
            "subscription-userinfo" | "x-subscription-userinfo" => {
                meta.userinfo = parse_userinfo(val);
            }
            "profile-title" | "x-profile-title" | "profile_title" => {
                meta.title = Some(decode_maybe_base64_header(val));
            }
            "profile-update-interval" | "x-profile-update-interval" => {
                if let Ok(hours) = val.parse::<u32>() {
                    meta.update_interval_hours = Some(hours);
                }
            }
            "announce" | "x-announce" => {
                meta.announce = Some(decode_maybe_base64_header(val));
            }
            "profile-web-page-url" | "x-profile-web-page-url" => {
                if is_safe_http_url(val) {
                    meta.web_page_url = Some(val.to_owned());
                }
            }
            "support-url" | "x-support-url" => {
                if is_safe_http_url(val) {
                    meta.support_url = Some(val.to_owned());
                }
            }
            "content-disposition" => {
                if meta.title.is_none()
                    && let Some(name) = parse_content_disposition_filename(val)
                {
                    meta.title = Some(name);
                }
            }
            _ => {}
        }
    }

    meta
}

/// Parses metadata comment lines embedded in a plain or Base64-decoded subscription body
/// (e.g. `#profile-title: base64:...`, `#subscription-userinfo: upload=...; total=...`).
#[must_use]
pub fn parse_subscription_body_comments(body: &str) -> SubscriptionMeta {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        let comment = trimmed
            .strip_prefix("//")
            .or_else(|| trimmed.strip_prefix('#'));
        let Some(comment) = comment else {
            continue;
        };
        let content = comment.trim_start_matches('/').trim();
        if let Some((k, v)) = content.split_once(':').or_else(|| content.split_once('=')) {
            let key = k.trim().to_ascii_lowercase();
            if matches!(
                key.as_str(),
                "profile-title"
                    | "x-profile-title"
                    | "profile_title"
                    | "subscription-userinfo"
                    | "x-subscription-userinfo"
                    | "profile-update-interval"
                    | "x-profile-update-interval"
                    | "announce"
                    | "x-announce"
                    | "profile-web-page-url"
                    | "x-profile-web-page-url"
                    | "support-url"
                    | "x-support-url"
            ) {
                pairs.push((k.trim(), v.trim()));
            }
        }
    }
    parse_subscription_headers(&pairs)
}

/// Fills any missing fields in `primary` (HTTP headers) from `fallback` (body `#` comments).
#[must_use]
pub fn merge_subscription_meta(
    mut primary: SubscriptionMeta,
    fallback: SubscriptionMeta,
) -> SubscriptionMeta {
    if primary.title.is_none() {
        primary.title = fallback.title;
    }
    if primary.userinfo.is_none() {
        primary.userinfo = fallback.userinfo;
    }
    if primary.update_interval_hours.is_none() {
        primary.update_interval_hours = fallback.update_interval_hours;
    }
    if primary.announce.is_none() {
        primary.announce = fallback.announce;
    }
    if primary.web_page_url.is_none() {
        primary.web_page_url = fallback.web_page_url;
    }
    if primary.support_url.is_none() {
        primary.support_url = fallback.support_url;
    }
    primary
}

fn parse_content_disposition_filename(raw: &str) -> Option<String> {
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename*=")
            .or_else(|| trimmed.strip_prefix("FILENAME*="))
        {
            let value = rest
                .trim_matches('"')
                .split_once("''")
                .map_or(rest.trim_matches('"'), |(_, encoded)| encoded);
            let decoded = percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .map_or_else(|_| value.to_owned(), std::borrow::Cow::into_owned);
            let clean = decoded.trim();
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            let clean = rest.trim().trim_matches('"').trim();
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn decode_maybe_base64_header(raw: &str) -> String {
    if let Some(encoded) = raw
        .strip_prefix("base64:")
        .or_else(|| raw.strip_prefix("BASE64:"))
        && let Ok(decoded) = decode_base64_utf8(encoded)
    {
        return decoded;
    }
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_or_else(|_| raw.to_owned(), std::borrow::Cow::into_owned)
}

fn parse_userinfo(raw: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    let mut matched_any = false;

    for pair in raw.split(';') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "upload" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.upload_bytes = n;
                    matched_any = true;
                }
            }
            "download" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.download_bytes = n;
                    matched_any = true;
                }
            }
            "total" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.total_bytes = n;
                    matched_any = true;
                }
            }
            "expire" => {
                if let Ok(n) = val.parse::<i64>() {
                    info.expire_unix = (n > 0).then_some(n);
                    matched_any = true;
                }
            }
            _ => {}
        }
    }

    matched_any.then_some(info)
}

fn is_safe_http_url(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|u| matches!(u.scheme(), "https" | "http"))
}
