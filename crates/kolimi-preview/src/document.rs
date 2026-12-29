//! Bounded text extraction for PDF and Office/OpenDocument previews.
//!
//! This never executes macros or renders HTML: it only pulls literal text out
//! of PDF content streams and OOXML/ODF XML members with strict size caps.

use std::io::Read;

/// Maximum extracted preview bytes.
pub const MAX_DOCUMENT_TEXT: usize = 64 * 1024;
/// Maximum decompressed XML/stream bytes inspected per member.
const MAX_MEMBER_BYTES: usize = 4 * 1024 * 1024;

fn strip_xml(xml: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let mut chars = xml.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '<' {
            in_tag = true;
            if !out.ends_with(char::is_whitespace) {
                out.push(' ');
            }
            continue;
        }
        if in_tag {
            if ch == '>' {
                in_tag = false;
            }
            continue;
        }
        if ch == '&' {
            let mut entity = String::new();
            for next in chars.by_ref() {
                if next == ';' || entity.len() > 12 {
                    break;
                }
                entity.push(next);
            }
            out.push(match entity.as_str() {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => ' ',
                other => {
                    if let Some(hex) = other
                        .strip_prefix("#x")
                        .or_else(|| other.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or(' ')
                    } else if let Some(dec) = other.strip_prefix('#') {
                        dec.parse::<u32>()
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or(' ')
                    } else {
                        ' '
                    }
                }
            });
            continue;
        }
        out.push(ch);
    }
    out
}

fn clean_text(raw: &str) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for ch in raw.chars() {
        if ch == '\n' || ch == '\r' {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            last_space = true;
        } else if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else if ch.is_control() {
            continue;
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().chars().take(MAX_DOCUMENT_TEXT).collect()
}

fn read_limited<R: Read>(mut reader: R) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        if out.len() + read > MAX_MEMBER_BYTES {
            return None;
        }
        out.extend_from_slice(&buffer[..read]);
    }
    Some(out)
}

fn inflate_raw(data: &[u8]) -> Option<Vec<u8>> {
    read_limited(flate2::read::DeflateDecoder::new(data))
}

fn inflate_zlib(data: &[u8]) -> Option<Vec<u8>> {
    read_limited(flate2::read::ZlibDecoder::new(data))
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn zip_members(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut results = Vec::new();
    let Some(eocd) = data.windows(4).rposition(|w| w == b"PK\x05\x06") else {
        return results;
    };
    let Some(count) = u16_at(data, eocd + 10) else {
        return results;
    };
    let Some(offset) = u32_at(data, eocd + 16).map(|value| value as usize) else {
        return results;
    };
    let mut pos = offset;
    for _ in 0..count {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let method = u16_at(data, pos + 10).unwrap_or(0);
        let compressed = u32_at(data, pos + 20).unwrap_or(0) as usize;
        let name_len = u16_at(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = u16_at(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = u16_at(data, pos + 32).unwrap_or(0) as usize;
        let local = u32_at(data, pos + 42).unwrap_or(0) as usize;
        let name_end = pos + 46 + name_len;
        let Some(name_bytes) = data.get(pos + 46..name_end) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let relevant = name == "word/document.xml"
            || name.starts_with("ppt/slides/slide")
            || name == "xl/sharedStrings.xml"
            || name == "content.xml";
        if relevant
            && compressed <= MAX_MEMBER_BYTES
            && data.get(local..local + 4) == Some(b"PK\x03\x04")
        {
            let local_name = u16_at(data, local + 26).unwrap_or(0) as usize;
            let local_extra = u16_at(data, local + 28).unwrap_or(0) as usize;
            let start = local + 30 + local_name + local_extra;
            if let Some(compressed_data) = data.get(start..start + compressed) {
                let raw = match method {
                    0 => Some(compressed_data.to_vec()),
                    8 => inflate_raw(compressed_data),
                    _ => None,
                };
                if let Some(raw) = raw {
                    results.push((name, raw));
                }
            }
        }
        pos = name_end + extra_len + comment_len;
    }
    results
}

fn pdf_strings(data: &[u8]) -> Option<String> {
    let mut text = String::new();
    let mut cursor = 0usize;
    while let Some(rel) = data[cursor..].windows(6).position(|w| w == b"stream") {
        let stream_at = cursor + rel;
        let dict_start = stream_at.saturating_sub(1024);
        let dict = String::from_utf8_lossy(&data[dict_start..stream_at]);
        let mut content_start = stream_at + 6;
        if data.get(content_start) == Some(&b'\r') {
            content_start += 1;
        }
        if data.get(content_start) == Some(&b'\n') {
            content_start += 1;
        }
        let Some(end_rel) = data[content_start..]
            .windows(9)
            .position(|w| w == b"endstream")
        else {
            break;
        };
        let raw = &data[content_start..content_start + end_rel];
        let decoded = if dict.contains("/FlateDecode") {
            inflate_zlib(raw)
        } else {
            Some(raw.to_vec())
        };
        if let Some(decoded) = decoded {
            let content = String::from_utf8_lossy(&decoded);
            if content.contains("BT") && (content.contains("Tj") || content.contains("TJ")) {
                let mut in_paren = false;
                let mut current = String::new();
                let mut escaped = false;
                for ch in content.chars() {
                    if !in_paren {
                        if ch == '(' {
                            in_paren = true;
                            current.clear();
                        }
                        continue;
                    }
                    if escaped {
                        match ch {
                            'n' => current.push('\n'),
                            'r' => current.push('\n'),
                            't' => current.push('\t'),
                            '(' | ')' | '\\' => current.push(ch),
                            other => current.push(other),
                        }
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == ')' {
                        in_paren = false;
                        if !current.trim().is_empty() {
                            text.push_str(&current);
                            text.push(' ');
                        }
                    } else {
                        current.push(ch);
                    }
                    if text.len() > MAX_DOCUMENT_TEXT * 2 {
                        break;
                    }
                }
            }
        }
        cursor = content_start + end_rel + 9;
    }
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Extracts bounded plain text from a PDF or Office/OpenDocument file.
pub fn document_text(data: &[u8]) -> Option<String> {
    if data.starts_with(b"%PDF-") {
        return pdf_strings(data).map(|text| clean_text(&text));
    }
    if !data.starts_with(b"PK\x03\x04") {
        return None;
    }
    let members = zip_members(data);
    if members.is_empty() {
        return None;
    }
    let mut text = String::new();
    for (_, raw) in members {
        text.push_str(&strip_xml(&String::from_utf8_lossy(&raw)));
        text.push('\n');
    }
    let cleaned = clean_text(&text);
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_strip_and_entities() {
        let text = strip_xml("<w:p><w:t>Hello &amp; world</w:t></w:p>");
        assert!(clean_text(&text).contains("Hello & world"));
    }

    #[test]
    fn rejects_random_bytes() {
        assert!(document_text(b"not a document").is_none());
    }
}
