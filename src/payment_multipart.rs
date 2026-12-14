//! MessageBox's JSON profile of the upstream authenticated BRC-118 envelope.
use memchr::memmem::{Finder, find};

pub(crate) fn is_multipart(value: &str) -> bool {
    media_type(value).eq_ignore_ascii_case("multipart/form-data")
}

fn media_type(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

struct Part<'a> {
    name: &'a str,
    content_type: Option<&'a str>,
    body: &'a [u8],
}

pub(crate) struct PaymentParts<'a> {
    pub payment: &'a str,
    pub body: Option<&'a [u8]>,
}

fn boundary(content_type: &str) -> Option<&str> {
    let (media, parameter) = content_type.split_once(';')?;
    let (name, value) = parameter.trim().split_once('=')?;
    let value = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    if !media.trim_end().eq_ignore_ascii_case("multipart/form-data")
        || !name.eq_ignore_ascii_case("boundary")
        || !(1..=70).contains(&value.len())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,./:=?-".contains(&b))
    {
        return None;
    }
    Some(value)
}

fn part_name(disposition: &str) -> Option<&str> {
    let (kind, rest) = disposition.split_once(';')?;
    if !kind.eq_ignore_ascii_case("form-data") {
        return None;
    }
    let (key, quoted) = rest.trim_start().split_once('=')?;
    if !key.eq_ignore_ascii_case("name") {
        return None;
    }
    let (name, rest) = quoted.strip_prefix('"')?.split_once('"')?;
    if !rest.is_empty() {
        let (key, value) = rest.strip_prefix(';')?.trim_start().split_once('=')?;
        let value = value.strip_prefix('"')?.strip_suffix('"')?;
        if !key.eq_ignore_ascii_case("filename") || value.len() > 256 || value.contains('"') {
            return None;
        }
    }
    (1..=128).contains(&name.len()).then_some(name)
}

fn read_part<'a>(
    bytes: &'a [u8],
    delimiter: &Finder<'_>,
    length: usize,
) -> Option<(Part<'a>, &'a [u8], bool)> {
    let head = find(&bytes[..bytes.len().min(2052)], b"\r\n\r\n")?;
    let fields = std::str::from_utf8(&bytes[..head]).ok()?;
    let mut name = None;
    let mut content_type = None;
    for line in fields.split("\r\n") {
        if !line.bytes().all(|b| (32..=126).contains(&b)) {
            return None;
        }
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case("content-disposition") && name.is_none() {
            name = Some(part_name(value.trim())?);
        } else if key.eq_ignore_ascii_case("content-type") && content_type.is_none() {
            content_type = Some(value.trim());
        } else {
            return None;
        }
    }

    let body = &bytes[head + 4..];
    let (end, rest, final_part) = delimiter.find_iter(body).find_map(|end| {
        let rest = &body[end + length..];
        if let Some(next) = rest.strip_prefix(b"\r\n") {
            Some((end, next, false))
        } else {
            rest.strip_prefix(b"--").map(|next| (end, next, true))
        }
    })?;
    if final_part && !(rest.is_empty() || rest == b"\r\n") {
        return None;
    }
    Some((
        Part {
            name: name?,
            content_type,
            body: &body[..end],
        },
        rest,
        final_part,
    ))
}

/// Borrow the authenticated JSON parts. The transport bounds the outer body.
/// An ordinary unpaid form contains no reserved payment part.
pub(crate) fn parse<'a>(
    bytes: &'a [u8],
    content_type: &str,
) -> Result<Option<PaymentParts<'a>>, ()> {
    let boundary = boundary(content_type).ok_or(())?;
    if bytes == format!("--{boundary}--\r\n").as_bytes() {
        return Ok(None);
    }
    let delimiter = format!("\r\n--{boundary}");
    let finder = Finder::new(delimiter.as_bytes());
    let opening = format!("--{boundary}\r\n");
    let mut rest = bytes.strip_prefix(opening.as_bytes()).ok_or(())?;
    let mut payment = None;
    let mut body = None;
    let mut invalid = false;
    for _ in 0..128 {
        let (part, next, final_part) = read_part(rest, &finder, delimiter.len()).ok_or(())?;
        match part.name {
            "x-bsv-payment" => {
                let kind = part.content_type.ok_or(())?;
                let (media, charset) = kind.split_once(';').unwrap_or((kind, ""));
                if !media.eq_ignore_ascii_case("application/json")
                    || (!charset.is_empty()
                        && !charset.trim_start().eq_ignore_ascii_case("charset=utf-8"))
                {
                    return Err(());
                }
                invalid |= payment
                    .replace(std::str::from_utf8(part.body).map_err(|_| ())?)
                    .is_some();
            }
            "body" => {
                invalid |= !part.content_type.is_some_and(|value| {
                    let kind = media_type(value);
                    kind.eq_ignore_ascii_case("application/json")
                        || kind.to_ascii_lowercase().ends_with("+json")
                });
                invalid |= body.replace(part.body).is_some();
            }
            _ => invalid = true,
        }
        if final_part {
            return match payment {
                None => Ok(None),
                Some(_) if invalid => Err(()),
                Some(payment) => Ok(Some(PaymentParts { payment, body })),
            };
        }
        rest = next;
    }
    Err(())
}
