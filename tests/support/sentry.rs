//! Decodes Sentry envelopes captured by the loopback receiver.

use serde_json::Value;

use super::receiver::Received;

/// Returns every `event` item from every captured envelope in arrival order.
pub fn events(received: &[Received]) -> Result<Vec<Value>, serde_json::Error> {
    let mut events = Vec::new();
    for request in received
        .iter()
        .filter(|request| request.path.ends_with("/envelope/"))
    {
        for (kind, payload) in items(&request.body)? {
            if kind == "event" {
                events.push(serde_json::from_slice(payload)?);
            }
        }
    }
    Ok(events)
}

fn items(envelope: &[u8]) -> Result<Vec<(String, &[u8])>, serde_json::Error> {
    let mut rest = envelope;
    let _envelope_headers = take_line(&mut rest);
    let mut found = Vec::new();
    while let Some(line) = take_line(&mut rest) {
        if line.is_empty() {
            continue;
        }
        let headers: Value = serde_json::from_slice(line)?;
        let kind = headers["type"].as_str().unwrap_or_default().to_owned();
        let length = headers["length"]
            .as_u64()
            .and_then(|length| usize::try_from(length).ok());
        let payload = match length {
            Some(length) => {
                let (payload, after) = rest.split_at(length.min(rest.len()));
                rest = after;
                payload
            }
            None => take_line(&mut rest).unwrap_or_default(),
        };
        found.push((kind, payload));
    }
    Ok(found)
}

fn take_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    if rest.is_empty() {
        return None;
    }
    let end = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
    let line = &rest[..end];
    *rest = &rest[(end + 1).min(rest.len())..];
    Some(line)
}
