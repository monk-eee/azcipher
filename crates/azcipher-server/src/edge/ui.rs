//! The read-only vault browser behind `GET /ui` and `GET /ui/data.json` on the admin
//! listener ([spec §9]).
//!
//! The inventory is built field by field from allow-listed metadata: names, current versions,
//! enabled, managed and deleted state, key type, curve and operations, and certificate subject,
//! thumbprint and pending status. Secret values, private JWK members, PFX/PEM material and
//! tokens are never read into it. The page is static HTML with a script-free CSP; both
//! responses are `Cache-Control: no-store`.
//!
//! `azuniverse-ui` was not used: it returns an `axum` router and its script calls admin routes
//! (`/requests`, `/clock`, `/checkpoints`) that Azcipher does not serve.
//!
//! [spec §9]: https://github.com/monk-eee/azcipher/blob/main/docs/specs/azcipher.md#9-endpoints-tls-and-authentication

use super::store::EdgeService;
use azcipher_store::{
    DeletedView, ObjectView, PageRequest, Payload, Policy, StorePage, StoreResult, UnixMillis,
    VaultStore,
};
use azcipher_wire::{ObjectKind, VaultName};
use serde_json::{Map, Value, json};
use std::fmt::Write as _;
use std::future::Future;

/// Objects listed per vault, kind and state; the rest are only reported as truncated.
pub const MAX_LISTED: usize = 100;

/// `default-src 'none'` with inline styles only: no script, frame, form, or remote load.
pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
                       form-action 'none'; frame-ancestors 'none'";

const KINDS: [(ObjectKind, &str); 3] = [
    (ObjectKind::Secret, "secrets"),
    (ObjectKind::Key, "keys"),
    (ObjectKind::Certificate, "certificates"),
];

/// The masked inventory of every configured vault.
pub async fn inventory(service: &EdgeService) -> Value {
    let (store, now) = (service.store(), service.now());
    let mut vaults = Vec::new();
    for vault in service.vaults() {
        let mut entry = Map::new();
        entry.insert("name".into(), vault.as_str().into());
        for (kind, label) in KINDS {
            entry.insert(label.into(), section(store, vault, kind, now).await);
        }
        vaults.push(Value::Object(entry));
    }
    json!({ "vaults": vaults })
}

async fn section<S: VaultStore>(
    store: &S,
    vault: &VaultName,
    kind: ObjectKind,
    now: UnixMillis,
) -> Value {
    let active = collect(|page| async move { store.list(vault, kind, &page, now).await }).await;
    let deleted =
        collect(|page| async move { store.list_deleted(vault, kind, &page, now).await }).await;
    let (Some((active, active_more)), Some((deleted, deleted_more))) = (active, deleted) else {
        return json!({ "error": "unavailable" });
    };
    let mut items = Vec::with_capacity(active.len() + deleted.len());
    for view in &active {
        let mut item = summary(view);
        if kind == ObjectKind::Certificate {
            let pending = match store.get_pending(vault, &view.name, now).await {
                Ok(Ok(operation)) => serde_json::to_value(operation.status).ok(),
                _ => None,
            };
            item.insert("pending".into(), pending.unwrap_or(Value::Null));
        }
        items.push(Value::Object(item));
    }
    for DeletedView {
        object,
        scheduled_purge,
        ..
    } in &deleted
    {
        let mut item = summary(object);
        item.insert("deleted".into(), true.into());
        item.insert(
            "scheduled_purge".into(),
            scheduled_purge.unix_seconds().into(),
        );
        items.push(Value::Object(item));
    }
    json!({
        "active": active.len(),
        "deleted": deleted.len(),
        "truncated": active_more || deleted_more,
        "items": items,
    })
}

/// Pages through a listing, keeping at most [`MAX_LISTED`] items; `None` on any failure.
async fn collect<T, F, Fut>(mut fetch: F) -> Option<(Vec<T>, bool)>
where
    F: FnMut(PageRequest) -> Fut,
    Fut: Future<Output = StoreResult<StorePage<T>>>,
{
    let (mut items, mut page) = (Vec::new(), PageRequest::default());
    loop {
        let listed = fetch(page).await.ok()?.ok()?;
        let room = MAX_LISTED - items.len();
        let more = listed.items.len() > room;
        items.extend(listed.items.into_iter().take(room));
        match listed.next {
            Some(token) if !more && items.len() < MAX_LISTED => {
                page = PageRequest {
                    token: Some(token),
                    ..PageRequest::default()
                };
            }
            next => return Some((items, more || next.is_some())),
        }
    }
}

/// Allow-listed metadata of one object; the payload contributes public fields only.
fn summary(view: &ObjectView) -> Map<String, Value> {
    let record = &view.record;
    let mut item = Map::new();
    item.insert("name".into(), view.name.as_str().into());
    item.insert("version".into(), record.version.to_string().into());
    item.insert(
        "enabled".into(),
        record.attributes.enabled.unwrap_or(true).into(),
    );
    item.insert("managed".into(), record.managed.into());
    item.insert("updated".into(), record.updated.unix_seconds().into());
    match &record.payload {
        Payload::Secret(_) => {
            item.insert("content_type".into(), record.content_type.clone().into());
        }
        Payload::Key(jwk) => {
            item.insert("kty".into(), public(&jwk.kty));
            item.insert("crv".into(), public(&jwk.crv));
            item.insert("key_ops".into(), public(&jwk.key_ops));
        }
        Payload::Certificate(material) => {
            let subject = match &view.policy {
                Some(Policy::Certificate(policy)) => policy
                    .x509_props
                    .as_ref()
                    .and_then(|props| props.subject.clone()),
                _ => None,
            };
            item.insert("subject".into(), subject.into());
            item.insert("x5t".into(), public(&material.x5t));
        }
    }
    item
}

fn public<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

/// The static page for `status` (the `/status` body) and an [`inventory`].
pub fn render(status: &Value, inventory: &Value) -> String {
    let mut html = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>azcipher admin</title><style>\
         body{font:14px system-ui,sans-serif;margin:2em;color:#1b1b1b}\
         table{border-collapse:collapse;margin:.5em 0 1.5em}\
         th,td{border:1px solid #ccc;padding:.25em .6em;text-align:left}\
         th{background:#f3f3f3}.muted{color:#777}code{font-size:12px}\
         </style></head><body><h1>azcipher</h1>\
         <p class=\"muted\">Read-only, masked view. Secret values and private key material are \
         never shown. Local storage is not encrypted at rest.</p><table>",
    );
    for field in [
        "version",
        "ready",
        "clock_unix_ms",
        "uptime_seconds",
        "auth",
        "authz",
        "sku",
        "storage",
        "tls",
        "test_clock",
        "fault_injection",
        "data_url",
    ] {
        if let Some(value) = status.get(field) {
            let _ = write!(
                html,
                "<tr><th>{field}</th><td>{}</td></tr>",
                escape(&plain(value))
            );
        }
    }
    html.push_str("</table>");
    for vault in inventory["vaults"].as_array().into_iter().flatten() {
        let _ = write!(html, "<h2>Vault {}</h2>", escape(&plain(&vault["name"])));
        for (_, label) in KINDS {
            vault_section(&mut html, label, &vault[label]);
        }
    }
    html.push_str("</body></html>\n");
    html
}

fn vault_section(html: &mut String, label: &str, section: &Value) {
    if section.get("error").is_some() {
        let _ = write!(html, "<h3>{label}</h3><p>unavailable</p>");
        return;
    }
    let _ = write!(
        html,
        "<h3>{label}: {} active, {} deleted{}</h3>",
        plain(&section["active"]),
        plain(&section["deleted"]),
        if section["truncated"] == true {
            " (truncated)"
        } else {
            ""
        }
    );
    let columns: &[&str] = match label {
        "keys" => &[
            "name", "version", "kty", "crv", "key_ops", "enabled", "deleted",
        ],
        "certificates" => &[
            "name", "version", "subject", "x5t", "pending", "enabled", "deleted",
        ],
        _ => &[
            "name",
            "version",
            "content_type",
            "managed",
            "enabled",
            "deleted",
        ],
    };
    html.push_str("<table>");
    row(
        html,
        "th",
        &columns.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>(),
    );
    for item in section["items"].as_array().into_iter().flatten() {
        let cells: Vec<String> = columns
            .iter()
            .map(|column| match (*column, &item[*column]) {
                ("deleted", Value::Null) => "false".to_owned(),
                (_, value) => plain(value),
            })
            .collect();
        row(html, "td", &cells);
    }
    html.push_str("</table>");
}

fn row(html: &mut String, cell: &str, values: &[String]) {
    html.push_str("<tr>");
    for value in values {
        let _ = write!(html, "<{cell}>{}</{cell}>", escape(value));
    }
    html.push_str("</tr>");
}

fn plain(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(plain).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendering_escapes_markup_from_stored_metadata() {
        let inventory = json!({"vaults": [{
            "name": "default",
            "secrets": {"active": 0, "deleted": 0, "truncated": false, "items": []},
            "keys": {"error": "unavailable"},
            "certificates": {"active": 1, "deleted": 0, "truncated": true, "items": [
                {"name": "c", "subject": "CN=<script>alert(1)</script>", "pending": null}
            ]},
        }]});
        let html = render(&json!({"version": "0.1.0", "ready": true}), &inventory);
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("CN=&lt;script&gt;"), "{html}");
        assert!(html.contains("<h3>keys</h3><p>unavailable</p>"), "{html}");
        assert!(html.contains("1 active, 0 deleted (truncated)"), "{html}");
    }
}
