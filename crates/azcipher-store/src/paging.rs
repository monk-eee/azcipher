//! Deterministic paging over committed snapshots.
//!
//! A continuation marker is `<scope>:<position>`: name lists resume after a lowercased name
//! (so a name deleted between pages does not break the walk), version lists resume after a
//! version identifier in insertion order. Tokens from another list are rejected.

use azcipher_wire::{ContinuationToken, KeyVaultError, MaxResults, ObjectKind};

/// `maxresults` and `$skiptoken` for one list call.
#[derive(Clone, Debug, Default)]
pub struct PageRequest {
    pub max_results: Option<MaxResults>,
    pub token: Option<ContinuationToken>,
}

/// One page and the token for the next, if any.
#[derive(Clone, Debug)]
pub struct StorePage<T> {
    pub items: Vec<T>,
    pub next: Option<ContinuationToken>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Scope {
    Active(ObjectKind),
    Deleted(ObjectKind),
    Versions(ObjectKind),
    Issuers,
}

impl Scope {
    fn prefix(self) -> String {
        let letter = |kind| match kind {
            ObjectKind::Secret => 's',
            ObjectKind::Key => 'k',
            ObjectKind::Certificate => 'c',
        };
        match self {
            Self::Active(kind) => format!("a{}", letter(kind)),
            Self::Deleted(kind) => format!("d{}", letter(kind)),
            Self::Versions(kind) => format!("v{}", letter(kind)),
            Self::Issuers => "i".to_owned(),
        }
    }

    const fn sorted_by_name(self) -> bool {
        !matches!(self, Self::Versions(_))
    }
}

/// Pages `entries`, given in listing order with unique position keys.
pub(crate) fn paginate<T>(
    scope: Scope,
    request: &PageRequest,
    entries: Vec<(String, T)>,
) -> Result<StorePage<T>, KeyVaultError> {
    let start = match &request.token {
        None => 0,
        Some(token) => {
            let after = token
                .marker()
                .strip_prefix(&scope.prefix())
                .and_then(|rest| rest.strip_prefix(':'))
                .filter(|rest| !rest.is_empty())
                .ok_or_else(KeyVaultError::invalid_skip_token)?;
            if scope.sorted_by_name() {
                entries.partition_point(|(key, _)| key.as_str() <= after)
            } else {
                entries
                    .iter()
                    .position(|(key, _)| key == after)
                    .map(|index| index + 1)
                    .ok_or_else(KeyVaultError::invalid_skip_token)?
            }
        }
    };
    let limit = request.max_results.unwrap_or(MaxResults::DEFAULT).get() as usize;
    let mut rest = entries.into_iter().skip(start);
    let page: Vec<(String, T)> = rest.by_ref().take(limit).collect();
    let next = match (rest.next(), page.last()) {
        (Some(_), Some((key, _))) => Some(ContinuationToken::from_marker(&format!(
            "{}:{key}",
            scope.prefix()
        ))),
        _ => None,
    };
    Ok(StorePage {
        items: page.into_iter().map(|(_, item)| item).collect(),
        next,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(keys: &[&str]) -> Vec<(String, String)> {
        keys.iter()
            .map(|k| ((*k).to_owned(), (*k).to_owned()))
            .collect()
    }

    fn request(max: &str, token: Option<ContinuationToken>) -> PageRequest {
        PageRequest {
            max_results: Some(max.parse().unwrap()),
            token,
        }
    }

    #[test]
    fn walks_names_and_survives_a_deleted_marker() {
        let scope = Scope::Active(ObjectKind::Secret);
        let first = paginate(scope, &request("2", None), entries(&["a", "b", "c"])).unwrap();
        assert_eq!(first.items, ["a", "b"]);
        let token = first.next.unwrap();
        let second = paginate(
            scope,
            &request("2", Some(token.clone())),
            entries(&["a", "c"]),
        )
        .unwrap();
        assert_eq!(second.items, ["c"]);
        assert!(second.next.is_none());
    }

    #[test]
    fn rejects_tokens_from_another_list_or_a_vanished_version() {
        let token = ContinuationToken::from_marker("as:b");
        for scope in [
            Scope::Deleted(ObjectKind::Secret),
            Scope::Active(ObjectKind::Key),
            Scope::Issuers,
        ] {
            let error =
                paginate(scope, &request("1", Some(token.clone())), entries(&["a"])).unwrap_err();
            assert_eq!(error.message(), "Invalid skip token");
        }
        let version = ContinuationToken::from_marker("vs:gone");
        assert!(
            paginate(
                Scope::Versions(ObjectKind::Secret),
                &request("1", Some(version)),
                entries(&["x"])
            )
            .is_err()
        );
    }

    #[test]
    fn an_exact_final_page_has_no_next_link() {
        let page = paginate(Scope::Issuers, &request("2", None), entries(&["a", "b"])).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.next.is_none());
    }
}
