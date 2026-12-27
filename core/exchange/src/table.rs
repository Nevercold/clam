use crate::{Draft, Error, Import, UrlRule};

/// Column names used by browsers, Bitwarden, 1Password, KeePass and LastPass.
fn field(column: &str) -> Option<&'static str> {
    Some(match column.trim().to_lowercase().as_str() {
        "name" | "title" | "account" => "title",
        "username" | "login_username" | "user name" | "login name" | "login" => "username",
        "password" | "login_password" => "password",
        "url" | "urls" | "website" | "login_uri" | "web site" => "url",
        "totp" | "otpauth" | "login_totp" | "otp" | "one-time password" => "totp",
        "notes" | "note" | "extra" | "comments" => "notes",
        "folder" | "grouping" | "group" | "tags" => "tag",
        _ => return None,
    })
}

/// Columns that only describe the export itself.
const IGNORED: &[&str] = &[
    "type",
    "favorite",
    "fav",
    "reprompt",
    "archived",
    "httprealm",
    "formactionorigin",
    "guid",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
];

pub(crate) fn read(contents: &[u8]) -> Result<Import, Error> {
    let damaged = |e: csv::Error| Error::Damaged(e.to_string());
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(contents);
    let columns = reader.headers().map_err(damaged)?.clone();
    if !columns.iter().any(|c| field(c) == Some("password")) {
        return Err(Error::UnknownFormat);
    }

    let mut import = Import::default();
    for row in reader.records() {
        let row = row.map_err(damaged)?;
        let get = |name| {
            columns
                .iter()
                .zip(&row)
                .find(|(column, value)| field(column) == Some(name) && !value.is_empty())
                .map_or("", |(_, value)| value)
        };
        // Without quotes, a comma in a password moves everything after it to
        // another column. Nobody could tell what belongs where.
        let is_shifted = row.iter().skip(columns.len()).any(|v| !v.is_empty());
        if is_shifted || row.iter().all(str::is_empty) {
            import.skipped += 1;
            continue;
        }
        let url = get("url");
        let title = Some(get("title"))
            .filter(|title| !title.is_empty())
            .unwrap_or_else(|| host(url));
        let is_login = ["username", "password", "url", "totp"]
            .iter()
            .any(|name| !get(name).is_empty());
        let mut draft = Draft::new(if is_login { "login" } else { "note" }, title);
        for name in ["username", "password", "totp", "notes"] {
            draft.text(name, get(name));
        }
        for url in url.split([',', '\n']) {
            draft.url(url.trim(), UrlRule::ExactHost)?;
        }
        draft.tag(get("tag"));
        for (column, value) in columns.iter().zip(&row) {
            let name = column.trim();
            match field(name) {
                // Only one column of each kind has been used so far.
                Some(known) if value == get(known) => {}
                Some("url") => {
                    for url in value.split([',', '\n']) {
                        draft.url(url.trim(), UrlRule::ExactHost)?;
                    }
                }
                Some("tag") => draft.tag(value),
                None if IGNORED.contains(&name.to_lowercase().as_str()) => {}
                // It may be a PIN or the answer to a security question.
                _ => draft.custom(name, value, true)?,
            }
        }
        import.drafts.push(draft);
    }
    Ok(import)
}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use vault_state::cbor::Value;

    use super::*;

    fn text<'a>(draft: &'a Draft, name: &str) -> Option<&'a str> {
        let (_, value) = draft.fields.iter().find(|(n, _)| n == name)?;
        match value {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    #[test]
    fn browser_exports_are_read() {
        let file = "name,url,username,password,note\n\
                    ,https://mail.example.org/login,ada,\"a,\"\"b\",\n\
                    ,,,,\n";
        let import = read(file.as_bytes()).unwrap();
        assert_eq!((import.drafts.len(), import.skipped), (1, 1));
        let draft = &import.drafts[0];
        assert_eq!(text(draft, "title"), Some("mail.example.org"));
        assert_eq!(text(draft, "password"), Some("a,\"b"));
        assert_eq!(text(draft, "notes"), None);
    }

    #[test]
    fn unknown_columns_are_kept() {
        let file = "Title,Password,PIN,Favorite\nBank,x,1234,true\n";
        let import = read(file.as_bytes()).unwrap();
        let custom: Vec<_> = import.drafts[0]
            .fields
            .iter()
            .filter(|(name, _)| name.starts_with("custom."))
            .collect();
        assert_eq!(custom.len(), 1);
        let [_, _, hidden] = custom[0].1.clone().fields().unwrap();
        assert_eq!(hidden, Value::Uint(1));
    }

    #[test]
    fn nothing_is_lost_without_a_word() {
        let file = "name,title,username,password,url,login_uri,folder,tags\n\
                    Mail,Work mail,ada,a,b,c,d,e,f\n\
                    Mail,Work mail,ada,a,https://a.example,https://b.example,Work,Old,\n\
                    Mail,,ada,a\n\
                    Mail,Mail,ada,a,https://a.example,https://a.example,,\n";
        let import = read(file.as_bytes()).unwrap();
        // The password of the first one was `a,b`.
        assert_eq!((import.drafts.len(), import.skipped), (3, 1));
        let count = |draft: &Draft, prefix| {
            let names = draft.fields.iter().map(|(name, _)| name);
            names.filter(|name| name.starts_with(prefix)).count()
        };
        let kept = ["url.", "tag.", "custom."];
        let first = &import.drafts[0];
        assert_eq!(kept.map(|prefix| count(first, prefix)), [2, 2, 1]);
        assert_eq!(text(first, "title"), Some("Mail"));
        assert_eq!(kept.map(|p| count(&import.drafts[1], p)), [0, 0, 0]);
        assert_eq!(kept.map(|p| count(&import.drafts[2], p)), [1, 0, 0]);
    }

    #[test]
    fn other_tables_are_rejected() {
        assert!(matches!(
            read(b"date,amount\n2025-01-01,3\n"),
            Err(Error::UnknownFormat)
        ));
    }
}
