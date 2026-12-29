use crate::{Error, ServerAddress, server_info};

type Version = [u32; 3];

/// The newest version of the server at the time of this release.
const NEWEST: Version = [0, 1, 1];
/// All versions below have known security problems.
const SECURE: Version = [0, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerUpdate {
    /// This client knows no newer version.
    Current,
    Available,
    Urgent,
}

fn parse(version: &str) -> Option<Version> {
    let numbers = version.split(['-', '+']).next()?;
    let mut parts = numbers.split('.').map(|part| part.parse().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

fn compare(version: Version, newest: Version, secure: Version) -> ServerUpdate {
    if version < secure {
        ServerUpdate::Urgent
    } else if version < newest {
        ServerUpdate::Available
    } else {
        ServerUpdate::Current
    }
}

/// The version of a server, and whether it should be updated. This only helps
/// against forgotten updates, because a server can claim to be any version.
pub fn server_version(server: impl Into<ServerAddress>) -> Result<(String, ServerUpdate), Error> {
    let version = parse(&server_info(server)?.version).ok_or(Error::Response)?;
    let [major, minor, patch] = version;
    Ok((
        format!("{major}.{minor}.{patch}"),
        compare(version, NEWEST, SECURE),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn old_servers_are_noticed() {
        let update = |version| compare(parse(version).unwrap(), [1, 10, 0], [1, 9, 2]);
        assert_eq!(update("0.12.9"), ServerUpdate::Urgent);
        assert_eq!(update("1.9.1"), ServerUpdate::Urgent);
        assert_eq!(update("1.9.2"), ServerUpdate::Available);
        assert_eq!(update("1.10.0-beta.1"), ServerUpdate::Current);
        assert_eq!(update("1.10.0"), ServerUpdate::Current);
        assert_eq!(update("2.0.0+5"), ServerUpdate::Current);
        for text in ["", "1", "1.2", "1.2.x", "1.2.3.4", "-1.0.0"] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    /// Nobody can install a version that does not exist.
    #[test]
    fn the_newest_version_exists() {
        assert!(NEWEST <= parse(env!("CARGO_PKG_VERSION")).unwrap());
        assert!(SECURE <= NEWEST);
    }
}
