use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

/// What the host's own configuration says about who may sign in on it.
#[derive(Debug, PartialEq, Eq)]
pub struct Policy {
    new_account_groups: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum PolicyError {
    Io(io::Error),
    Syntax { line: usize },
    UnknownKey { line: usize },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Syntax { line } => write!(f, "line {line} is not `key = value`"),
            Self::UnknownKey { line } => write!(f, "line {line} sets an unknown key"),
        }
    }
}

impl Policy {
    /// A host without the file leaves the decision to the server.
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self {
                new_account_groups: None,
            }),
            Err(error) => Err(PolicyError::Io(error)),
        }
    }

    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let mut new_account_groups = None;
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(PolicyError::Syntax { line: index + 1 })?;
            match key.trim() {
                "new_account_groups" => {
                    new_account_groups = Some(
                        value
                            .split(|c: char| c.is_whitespace() || c == ',')
                            .filter(|group| !group.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    );
                }
                _ => return Err(PolicyError::UnknownKey { line: index + 1 }),
            }
        }
        Ok(Self { new_account_groups })
    }

    /// Whether the host decides for itself, so that the server is asked who the account is.
    pub fn host_decides(&self) -> bool {
        self.new_account_groups.is_some()
    }

    /// An account with a home directory on the host is not asked for a group. One without must
    /// be in a group named for new accounts, and groups the server did not tell count as none.
    pub fn admits(&self, has_home: bool, groups: Option<&[String]>) -> bool {
        match &self.new_account_groups {
            None => true,
            Some(_) if has_home => true,
            Some(allowed) => {
                groups.is_some_and(|groups| groups.iter().any(|group| allowed.contains(group)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_missing_file_leaves_the_decision_to_the_server() {
        let path = std::env::temp_dir().join(format!("pam-bacchus-missing-{}", std::process::id()));
        let policy = Policy::load(&path).unwrap();
        assert!(!policy.host_decides());
        assert!(policy.admits(false, None));
    }

    #[test]
    fn a_file_is_read() {
        let path = std::env::temp_dir().join(format!("pam-bacchus-policy-{}", std::process::id()));
        fs::write(&path, "new_account_groups = students\n").unwrap();
        let policy = Policy::load(&path);
        fs::remove_file(&path).unwrap();
        assert!(policy.unwrap().admits(false, Some(&groups(&["students"]))));
    }

    #[test]
    fn comments_and_blank_lines_say_nothing() {
        let policy = Policy::parse("# who may start here\n\n   \n").unwrap();
        assert!(!policy.host_decides());
        assert!(policy.admits(false, None));
    }

    #[test]
    fn groups_are_separated_by_blanks_or_commas() {
        for text in [
            "new_account_groups = first second",
            "new_account_groups=first,second",
            "  new_account_groups  =  first , second  ",
            "# heading\nnew_account_groups = first\tsecond\n",
        ] {
            let policy = Policy::parse(text).unwrap();
            assert!(policy.host_decides(), "{text:?}");
            assert!(policy.admits(false, Some(&groups(&["second"]))), "{text:?}");
            assert!(policy.admits(false, Some(&groups(&["other", "first"]))), "{text:?}");
            assert!(!policy.admits(false, Some(&groups(&["firstsecond"]))), "{text:?}");
        }
    }

    #[test]
    fn an_account_with_a_home_is_not_asked_for_a_group() {
        let policy = Policy::parse("new_account_groups = students").unwrap();
        assert!(policy.admits(true, Some(&groups(&["others"]))));
        assert!(policy.admits(true, Some(&[])));
        assert!(policy.admits(true, None));
    }

    #[test]
    fn an_account_without_a_home_needs_one_of_the_groups() {
        let policy = Policy::parse("new_account_groups = students").unwrap();
        assert!(policy.admits(false, Some(&groups(&["students"]))));
        assert!(!policy.admits(false, Some(&groups(&["others"]))));
        assert!(!policy.admits(false, Some(&[])));
    }

    #[test]
    fn groups_the_server_did_not_tell_admit_no_new_account() {
        let policy = Policy::parse("new_account_groups = students").unwrap();
        assert!(!policy.admits(false, None));
    }

    #[test]
    fn an_empty_list_admits_no_new_account() {
        let policy = Policy::parse("new_account_groups =").unwrap();
        assert!(policy.host_decides());
        assert!(policy.admits(true, None));
        assert!(!policy.admits(false, Some(&groups(&["students"]))));
    }

    #[test]
    fn a_misspelt_key_is_an_error_and_not_an_absent_policy() {
        assert!(matches!(
            Policy::parse("new_acount_groups = students"),
            Err(PolicyError::UnknownKey { line: 1 })
        ));
    }

    #[test]
    fn a_line_without_a_value_is_an_error() {
        assert!(matches!(
            Policy::parse("# heading\nnew_account_groups students"),
            Err(PolicyError::Syntax { line: 2 })
        ));
    }
}
