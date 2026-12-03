//! Hosted file states and administrator actions (HOST-01).

use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Closed,
    Open,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Open,
    Pause,
    Resume,
    Close,
    Verify,
}

impl FileState {
    /// The new state and the `Event.log` ids written, in order (HOST-01 B-2 to
    /// B-5), or `None` when the action is not offered in this state (B-1).
    ///
    /// Close with clients connected logs 168 only once the last client has
    /// left (B-3); this table gives the sequence for an idle file.
    pub fn apply(self, action: Action) -> Option<(FileState, &'static [u16])> {
        use FileState::*;
        Some(match (self, action) {
            (Closed, Action::Open) => (Open, &[737, 184]),
            (Open, Action::Pause) => (Paused, &[739, 422]),
            (Paused, Action::Resume) => (Open, &[740, 426]),
            (Open | Paused, Action::Close) => (Closed, &[738, 168]),
            (Open | Paused, Action::Verify) => (Open, &[741, 168, 694, 687, 633, 184]),
            _ => return None,
        })
    }
}

/// Lists the `.fmp12` files of a database folder. Per B-9 ("automatically open
/// databases that are in the database folders") they all start open.
// ponytail: top level only; HOST-01 B-8 allows one level of subfolders.
pub fn scan(dir: &Path) -> io::Result<Vec<(String, FileState)>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let is_fmp12 = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("fmp12"));
        if is_fmp12
            && path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            files.push((name.to_string(), FileState::Open));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host01_t1_to_t6() {
        use Action::*;
        let open = FileState::Open;
        assert_eq!(
            open.apply(Pause),
            Some((FileState::Paused, &[739, 422][..]))
        );
        assert_eq!(
            FileState::Paused.apply(Resume),
            Some((open, &[740, 426][..]))
        );
        assert_eq!(
            open.apply(Close),
            Some((FileState::Closed, &[738, 168][..]))
        );
        assert_eq!(FileState::Closed.apply(Open), Some((open, &[737, 184][..])));
        assert_eq!(open.apply(Verify).map(|r| r.1.len()), Some(6));
        // B-1: what the console does not offer.
        assert_eq!(FileState::Closed.apply(Pause), None);
        assert_eq!(FileState::Closed.apply(Verify), None);
        assert_eq!(open.apply(Resume), None);
        assert_eq!(FileState::Paused.apply(Pause), None);
    }
}
