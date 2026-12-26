//! Browser-style Back / Forward navigation history for Twine tabs and Routing sub-pages.

const MAX_HISTORY_LEN: usize = 64;

/// A single navigable view state inside Twine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NavLocation {
    /// Top-level sidebar tab index (`0..=5`).
    pub tab: i32,
    /// Active sub-page inside Routing (`0..=3`, ignored on other tabs).
    pub routing_page: i32,
}

impl NavLocation {
    #[must_use]
    pub const fn new(tab: i32, routing_page: i32) -> Self {
        Self {
            tab,
            routing_page: if tab == 1 || tab == 6 || tab == 2 || tab == 5 {
                routing_page
            } else {
                0
            },
        }
    }
}

/// Bounded Back / Forward history stack supporting mouse `M4` / `M5` and `Alt+Left` / `Alt+Right`.
#[derive(Debug, Clone)]
pub struct NavHistory {
    stack: Vec<NavLocation>,
    index: usize,
    restoring: bool,
}

impl Default for NavHistory {
    fn default() -> Self {
        Self {
            stack: vec![NavLocation::default()],
            index: 0,
            restoring: false,
        }
    }
}

impl NavHistory {
    /// Records a user navigation event, deduplicating consecutive identical states
    /// and truncating any forward branch.
    pub fn push(&mut self, location: NavLocation) {
        if self.restoring {
            return;
        }
        if self.stack.get(self.index) == Some(&location) {
            return;
        }
        self.stack.truncate(self.index + 1);
        self.stack.push(location);
        if self.stack.len() > MAX_HISTORY_LEN {
            let overflow = self.stack.len() - MAX_HISTORY_LEN;
            self.stack.drain(0..overflow);
        }
        self.index = self.stack.len() - 1;
    }

    /// Steps backward one entry, returning the target location if available.
    pub fn go_back(&mut self) -> Option<NavLocation> {
        if self.index == 0 {
            return None;
        }
        self.index -= 1;
        self.stack.get(self.index).copied()
    }

    /// Steps forward one entry, returning the target location if available.
    pub fn go_forward(&mut self) -> Option<NavLocation> {
        if self.index + 1 >= self.stack.len() {
            return None;
        }
        self.index += 1;
        self.stack.get(self.index).copied()
    }

    /// Marks the history as restoring programmatic UI state so `changed` callbacks do not re-push.
    pub const fn set_restoring(&mut self, active: bool) {
        self.restoring = active;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn back_and_forward_follow_browser_semantics() {
        let mut h = NavHistory::default();
        assert_eq!(h.go_back(), None);
        assert_eq!(h.go_forward(), None);

        h.push(NavLocation::new(1, 0));
        h.push(NavLocation::new(1, 1));
        h.push(NavLocation::new(1, 1)); // duplicate ignored
        h.push(NavLocation::new(1, 2));

        assert_eq!(h.go_back(), Some(NavLocation::new(1, 1)));
        assert_eq!(h.go_back(), Some(NavLocation::new(1, 0)));
        assert_eq!(h.go_back(), Some(NavLocation::new(0, 0)));
        assert_eq!(h.go_back(), None);

        assert_eq!(h.go_forward(), Some(NavLocation::new(1, 0)));
        // Navigating to a new tab drops the remaining forward branch.
        h.push(NavLocation::new(5, 0));
        assert_eq!(h.go_forward(), None);
        assert_eq!(h.go_back(), Some(NavLocation::new(1, 0)));

        // Subscriptions (tab 6), Activity (tab 2), and Settings (tab 5) preserve sub-pages across Back/Forward.
        h.push(NavLocation::new(6, 1));
        h.push(NavLocation::new(2, 1));
        h.push(NavLocation::new(5, 1));
        h.push(NavLocation::new(5, 2));
        assert_eq!(h.go_back(), Some(NavLocation::new(5, 1)));
        assert_eq!(h.go_back(), Some(NavLocation::new(2, 1)));
        assert_eq!(h.go_back(), Some(NavLocation::new(6, 1)));
        assert_eq!(h.go_forward(), Some(NavLocation::new(2, 1)));
    }
}
