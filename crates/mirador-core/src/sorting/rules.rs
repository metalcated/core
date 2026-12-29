//! What the user wants in Focused and in Other (`settings::Settings::inbox_sorting`): how
//! strict the sorting is, and which kinds of mail go to Other. Only for an inbox divided so
//! that is sorted on this device; every other one is sorted by the default rules
//! (`Settings::sorting_rules`), which are how all were before there was a choice.

use serde::{Deserialize, Serialize};

/// How strict Focused is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    /// Only plain offers and newsletters go to Other, and nothing from anyone the account
    /// wrote to.
    Relaxed,
    /// Focused has people the account wrote to or works with, and a system's codes and
    /// alerts; anyone else is in Other.
    Strict,
    /// Newsletters, offers and mailing lists go to Other. Also what a strength this version
    /// does not know is taken for.
    #[default]
    #[serde(other)]
    Balanced,
}

/// A kind of mail with a switch of its own: whether it goes to Other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Newsletters,
    /// Mail sent in bulk that sells something.
    Promotions,
    /// Mail sent to a list, and services' notifications of a project.
    Lists,
    /// Receipts, orders and deliveries.
    Receipts,
}

impl Kind {
    pub const ALL: [Kind; 4] = [
        Kind::Newsletters,
        Kind::Promotions,
        Kind::Lists,
        Kind::Receipts,
    ];
}

/// The strength, and the kinds set otherwise than it has them: those stay as they were set
/// when the strength changes, and the rest follow it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    #[serde(skip_serializing_if = "is_balanced")]
    strength: Strength,
    #[serde(skip_serializing_if = "Option::is_none")]
    newsletters: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    promotions: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lists: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipts: Option<bool>,
}

fn is_balanced(strength: &Strength) -> bool {
    *strength == Strength::Balanced
}

impl Rules {
    pub fn of(strength: Strength) -> Self {
        Self {
            strength,
            ..Self::default()
        }
    }

    pub fn strength(&self) -> Strength {
        self.strength
    }

    /// Changes the strength. A kind the user set stays as it is, but one that is now as the
    /// strength has it by itself follows the strength from here on.
    pub fn set_strength(&mut self, strength: Strength) {
        self.strength = strength;
        for kind in Kind::ALL {
            if let Some(on) = *self.own(kind) {
                self.set(kind, on);
            }
        }
    }

    /// Whether mail of this kind goes to Other.
    pub fn takes(&self, kind: Kind) -> bool {
        let own = match kind {
            Kind::Newsletters => self.newsletters,
            Kind::Promotions => self.promotions,
            Kind::Lists => self.lists,
            Kind::Receipts => self.receipts,
        };
        own.unwrap_or(by_itself(self.strength, kind))
    }

    pub fn set(&mut self, kind: Kind, on: bool) {
        let usual = by_itself(self.strength, kind);
        *self.own(kind) = (on != usual).then_some(on);
    }

    /// Whether they are the rules every inbox was sorted by before there was a choice.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn own(&mut self, kind: Kind) -> &mut Option<bool> {
        match kind {
            Kind::Newsletters => &mut self.newsletters,
            Kind::Promotions => &mut self.promotions,
            Kind::Lists => &mut self.lists,
            Kind::Receipts => &mut self.receipts,
        }
    }
}

/// Whether a strength puts a kind in Other until the user says otherwise.
fn by_itself(strength: Strength, kind: Kind) -> bool {
    match kind {
        Kind::Newsletters | Kind::Promotions => true,
        Kind::Lists => strength != Strength::Relaxed,
        Kind::Receipts => strength == Strength::Strict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn takes(rules: &Rules) -> [bool; 4] {
        Kind::ALL.map(|kind| rules.takes(kind))
    }

    #[test]
    fn a_kind_follows_the_strength_until_it_is_set() {
        let mut rules = Rules::default();
        assert_eq!(takes(&rules), [true, true, true, false]);
        rules.set_strength(Strength::Relaxed);
        assert_eq!(takes(&rules), [true, true, false, false]);
        rules.set_strength(Strength::Strict);
        assert_eq!(takes(&rules), [true; 4]);
        // Set otherwise: it stays, whatever the strength.
        rules.set(Kind::Newsletters, false);
        for strength in [Strength::Balanced, Strength::Relaxed, Strength::Strict] {
            rules.set_strength(strength);
            assert!(!rules.takes(Kind::Newsletters));
        }
        // Set back: as the strength has it, and the same rules as if never touched.
        rules.set(Kind::Newsletters, true);
        assert_eq!(rules, Rules::of(Strength::Strict));
        rules.set_strength(Strength::Balanced);
        assert!(rules.is_default());
        // Set on Balanced, and what Strict has by itself: no longer the user's own there.
        rules.set(Kind::Receipts, true);
        assert!(!rules.is_default());
        rules.set_strength(Strength::Strict);
        assert_eq!(rules, Rules::of(Strength::Strict));
    }

    #[test]
    fn the_default_rules_are_kept_as_nothing_and_unknown_ones_as_balanced() {
        assert_eq!(serde_json::to_string(&Rules::default()).unwrap(), "{}");
        let mut rules = Rules::of(Strength::Strict);
        rules.set(Kind::Lists, false);
        let kept = serde_json::to_string(&rules).unwrap();
        assert_eq!(kept, r#"{"strength":"strict","lists":false}"#);
        assert_eq!(serde_json::from_str::<Rules>(&kept).unwrap(), rules);
        let later = r#"{"strength":"fierce","later":1}"#;
        assert!(serde_json::from_str::<Rules>(later).unwrap().is_default());
    }
}
