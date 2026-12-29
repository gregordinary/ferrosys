//! Sizing a filesystem to what goes in it: what every family's fit search shares.
//!
//! A family is normally told how large its filesystem is. Told instead to hold a particular
//! tree, it has the hardest thing to compute directly: how much room a filesystem has left
//! depends on how it is laid out, and how it is laid out follows from its size. The answer
//! is a fixed point, not a formula.
//!
//! So it is searched for, and the search is what this module holds. Everything that differs
//! between families stays with the family — what a candidate is measured in, where its
//! bounds are, what a probe does, and what it means when one fails — because each of those
//! is implemented differently rather than merely named the same. What is shared is the
//! bracket itself, and the one input a caller states.

/// Room to leave beyond what the source needs, when a filesystem is sized to fit one.
///
/// A fit search with no slack ends at a filesystem the source just fits in, with nothing left
/// in it — correct for an image that will only ever be read, and useless for one that will be
/// written to. This states how much must remain.
///
/// The measure is the room the finished filesystem leaves free, in whatever unit it accounts
/// for space in, and each family's `FormatPlan::fit` states the one it holds this to. For
/// ext, FAT, and exFAT it is the filesystem's own free count, in blocks or clusters: the
/// number `df` reports as *used* against *size*. A btrfs counts the room left for file data,
/// as `df` reports it, and an APFS container the blocks macOS lets any user write. Where a
/// family lays a second reservation over those same units rather than making a second claim
/// on them — as ext's super-user reservation does — the two add up, so a filesystem left a
/// fifth free under a 5% reservation leaves an unprivileged writer 15% of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum Slack {
    /// Nothing beyond the source: a filesystem that holds it, one unit less of which does not.
    #[default]
    None,
    /// At least this many bytes free, rounded up to whole allocation units.
    Bytes(u64),
    /// At least this share of the filesystem free, in hundredths of one percent — `2000`
    /// for a fifth, `150` for 1.5% — rounded up to whole allocation units.
    ///
    /// The share is of the whole filesystem rather than of the source, so it says what the
    /// finished image looks like rather than how far it was grown: at `2500` a quarter of
    /// the space is free whatever the source turned out to occupy. A share past
    /// [`MAX_SHARE`](Self::MAX_SHARE) is refused before any searching happens, by the
    /// family's own error.
    Share(u16),
}

impl Slack {
    /// The largest share a fit search will look for: 90%, in hundredths of one percent.
    ///
    /// At this share the filesystem is ten times the source it holds, and each further step
    /// toward a wholly empty filesystem multiplies the size again while the search works
    /// harder to find it. A size that far from what the contents need is a size to name
    /// rather than to search for.
    pub const MAX_SHARE: u16 = 9000;

    /// The fewest of `total` units that are at least `hundredths` hundredths of one percent
    /// of it: the share, rounded up. The product is carried in 128 bits so it exists for
    /// every count, and narrowing back is lossless because the share is bounded well below
    /// one.
    pub(crate) fn share_of(total: u64, hundredths: u16) -> u64 {
        (u128::from(total) * u128::from(hundredths)).div_ceil(10_000) as u64
    }

    /// The allocation units a filesystem of `total_units` must have free to satisfy this.
    ///
    /// The unit is the family's, and so is its size in bytes: a family whose free counter
    /// counts clusters passes its cluster size here, and a family that counts blocks passes
    /// its block size.
    pub(crate) fn required_free(self, total_units: u64, unit_bytes: u64) -> u64 {
        match self {
            Self::None => 0,
            Self::Bytes(bytes) => bytes.div_ceil(unit_bytes),
            Self::Share(hundredths) => Self::share_of(total_units, hundredths),
        }
    }

    /// The fewest units of which `used` can be taken and this still be left: the least total
    /// whose [`required_free`](Self::required_free) is no more than what `used` leaves of it.
    ///
    /// Compiled where the ext family is, whose search goes back below its own structures' steps.
    #[cfg(feature = "ext")]
    pub(crate) fn least_total(self, used: u64, unit_bytes: u64) -> u64 {
        match self {
            Self::None | Self::Bytes(_) => used.saturating_add(self.required_free(0, unit_bytes)),
            // What a share leaves of `n` units, rounded down as the share is rounded up, is at
            // least `used` from here on. The share is bounded below the whole.
            Self::Share(hundredths) => {
                let left = u128::from(10_000u16.saturating_sub(hundredths).max(1));
                let total = (u128::from(used) * 10_000).div_ceil(left);
                u64::try_from(total).unwrap_or(u64::MAX)
            }
        }
    }

    /// The share this asks for, if it is past what a search will look for.
    ///
    /// Returned rather than refused, because the refusal is a family's own error and this
    /// module names none of them.
    pub(crate) fn share_over_limit(self) -> Option<u16> {
        match self {
            Self::Share(hundredths) if hundredths > Self::MAX_SHARE => Some(hundredths),
            _ => None,
        }
    }
}

/// What one candidate size turned out to be.
///
/// The four failing arms exist because a search that climbs has to know which direction a
/// refusal points in. Reading an upward-closed refusal as "too small" is what makes a climb
/// step over the sizes that work, so a family states the direction rather than leaving the
/// bracket to infer one.
///
/// The arms are the verdicts a search can reach, not the ones a particular build happens to
/// emit, so a build carrying no family at all constructs none of them. The allowance is
/// scoped to exactly that build: with a family compiled in, an arm no search reaches is a
/// dead arm and is reported as one.
#[cfg_attr(
    not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    )),
    allow(dead_code)
)]
pub(crate) enum Probe<T, E> {
    /// The tree was placed and the slack was met. Carries whatever the family wants to keep
    /// from the attempt, so the winning candidate needs no second search to rebuild it.
    ///
    /// What it carries is the *probe's own* result. State a family keeps outside this — a
    /// tree every probe allocates into, say — belongs to whichever candidate ran last, which
    /// the bracket does not promise is this one.
    Fits(T),
    /// Placed, but with less room left than the slack asked for.
    Tight,
    /// Refused, and no smaller size would do better.
    TooSmall(E),
    /// Refused, and no *larger* size would do better either — the candidate is past the top
    /// of what this family accepts. Ends the climb rather than continuing it.
    ///
    /// btrfs has no such refusal: a larger filesystem takes longer chunks, so its search never
    /// constructs this.
    #[cfg_attr(
        not(any(feature = "ext", feature = "fat", feature = "exfat", feature = "apfs")),
        allow(dead_code)
    )]
    Exhausted(E),
    /// Refused for a reason no size changes. Ends the search outright.
    Impossible(E),
}

/// Why a range of counts gave no fit.
enum Miss<E> {
    /// A probe met [`Probe::Impossible`], which no count changes.
    Final(E),
    /// No count tried fits, with what the last probe refused for, if it said.
    Range(Option<E>),
}

/// A count in `floor ..= ceiling` that probes as [`Probe::Fits`], with the count one below it
/// proven not to: [`in_bands`] over a range with no steps in it.
#[cfg_attr(not(any(feature = "ext", feature = "apfs")), allow(dead_code))]
pub(crate) fn bracket<T, E, F>(floor: u64, ceiling: u64, probe: F) -> Result<(u64, T), Option<E>>
where
    F: FnMut(u64) -> Probe<T, E>,
{
    in_bands(floor, ceiling, [], probe)
}

/// A count in `floor ..= ceiling` that probes as [`Probe::Fits`], searched a band at a time.
///
/// Each of `steps` is the first count past a change in how the family lays a filesystem out,
/// ascending: a longer cluster, or a longer chunk. Past one, a filesystem can hold less than a
/// smaller one short of it, so a search over the whole range can climb past every size short of
/// the step that fits and settle on one many times larger. Between two steps a larger
/// filesystem holds what a smaller one does, give or take the rounding of its own structures.
/// So each band is searched whole before the next is asked anything, and the first that holds a
/// size has the answer. A step outside the range divides nothing.
///
/// A refusal no size changes ends the search in the band that met it. Otherwise the last band
/// says why nothing fits, since it is the one no larger size is left beyond; the error is
/// `None` where it was searched to its end without a fit and no probe had anything to say about
/// why, which the caller renders as its own "does not fit".
pub(crate) fn in_bands<T, E, F>(
    floor: u64,
    ceiling: u64,
    steps: impl IntoIterator<Item = u64>,
    mut probe: F,
) -> Result<(u64, T), Option<E>>
where
    F: FnMut(u64) -> Probe<T, E>,
{
    let mut low = floor;
    for step in steps {
        if step <= low || step > ceiling {
            continue;
        }
        match one_band(low, step - 1, &mut probe) {
            Ok(found) => return Ok(found),
            Err(Miss::Final(e)) => return Err(Some(e)),
            Err(Miss::Range(_)) => low = step,
        }
    }
    one_band(low, ceiling, &mut probe).map_err(|miss| match miss {
        Miss::Final(e) => Some(e),
        Miss::Range(e) => e,
    })
}

/// A count in one band that probes as [`Probe::Fits`], with the count one below it proven not
/// to, or `floor` itself.
///
/// Brackets by doubling and then bisects. It brackets rather than solving because fit is not
/// monotone in size for any family that has been measured: a filesystem one unit larger can
/// need one more unit of metadata and so have less room than the one below it. Both ends of
/// the bracket are established by probing, which is what makes the guarantee above true
/// whether or not the function is monotone.
///
/// **Every non-fitting verdict moves the floor, including in the bisection.** Moving the
/// ceiling on one would leave the ceiling naming a size that does not fit while the carried
/// value describes a larger one — and a caller that sizes a destination from the first and
/// writes the second has been handed two answers to one question.
fn one_band<T, E, F>(floor: u64, ceiling: u64, probe: &mut F) -> Result<(u64, T), Miss<E>>
where
    F: FnMut(u64) -> Probe<T, E>,
{
    if floor > ceiling {
        return Err(Miss::Range(None));
    }
    // `lo` is a count proven not to fit, and stays one below the floor until something is:
    // the floor itself is a candidate, not a value already ruled out.
    let mut lo = floor.saturating_sub(1);
    let mut candidate = floor;
    let (mut hi, mut fitted) = 'climb: loop {
        match probe(candidate) {
            Probe::Fits(value) => break (candidate, value),
            Probe::Impossible(e) => return Err(Miss::Final(e)),
            Probe::Exhausted(e) => {
                // Upward-closed: everything at or above `candidate` refuses this way, so
                // a fit — if there is one — lies strictly between the last count proven
                // too small and this candidate. The doubling can overshoot a window
                // narrower than one doubling, so the window is bisected rather than
                // surrendered: too-small raises the floor, another upward-closed refusal
                // lowers the ceiling, and only a window that closes empty returns the
                // refusal.
                let mut above = candidate;
                let mut refusal = e;
                loop {
                    if above - lo <= 1 {
                        return Err(Miss::Range(Some(refusal)));
                    }
                    let mid = lo + (above - lo) / 2;
                    match probe(mid) {
                        Probe::Fits(value) => break 'climb (mid, value),
                        Probe::Impossible(e) => return Err(Miss::Final(e)),
                        Probe::Exhausted(e) => {
                            above = mid;
                            refusal = e;
                        }
                        Probe::Tight | Probe::TooSmall(_) => lo = mid,
                    }
                }
            }
            Probe::Tight if candidate == ceiling => return Err(Miss::Range(None)),
            Probe::TooSmall(e) if candidate == ceiling => return Err(Miss::Range(Some(e))),
            Probe::Tight | Probe::TooSmall(_) => {
                lo = candidate;
                // Twice a count is more than it for every count but none, which a floor of
                // zero is.
                candidate = candidate.saturating_mul(2).max(1).min(ceiling);
            }
        }
    };

    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        match probe(mid) {
            Probe::Fits(value) => {
                hi = mid;
                fitted = value;
            }
            // Every other verdict moves the floor. See the note above: the alternative is a
            // returned size and a returned plan that describe different filesystems.
            _ => lo = mid,
        }
    }
    Ok((hi, fitted))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A probe that fits at or above `least`, within a domain of `..=top`.
    fn threshold(least: u64, top: u64) -> impl FnMut(u64) -> Probe<u64, &'static str> {
        move |n| {
            if n > top {
                Probe::Exhausted("past the top")
            } else if n >= least {
                Probe::Fits(n)
            } else {
                Probe::TooSmall("below the threshold")
            }
        }
    }

    #[test]
    fn a_fit_window_narrower_than_one_doubling_is_found_not_stepped_over() {
        // The climb doubles, so a window that opens and closes between two of its
        // candidates is one the climb itself never lands in: from 4 it steps to 8, and a
        // domain that fits only 5 and 6 answers 8 with the upward-closed refusal. That
        // refusal bounds the window rather than ending the search — the fit is between
        // the last too-small count and the refused one.
        for (least, top) in [(5u64, 6u64), (5, 5), (3, 3), (9, 11)] {
            let (n, carried) =
                bracket(1, 1 << 30, threshold(least, top)).expect("a size in the window fits");
            assert_eq!(n, least, "the smallest that fits, window {least}..={top}");
            assert_eq!(carried, least);
        }
        // And a window that is genuinely empty is the refusal, not a loop.
        let err = bracket(8, 1 << 30, threshold(5, 6)).expect_err("nothing at or above 8 fits");
        assert_eq!(err, Some("past the top"));
    }

    #[test]
    fn the_answer_is_the_smallest_that_fits_and_carries_that_probes_value() {
        for least in [1u64, 2, 7, 64, 1000, 65_537] {
            let (n, carried) = bracket(1, 1 << 30, threshold(least, u64::MAX)).expect("fits");
            assert_eq!(n, least, "the smallest that fits");
            assert_eq!(carried, least, "the value carried is the winning probe's");
        }
    }

    #[cfg(feature = "ext")]
    #[test]
    fn the_least_total_is_the_first_that_leaves_what_is_used() {
        let shares = [0, 1, 150, 2000, 3333, 5000, Slack::MAX_SHARE].map(Slack::Share);
        let bytes = [0, 1, 4096, 4097, 1 << 20].map(Slack::Bytes);
        for slack in shares.into_iter().chain(bytes).chain([Slack::None]) {
            for used in [0, 1, 2, 3, 7, 100, 4096, 99_999] {
                let leaves = |total: u64| {
                    total
                        .checked_sub(slack.required_free(total, 4096))
                        .is_some_and(|left| left >= used)
                };
                let total = slack.least_total(used, 4096);
                assert!(leaves(total), "{slack:?}, {used}: {total} is too few");
                assert!(
                    total == 0 || !leaves(total - 1),
                    "{slack:?}, {used}: {total} is more than it takes"
                );
            }
        }
    }

    /// A probe over bands: a count fits where the `least` of the band holding it is no more
    /// than the count.
    fn stepped(leasts: &[(u64, u64)]) -> impl FnMut(u64) -> Probe<u64, &'static str> + '_ {
        move |n| {
            let (_, least) = leasts
                .iter()
                .rev()
                .find(|(first, _)| *first <= n)
                .expect("a band holds every count");
            if n >= *least {
                Probe::Fits(n)
            } else {
                Probe::TooSmall("below the threshold")
            }
        }
    }

    #[test]
    fn a_fit_short_of_a_step_is_found_and_not_climbed_past() {
        // What fits from 90 to 99 takes 1,500 from 100 on. One range climbs 1, 2, 4 .. 64,
        // 128, and so on past the step; a band at a time answers 90.
        let bands = [(1, 90), (100, 1500)];
        assert_eq!(
            bracket(1, 1 << 20, stepped(&bands)).expect("fits").0,
            1500,
            "the range has to climb past the smaller answer, or the bands prove nothing"
        );
        for steps in [vec![100], vec![0, 1, 100, 1 << 40], vec![50, 100, 700]] {
            let (n, carried) = in_bands(1, 1 << 20, steps, stepped(&bands)).expect("fits");
            assert_eq!((n, carried), (90, 90));
        }
        // A band that holds nothing leaves the next one to answer.
        let bands = [(1, 200), (100, 1500)];
        assert_eq!(
            in_bands(1, 1 << 20, [100], stepped(&bands)).map(|(n, _)| n),
            Ok(1500)
        );
    }

    #[test]
    fn the_last_band_says_why_nothing_fits_and_a_final_refusal_ends_the_search() {
        let why = |low: Option<&'static str>, high: Option<&'static str>| {
            in_bands(1, 40, [20], |n| match if n < 20 { low } else { high } {
                Some(e) => Probe::<(), _>::TooSmall(e),
                None => Probe::Tight,
            })
        };
        assert_eq!(why(Some("low"), Some("high")), Err(Some("high")));
        assert_eq!(why(Some("low"), None), Err(None));
        let mut asked = 0;
        let r: Result<(u64, ()), _> = in_bands(1, 40, [20], |_| {
            asked += 1;
            Probe::Impossible("no size")
        });
        assert_eq!((r, asked), (Err(Some("no size")), 1));
    }

    #[test]
    fn a_floor_above_the_answer_is_the_answer() {
        // The floor is a candidate, not a value already ruled out: a tree whose contents
        // already exceed what it needs must not have the floor itself skipped.
        let (n, _) = bracket(100, 1 << 20, threshold(7, u64::MAX)).expect("fits");
        assert_eq!(n, 100);
    }

    #[test]
    fn a_ceiling_below_the_answer_reports_rather_than_returning_one_that_does_not_fit() {
        assert!(matches!(
            bracket(1, 50, threshold(51, u64::MAX)),
            Err(Some("below the threshold"))
        ));
        assert!(matches!(bracket(10, 5, threshold(1, u64::MAX)), Err(None)));
    }

    #[test]
    fn a_floor_of_none_climbs_from_it() {
        for least in [0u64, 1, 2, 5, 1000] {
            let (n, carried) = bracket(0, 1 << 30, threshold(least, u64::MAX)).expect("fits");
            assert_eq!((n, carried), (least, least));
        }
        assert!(matches!(
            bracket(0, 0, threshold(1, u64::MAX)),
            Err(Some("below the threshold"))
        ));
        assert!(matches!(
            bracket(0, 4, threshold(1, 0)),
            Err(Some("past the top"))
        ));
    }

    #[test]
    fn no_count_is_probed_twice() {
        // A probe is a whole layout, so one that is asked again is one laid out again.
        for (floor, ceiling, least, top) in [
            (1, 50, 51, u64::MAX),
            (10, 10, 11, u64::MAX),
            (1, 1 << 20, 700, u64::MAX),
            (3, 1 << 20, 9, 11),
            (1, 64, 1000, 40),
        ] {
            let mut asked = std::collections::BTreeSet::new();
            let mut answer = threshold(least, top);
            let _ = bracket(floor, ceiling, |n| {
                assert!(asked.insert(n), "{n} of {floor}..={ceiling}");
                answer(n)
            });
        }
        // And with nothing said of why, which the ceiling's own verdict decides.
        let mut asked = 0;
        let r: Result<(u64, ()), Option<()>> = bracket(5, 5, |_| {
            asked += 1;
            Probe::Tight
        });
        assert!(matches!(r, Err(None)));
        assert_eq!(asked, 1);
    }

    #[test]
    fn a_verdict_that_points_upward_ends_the_search_rather_than_climbing_past_it() {
        // Nothing in `..=40` fits and everything above 40 is out of the domain, so the climb
        // has to stop rather than run to the ceiling.
        assert!(matches!(
            bracket(1, 1 << 40, threshold(1000, 40)),
            Err(Some("past the top"))
        ));
    }

    #[test]
    fn a_refusal_no_size_changes_ends_the_search_at_once() {
        let mut probes = 0;
        let r: Result<(u64, u64), _> = bracket(1, 1 << 40, |_| {
            probes += 1;
            Probe::Impossible("nothing to do with the size")
        });
        assert!(matches!(r, Err(Some("nothing to do with the size"))));
        assert_eq!(
            probes, 1,
            "it does not climb through a refusal it cannot fix"
        );
    }

    #[test]
    fn the_size_one_below_the_answer_is_one_the_search_actually_probed() {
        // The guarantee is not just that the answer fits: it is that the answer is tight.
        // Recording every candidate is what shows the bisection closed rather than stopped.
        let mut seen: Vec<u64> = Vec::new();
        let (n, _) = bracket(1, 1 << 20, |c| {
            seen.push(c);
            if c >= 12_345 {
                Probe::Fits(c)
            } else {
                Probe::TooSmall("small")
            }
        })
        .expect("fits");
        assert_eq!(n, 12_345);
        assert!(seen.contains(&12_344), "one below the answer was probed");
    }

    #[test]
    fn a_share_is_the_fewest_units_that_meet_it_at_every_size() {
        // The product is carried in 128 bits, so a count near the top of the range is a
        // quarter of itself, rounded up, rather than an overflow.
        assert_eq!(Slack::share_of(u64::MAX, 2500), u64::MAX / 4 + 1);
        assert_eq!(Slack::share_of(1_000_000, 150), 15_000);
        assert_eq!(Slack::share_of(0, 9000), 0);
        // A fifth of 1,151 is 230.2 units, which 230 free would fall short of.
        assert_eq!(Slack::share_of(1_151, 2000), 231);
        for total in (0..2_000).chain([u64::from(u32::MAX), u64::MAX - 1, u64::MAX]) {
            for hundredths in [0, 1, 150, 2000, 2500, 3333, Slack::MAX_SHARE] {
                let units = Slack::share_of(total, hundredths);
                let asked = u128::from(total) * u128::from(hundredths);
                assert!(
                    u128::from(units) * 10_000 >= asked,
                    "{units} of {total} is short of {hundredths}"
                );
                assert!(
                    units == 0 || u128::from(units - 1) * 10_000 < asked,
                    "{units} of {total} is more than {hundredths} needs"
                );
            }
        }
    }

    #[test]
    fn bytes_round_up_to_whole_units_of_whatever_size() {
        // The same request in bytes is a different count of units per family, which is the
        // whole reason the unit is an argument.
        assert_eq!(Slack::Bytes(4097).required_free(0, 4096), 2);
        assert_eq!(Slack::Bytes(4097).required_free(0, 512), 9);
        assert_eq!(Slack::None.required_free(1_000, 4096), 0);
    }

    #[test]
    fn only_a_share_can_be_over_the_limit() {
        assert_eq!(Slack::Share(Slack::MAX_SHARE).share_over_limit(), None);
        assert_eq!(Slack::Share(9001).share_over_limit(), Some(9001));
        assert_eq!(Slack::Bytes(u64::MAX).share_over_limit(), None);
        assert_eq!(Slack::None.share_over_limit(), None);
    }
}
