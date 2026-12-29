//! The clock that wrote a volume's times: what zone it was set to, and how far it was out.
//!
//! A FAT volume records the date and time a clock on the wall showed, and nothing of where the
//! wall was. An exFAT entry has a byte for that and may leave it empty. [`WriterClock`] is how a
//! caller who knows says so, and what turns such a time into an instant.
//!
//! The rule form of a zone is the one POSIX.1-2024 documents for the `TZ` environment variable,
//! in section 8.3 of its Base Definitions, with the signed hours of RFC 9636, section 3.3.2.

use core::str::FromStr;

use crate::time::{Civil, ClockDoubt, DosTimestamp, SECS_PER_DAY, Timestamp};

/// The clock that wrote the times of a FAT or exFAT volume.
///
/// The default is a clock set to UTC and right, which reads each time as it stands.
///
/// ```
/// use ferrosys::WriterClock;
///
/// // A camera set to the time of Paris, and found to be 90 seconds ahead.
/// let clock = WriterClock::new()
///     .zone("CET-1CEST,M3.5.0,M10.5.0/3".parse()?)
///     .ahead(90);
/// # let _ = clock;
/// # Ok::<(), ferrosys::ClockZoneError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct WriterClock {
    /// The zone the clock was set to. It is applied to a time the volume records no zone for:
    /// every FAT one, and an exFAT one whose zone byte is not marked valid.
    pub zone: ClockZone,
    /// How many seconds the clock was ahead of the right time, negative where it was behind. It
    /// is taken from every time the clock wrote, whether or not the volume records its zone.
    pub ahead: i64,
}

impl WriterClock {
    /// A clock set to UTC, and right.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            zone: ClockZone::UTC,
            ahead: 0,
        }
    }

    /// Take the clock to have been set to `zone`.
    #[must_use]
    pub const fn zone(mut self, zone: ClockZone) -> Self {
        self.zone = zone;
        self
    }

    /// Take the clock to have been `seconds` ahead of the right time, or behind it where that is
    /// negative.
    #[must_use]
    pub const fn ahead(mut self, seconds: i64) -> Self {
        self.ahead = seconds;
        self
    }

    /// The instant at which the clock showed `stamp`, which the volume records no zone for, and
    /// what is in doubt about that.
    ///
    /// The zone comes first: a clock changes to summer time by what it shows itself, right or
    /// not. A field wholly zero is one no clock wrote, and is what it is with no clock named.
    pub(crate) fn instant(&self, stamp: DosTimestamp) -> (Timestamp, Option<ClockDoubt>) {
        let shown = stamp.decode();
        if stamp == DosTimestamp::default() {
            return (shown, None);
        }
        let (secs, doubt) = self.zone.instant(shown.secs);
        (self.corrected(secs, shown.nanos), doubt)
    }

    /// The instant at which the clock showed `stamp`, which the volume records as `minutes`
    /// ahead of UTC. A field wholly zero is one no clock wrote, and only the zone is applied.
    #[cfg(feature = "exfat")]
    pub(crate) fn instant_in(&self, stamp: DosTimestamp, minutes: i32) -> Timestamp {
        let shown = stamp.decode();
        let secs = shown.secs.saturating_sub(i64::from(minutes) * 60);
        if stamp == DosTimestamp::default() {
            return Timestamp { secs, ..shown };
        }
        self.corrected(secs, shown.nanos)
    }

    const fn corrected(&self, secs: i64, nanos: u32) -> Timestamp {
        Timestamp {
            secs: secs.saturating_sub(self.ahead),
            nanos,
        }
    }
}

/// The zone a clock was set to: an offset from UTC, or two and the rule for changing between
/// them.
///
/// It is read from text, in one of two forms:
///
/// - `+01:00` or `-03:30`: hours and minutes ahead of UTC, or behind it.
/// - A POSIX `TZ` rule, such as `CET-1CEST,M3.5.0,M10.5.0/3`. **Its sign is the other way
///   round:** the offset is what is added to the local time to give UTC, so `CET-1` is an hour
///   ahead. The rule is applied to every year. The names in it are read and not kept.
///
/// ```
/// use ferrosys::ClockZone;
///
/// let fixed: ClockZone = "+01:00".parse()?;
/// assert_eq!(fixed, "CET-1".parse()?);
/// // Summer time with no rule for when it is in force says too little.
/// assert!("CET-1CEST".parse::<ClockZone>().is_err());
/// # Ok::<(), ferrosys::ClockZoneError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ClockZone {
    /// Seconds ahead of UTC, in standard time.
    standard: i32,
    summer: Option<Summer>,
}

/// Summer time, and when it is in force.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Summer {
    /// Seconds ahead of UTC.
    offset: i32,
    /// When it begins, by a clock on standard time.
    begins: Change,
    /// When it ends, by a clock on summer time.
    ends: Change,
}

/// A change of the clock, in any year.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Change {
    day: Day,
    /// Seconds from the midnight the day begins with, which may be before it or days after.
    at: i32,
}

/// A day of any year, in the three forms the rule has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Day {
    /// `Jn`: day `n` of a year of 365 days, 1 to 365, February 29 never counted.
    Uncounted(u16),
    /// `n`: day `n` from 0 to 365, February 29 counted.
    Counted(u16),
    /// `Mm.n.d`: weekday `d`, Sunday being 0, of week `n` of month `m`, week 5 being the last.
    Weekday { month: u8, week: u8, weekday: u8 },
}

/// Why a text is no [`ClockZone`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("{fault}")]
#[non_exhaustive]
pub struct ClockZoneError {
    /// What is wrong with it.
    pub fault: &'static str,
}

impl ClockZone {
    /// UTC.
    pub const UTC: Self = Self {
        standard: 0,
        summer: None,
    };

    /// The instant at which a clock in the zone showed `shown`, seconds past the epoch as though
    /// it were UTC, and what is in doubt about that.
    ///
    /// A time shown twice is the first of the two. A time never shown is by the offset in force
    /// before the change, which is what a clock not yet put forward shows. A midnight that a
    /// change repeats or skips is so read as where its day begins.
    fn instant(&self, shown: i64) -> (i64, Option<ClockDoubt>) {
        let standard = shown - i64::from(self.standard);
        let Some(summer) = &self.summer else {
            return (standard, None);
        };
        let summery = shown - i64::from(summer.offset);
        match (
            !summer.in_force(standard, self.standard),
            summer.in_force(summery, self.standard),
        ) {
            (true, false) => (standard, None),
            (false, true) => (summery, None),
            (true, true) => (standard.min(summery), Some(ClockDoubt::Ambiguous)),
            (false, false) => (standard.max(summery), Some(ClockDoubt::Impossible)),
        }
    }
}

impl Summer {
    /// Whether summer time is in force at the instant `at`, in a zone `standard` seconds ahead
    /// of UTC without it.
    ///
    /// A year's summer runs from its beginning to its end, which is the next year's where this
    /// year's comes first. A change may be a week either side of the year it is of, so the years
    /// around `at` are asked as well.
    fn in_force(&self, at: i64, standard: i32) -> bool {
        let begins = |year| self.begins.shown(year) - i64::from(standard);
        let ends = |year| self.ends.shown(year) - i64::from(self.offset);
        let year = Civil::at_secs(at).year;
        (year - 2..=year + 1).any(|year| {
            let from = begins(year);
            let until = Some(ends(year)).filter(|&end| end >= from);
            (from..until.unwrap_or_else(|| ends(year + 1))).contains(&at)
        })
    }
}

impl Change {
    /// What the clock shows at the change in `year`, in seconds past the epoch as though it were
    /// UTC.
    fn shown(&self, year: i64) -> i64 {
        let day = match self.day {
            Day::Uncounted(n) => {
                let leap = first_of(year + 1, 1) - first_of(year, 1) == 366;
                first_of(year, 1) + i64::from(n) - i64::from(!(leap && n >= 60))
            }
            Day::Counted(n) => first_of(year, 1) + i64::from(n),
            Day::Weekday {
                month,
                week,
                weekday,
            } => {
                let first = first_of(year, month);
                let next = match month {
                    12 => first_of(year + 1, 1),
                    _ => first_of(year, month + 1),
                };
                // Day 0 of the epoch was a Thursday, which is weekday 4.
                let ahead = (i64::from(weekday) - (first + 4)).rem_euclid(7);
                let day = first + ahead + 7 * (i64::from(week) - 1);
                if day < next { day } else { day - 7 }
            }
        };
        day * SECS_PER_DAY + i64::from(self.at)
    }
}

/// The first of `month` in `year`, in days past the epoch.
fn first_of(year: i64, month: u8) -> i64 {
    let first = Civil {
        year,
        month: u32::from(month),
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    first.to_secs() / SECS_PER_DAY
}

impl FromStr for ClockZone {
    type Err = ClockZoneError;

    fn from_str(text: &str) -> Result<Self, ClockZoneError> {
        let mut rest = Rest(text.as_bytes());
        if let [b'+' | b'-', ..] = rest.0 {
            return fixed(rest.0);
        }
        let named = rest.name();
        // A place's name begins as a zone's own does.
        if matches!(rest.0, [b'/' | b'_', ..]) {
            return Err(refused(
                "a place is named, and not the rule its clocks follow",
            ));
        }
        named?;
        let standard = -rest.offset("the name has no offset after it")?;
        if rest.0.is_empty() {
            return Ok(Self {
                standard,
                summer: None,
            });
        }
        rest.name()?;
        let offset = match rest.0 {
            [] | [b',', ..] => standard + 3600,
            _ => -rest.offset("the offset of summer time is no number of hours")?,
        };
        if rest.0.is_empty() {
            return Err(refused("nothing says when summer time begins and ends"));
        }
        let begins = rest.change()?;
        let ends = rest.change()?;
        if !rest.0.is_empty() {
            return Err(refused("something follows the end of the rule"));
        }
        Ok(Self {
            standard,
            summer: Some(Summer {
                offset,
                begins,
                ends,
            }),
        })
    }
}

const fn refused(fault: &'static str) -> ClockZoneError {
    ClockZoneError { fault }
}

/// The zone `+HH:MM` or `-HH:MM` is.
fn fixed(text: &[u8]) -> Result<ClockZone, ClockZoneError> {
    let digit = |b: u8| b.is_ascii_digit().then(|| i32::from(b - b'0'));
    let two = |tens, ones| Some(digit(tens)? * 10 + digit(ones)?);
    let minutes = match *text {
        [_, h, hh, b':', m, mm] => two(h, hh)
            .zip(two(m, mm))
            .filter(|&(hours, minutes)| hours < 24 && minutes < 60)
            .map(|(hours, minutes)| hours * 60 + minutes),
        _ => None,
    }
    .ok_or(refused("the offset is not hours and minutes, as +01:00 is"))?;
    Ok(ClockZone {
        standard: if text[0] == b'-' { -minutes } else { minutes } * 60,
        summer: None,
    })
}

/// What is left of a rule being read.
struct Rest<'t>(&'t [u8]);

impl Rest<'_> {
    /// Go past `byte`, where it is next.
    fn take(&mut self, byte: u8) -> bool {
        let next = self.0.first() == Some(&byte);
        if next {
            self.0 = &self.0[1..];
        }
        next
    }

    /// Go past the bytes that `is` says are of a kind, and say how many they were.
    fn run(&mut self, is: impl Fn(u8) -> bool) -> usize {
        let len = self.0.iter().take_while(|&&b| is(b)).count();
        self.0 = &self.0[len..];
        len
    }

    /// Go past a name: three letters or more, or as many letters, digits and signs in `<>`.
    fn name(&mut self) -> Result<(), ClockZoneError> {
        let (len, closed) = if self.take(b'<') {
            let len = self.run(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-');
            (len, self.take(b'>'))
        } else {
            (self.run(|b| b.is_ascii_alphabetic()), true)
        };
        if len < 3 || !closed {
            return Err(refused(
                "a zone's name is three letters or more, or is written between < and >",
            ));
        }
        Ok(())
    }

    /// A number of `min` to `max`.
    fn number(&mut self, min: i32, max: i32) -> Option<i32> {
        let mut value = None;
        while let [digit @ b'0'..=b'9', rest @ ..] = self.0 {
            let digit = i32::from(digit - b'0');
            value = Some((value.unwrap_or(0) * 10 + digit).min(max + 1));
            self.0 = rest;
        }
        value.filter(|value| (min..=max).contains(value))
    }

    /// `hh[:mm[:ss]]` after a sign or none, in seconds, of at most `hours` hours.
    fn seconds(&mut self, hours: i32) -> Option<i32> {
        let negative = self.take(b'-');
        if !negative {
            self.take(b'+');
        }
        let mut seconds = self.number(0, hours)? * 3600;
        for unit in [60, 1] {
            if !self.take(b':') {
                break;
            }
            seconds += self.number(0, 59)? * unit;
        }
        Some(if negative { -seconds } else { seconds })
    }

    /// What is added to a local time to give UTC, which is refused as `missing` where it is not
    /// there.
    fn offset(&mut self, missing: &'static str) -> Result<i32, ClockZoneError> {
        if !matches!(self.0, [b'+' | b'-' | b'0'..=b'9', ..]) {
            return Err(refused(missing));
        }
        self.seconds(24).ok_or(refused(
            "an offset is at most 24 hours, as hh, hh:mm or hh:mm:ss",
        ))
    }

    /// A comma, and the change `date[/time]` after it.
    fn change(&mut self) -> Result<Change, ClockZoneError> {
        if !self.take(b',') {
            return Err(refused("summer time needs two dates, each after a comma"));
        }
        let day = self.day().ok_or(refused(
            "a date is Mm.w.d, Jn or n: week 1 to 5 and weekday 0 to 6 of a month, or a day of the \
             year",
        ))?;
        let at = if self.take(b'/') {
            self.seconds(167).ok_or(refused(
                "the time of a change is at most 167 hours, as hh:mm:ss",
            ))?
        } else {
            2 * 3600
        };
        Ok(Change { day, at })
    }

    fn day(&mut self) -> Option<Day> {
        if self.take(b'M') {
            let month = self.number(1, 12)? as u8;
            let week = self.take(b'.').then(|| self.number(1, 5))?? as u8;
            let weekday = self.take(b'.').then(|| self.number(0, 6))?? as u8;
            return Some(Day::Weekday {
                month,
                week,
                weekday,
            });
        }
        if self.take(b'J') {
            return Some(Day::Uncounted(self.number(1, 365)? as u16));
        }
        Some(Day::Counted(self.number(0, 365)? as u16))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARIS: &str = "CET-1CEST,M3.5.0,M10.5.0/3";

    fn zone(text: &str) -> ClockZone {
        text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn secs(year: i64, month: u32, day: u32, hour: u32, minute: u32) -> i64 {
        Civil {
            year,
            month,
            day,
            hour,
            minute,
            second: 0,
        }
        .to_secs()
    }

    /// Each case is a time a clock showed, and the UTC time that was.
    #[test]
    fn a_clock_is_read_by_the_offset_in_force_when_it_showed_the_time() {
        let day = |month, day, hour, minute| secs(2024, month, day, hour, minute);
        for (text, shown, utc) in [
            // West, a half hour, and the quarter hour of Nepal, each in both forms.
            ("-05:00", day(1, 1, 0, 0), day(1, 1, 5, 0)),
            ("EST5", day(1, 1, 0, 0), day(1, 1, 5, 0)),
            ("+05:30", day(3, 1, 0, 0), day(2, 29, 18, 30)),
            ("IST-5:30", day(3, 1, 0, 0), day(2, 29, 18, 30)),
            ("<+0545>-5:45", day(7, 1, 12, 0), day(7, 1, 6, 15)),
            // Winter and summer, to the minute at each change of 2024.
            (PARIS, day(1, 15, 12, 0), day(1, 15, 11, 0)),
            (PARIS, day(7, 15, 12, 0), day(7, 15, 10, 0)),
            (PARIS, day(3, 31, 1, 59), day(3, 31, 0, 59)),
            (PARIS, day(3, 31, 3, 0), day(3, 31, 1, 0)),
            (PARIS, day(10, 27, 1, 59), day(10, 26, 23, 59)),
            (PARIS, day(10, 27, 3, 0), day(10, 27, 2, 0)),
            // The south, whose summer has the new year in it, and a half-hour summer.
            (
                "AEST-10AEDT,M10.1.0,M4.1.0/3",
                day(1, 1, 0, 0),
                secs(2023, 12, 31, 13, 0),
            ),
            (
                "AEST-10AEDT,M10.1.0,M4.1.0/3",
                day(7, 1, 0, 0),
                day(6, 30, 14, 0),
            ),
            (
                "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
                day(1, 1, 11, 0),
                day(1, 1, 0, 0),
            ),
            // Ireland's rule, whose second time is winter's and is behind its standard one.
            (
                "IST-1GMT0,M10.5.0,M3.5.0/1",
                day(1, 15, 12, 0),
                day(1, 15, 12, 0),
            ),
            (
                "IST-1GMT0,M10.5.0,M3.5.0/1",
                day(7, 15, 12, 0),
                day(7, 15, 11, 0),
            ),
            // A change on the day before the one the rule names.
            (
                "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
                day(3, 30, 21, 59),
                day(3, 30, 23, 59),
            ),
            (
                "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
                day(3, 31, 0, 0),
                day(3, 31, 1, 0),
            ),
            // A summer that begins in the week before the year it is of, and one that begins in
            // the week after its year and ends in the week after the next.
            (
                "AAA0BBB,J1/-167,J100",
                day(12, 28, 12, 0),
                day(12, 28, 11, 0),
            ),
            (
                "AAA0BBB,J365/160,J364/167",
                secs(2025, 1, 3, 12, 0),
                secs(2025, 1, 3, 11, 0),
            ),
            // Summer time all year, in the two forms the documents give for it.
            ("EST5EDT,0/0,J365/25", day(1, 1, 0, 0), day(1, 1, 4, 0)),
            (
                "EST5EDT,0/0,J365/25",
                day(12, 31, 23, 59),
                secs(2025, 1, 1, 3, 59),
            ),
            ("XXX3EDT4,0/0,J365/23", day(1, 1, 0, 0), day(1, 1, 4, 0)),
            (
                "XXX3EDT4,0/0,J365/23",
                day(12, 31, 23, 59),
                secs(2025, 1, 1, 3, 59),
            ),
        ] {
            assert_eq!(zone(text).instant(shown), (utc, None), "{text} at {shown}");
        }
    }

    #[test]
    fn a_time_shown_twice_is_the_first_and_one_never_shown_is_by_the_clock_before_the_change() {
        use ClockDoubt::{Ambiguous, Impossible};
        let day = |month, day, hour, minute| secs(2024, month, day, hour, minute);
        let sydney = "AEST-10AEDT,M10.1.0,M4.1.0/3";
        let dublin = "IST-1GMT0,M10.5.0,M3.5.0/1";
        for (text, shown, utc, doubt) in [
            (PARIS, day(3, 31, 2, 0), day(3, 31, 1, 0), Impossible),
            (PARIS, day(3, 31, 2, 59), day(3, 31, 1, 59), Impossible),
            (PARIS, day(10, 27, 2, 0), day(10, 27, 0, 0), Ambiguous),
            (PARIS, day(10, 27, 2, 59), day(10, 27, 0, 59), Ambiguous),
            (sydney, day(10, 6, 2, 30), day(10, 5, 16, 30), Impossible),
            (sydney, day(4, 7, 2, 30), day(4, 6, 15, 30), Ambiguous),
            // The same two changes, in a rule that has its offsets the other way round.
            (dublin, day(3, 31, 1, 30), day(3, 31, 1, 30), Impossible),
            (dublin, day(10, 27, 1, 30), day(10, 27, 0, 30), Ambiguous),
        ] {
            let read = zone(text).instant(shown);
            assert_eq!(read, (utc, Some(doubt)), "{text} at {shown}");
        }
    }

    /// The days a rule names, by the calendar.
    #[test]
    fn a_change_falls_on_the_day_its_form_names() {
        let shown = |year, date: &str| {
            let text = format!("AAA0BBB,{date}/0,0/0");
            let change = zone(&text).summer.expect("summer time").begins;
            let day = Timestamp::from_secs(change.shown(year)).civil();
            (day.year, day.month, day.day)
        };
        // 2024 has a February 29, and 2023 has none.
        assert_eq!(shown(2024, "J59"), (2024, 2, 28));
        assert_eq!(shown(2024, "J60"), (2024, 3, 1));
        assert_eq!(shown(2023, "J60"), (2023, 3, 1));
        assert_eq!(shown(2024, "J365"), (2024, 12, 31));
        assert_eq!(shown(2024, "59"), (2024, 2, 29));
        assert_eq!(shown(2023, "59"), (2023, 3, 1));
        assert_eq!(shown(2024, "365"), (2024, 12, 31));
        // The fifth Sunday, where the month has one and where it has four, and the first where
        // the month begins on it.
        assert_eq!(shown(2024, "M3.5.0"), (2024, 3, 31));
        assert_eq!(shown(2024, "M4.5.0"), (2024, 4, 28));
        assert_eq!(shown(2024, "M9.1.0"), (2024, 9, 1));
        assert_eq!(shown(2024, "M12.5.6"), (2024, 12, 28));
    }

    /// Every quarter hour of two years, there and back: the time the clock showed is read as the
    /// instant it showed it at, or is a doubtful one whose other reading that instant is.
    #[test]
    fn each_instant_reads_back_from_what_the_clock_showed_at_it() {
        for text in [
            PARIS,
            "EST5EDT,M3.2.0,M11.1.0",
            "AEST-10AEDT,M10.1.0,M4.1.0/3",
            "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
            "IST-1GMT0,M10.5.0,M3.5.0/1",
            "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
            "IST-2IDT,M3.4.4/26,M10.5.0",
            "EET-2EEST,M3.5.0/0,M10.5.0/0",
            "EST5EDT,0/0,J365/25",
            "XXX3EDT4,0/0,J365/23",
            "AAA3BBB,J60/-167,300/167",
        ] {
            let zone = zone(text);
            let summer = zone.summer.expect("summer time");
            let (mut twice, mut changes, mut was) = (0, 0, None);
            for at in (secs(2023, 1, 1, 0, 0)..secs(2025, 1, 1, 0, 0)).step_by(900) {
                let on = summer.in_force(at, zone.standard);
                changes += u32::from(was.replace(on).is_some_and(|was| was != on));
                let offset = if on { summer.offset } else { zone.standard };
                match zone.instant(at + i64::from(offset)) {
                    (read, None) => assert_eq!(read, at, "{text}"),
                    (read, Some(ClockDoubt::Ambiguous)) => {
                        let apart = i64::from((summer.offset - zone.standard).abs());
                        assert!(read == at || read == at - apart, "{text}: {at}");
                        twice += 1;
                    }
                    (_, Some(doubt)) => panic!("{text}: the clock showed it at {at}: {doubt:?}"),
                }
            }
            // Two changes a year, and an hour of each autumn shown twice, or none at all.
            let hour = i64::from((summer.offset - zone.standard).abs()) / 900;
            let years = if text.contains("0/0,J365") { 0 } else { 2 };
            assert_eq!(changes, 2 * years, "{text}");
            assert_eq!(twice, 2 * hour * i64::from(years), "{text}");
        }
    }

    #[test]
    fn a_text_that_is_no_zone_is_refused_for_what_is_wrong_with_it() {
        for (text, fault) in [
            ("", "a zone's name is three letters"),
            ("+1", "hours and minutes"),
            ("+01", "hours and minutes"),
            ("+24:00", "hours and minutes"),
            ("+01:60", "hours and minutes"),
            ("+01:00 ", "hours and minutes"),
            ("+0a:00", "hours and minutes"),
            ("Europe/Paris", "a place is named"),
            ("America/New_York", "a place is named"),
            ("CET", "no offset after it"),
            ("CE-1", "a zone's name is three letters"),
            ("<+01-1", "a zone's name is three letters"),
            ("CET-25", "at most 24 hours"),
            ("CET-1:60", "at most 24 hours"),
            ("CET-99999999999999999999", "at most 24 hours"),
            ("CET-1CEST", "nothing says when"),
            ("CET-1CEST-2", "nothing says when"),
            ("CET-1CEST-", "at most 24 hours"),
            ("CET-1CEST/2", "no number of hours"),
            ("CET-1CEST;3", "no number of hours"),
            ("CET-1CEST,M3.5.0", "two dates"),
            ("CET-1CEST,M13.5.0,M10.5.0", "a date is"),
            ("CET-1CEST,M3.0.0,M10.5.0", "a date is"),
            ("CET-1CEST,M3.5.7,M10.5.0", "a date is"),
            ("CET-1CEST,M3.5,M10.5.0", "a date is"),
            ("CET-1CEST,J0,M10.5.0", "a date is"),
            ("CET-1CEST,366,M10.5.0", "a date is"),
            ("CET-1CEST,M3.5.0/168,M10.5.0", "at most 167 hours"),
            ("CET-1CEST,M3.5.0,M10.5.0/", "at most 167 hours"),
            ("CET-1CEST,M3.5.0,M10.5.0/3x", "something follows"),
            ("CET-1CEST,M3.5.0,M10.5.0,", "something follows"),
        ] {
            let said = text.parse::<ClockZone>().expect_err(text).to_string();
            assert!(said.contains(fault), "{text:?}: {said}");
        }
        // The names say nothing of the times, and an offset left out is an hour ahead.
        assert_eq!(zone(PARIS), zone("AAA-1<+02>-2,M3.5.0/2,M10.5.0/3:00:00"));
    }

    #[test]
    fn a_clock_that_was_out_is_corrected_after_its_zone_is() {
        // Shown at 02:30 on the night the clocks went back, by a clock an hour fast. It was the
        // clock's own summer time that ended, so its time is ambiguous whatever the error is.
        let clock = WriterClock::new().zone(zone(PARIS)).ahead(3600);
        let shown = Timestamp::from_secs(secs(2024, 10, 27, 2, 30));
        let stamp = DosTimestamp::encode(shown).expect("in range");
        let (read, doubt) = clock.instant(stamp);
        assert_eq!(read.secs, secs(2024, 10, 26, 23, 30));
        assert_eq!(doubt, Some(ClockDoubt::Ambiguous));
        // One that was behind.
        let (read, _) = clock.zone(ClockZone::UTC).ahead(-90).instant(stamp);
        assert_eq!(read.secs, shown.secs + 90);
        // The first time the encoding has, in a zone where it was still 1979 in UTC.
        let first = Timestamp::from_secs(DosTimestamp::SECS_MIN);
        let stamp = DosTimestamp::encode(first).expect("in range");
        let (read, doubt) = WriterClock::new().zone(zone(PARIS)).instant(stamp);
        assert_eq!(read.secs, secs(1979, 12, 31, 23, 0));
        assert_eq!(doubt, None);
        // No clock wrote a field that is wholly zero.
        let unset = DosTimestamp::default();
        assert_eq!(clock.instant(unset), (unset.decode(), None));
    }
}
