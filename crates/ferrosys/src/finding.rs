//! What a scan found, in the vocabulary every family shares: a [`Severity`], a byte offset,
//! the [`Family`] that reported it, and that family's own description of the fault.
//!
//! The split here follows what is genuinely family-agnostic. **How serious a finding is**,
//! is: a structure that cannot be parsed, one that parses but fails its own checksum, one
//! that is valid but not what this crate emits, and one that is merely cosmetic are
//! statements about a finding rather than about any format. **Where it sits** mostly is: a
//! byte offset means the same thing in every image, while a block, a cluster, a group, and
//! an inode do not — so the offset is here and the rest is carried as the family's own
//! named coordinates. **What it is about** is not: `superblock` and `extent tree` are ext's
//! subsystem vocabulary, and a FAT's subsystems are its own.
//!
//! So a family keeps its typed taxonomy and projects into a [`Finding`], and everything
//! that renders — a JSON document, a SARIF log, a table a person reads, a threshold a
//! policy applies — is written once here against that projection rather than once per
//! family.
//!
//! This module is pure: it holds values and renders them, and performs no I/O.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::bad_ranges::{BadRange, RangesMet};
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
use crate::bad_ranges::{BadRangeRead, Listed};
use crate::json::{Array, Object};

/// How serious a deviation from what this crate emits is, ordered least to most serious so
/// a policy can set a fatal threshold over it.
///
/// The order is the comparison order: `Cosmetic < Conformance < Integrity < Structural`.
/// [`ReadPolicy::Strict`](crate::ReadPolicy) is fatal at [`Conformance`](Self::Conformance)
/// and above.
///
/// The domain is closed and the type is exhaustive: these four are the whole scale, and
/// adding a fifth *should* break a caller that switches on it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    /// Valid and harmless: a representation a conformant reader accepts without remark.
    Cosmetic,
    /// Valid for the format, but not the form this crate emits.
    Conformance,
    /// Parses, but fails its own checksum — the bytes are self-inconsistent.
    Integrity,
    /// Cannot be parsed further: a structure the reader must follow is unreadable or out of
    /// range.
    Structural,
}

// The scale a report prints and a caller sets a threshold on, in the order it is offered:
// least serious first, which is the comparison order and the order a `--fail-on` list reads.
crate::naming::named_choice!(Severity {
    Severity::Cosmetic => "cosmetic",
    Severity::Conformance => "conformance",
    Severity::Integrity => "integrity",
    Severity::Structural => "structural",
});

crate::naming::serialize_as_name!(Severity);

/// Which filesystem family reported a finding.
///
/// This is the bare tag, not a classification: [`Filesystem`](crate::Filesystem) is what
/// says *which* ext or *which* FAT an image holds, and a finding does not repeat it —
/// whatever carries a set of findings names the filesystem once.
///
/// A build compiles in the variants of the families it compiles in, so a build with no
/// family has no way to name one and no way to produce a finding either.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Family {
    /// The ext2/ext3/ext4 family.
    #[cfg(feature = "ext")]
    Ext,
    /// The FAT12/FAT16/FAT32 family.
    #[cfg(feature = "fat")]
    Fat,
    /// The exFAT family.
    #[cfg(feature = "exfat")]
    ExFat,
    /// The btrfs family.
    #[cfg(feature = "btrfs")]
    Btrfs,
    /// The APFS family.
    #[cfg(feature = "apfs")]
    Apfs,
}

impl Family {
    /// The lowercase name of this family, for a rendered report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        // One arm per compiled-in family. A build with no family compiles no variant, so
        // the type is uninhabited, the match has no arms, and there is no value to name.
        match self {
            #[cfg(feature = "ext")]
            Family::Ext => "ext",
            #[cfg(feature = "fat")]
            Family::Fat => "fat",
            #[cfg(feature = "exfat")]
            Family::ExFat => "exfat",
            #[cfg(feature = "btrfs")]
            Family::Btrfs => "btrfs",
            #[cfg(feature = "apfs")]
            Family::Apfs => "apfs",
        }
    }
}

crate::naming::serialize_as_name!(Family);

/// One named coordinate a family locates a finding by: `("group", 3)`, `("inode", 12)`,
/// `("cluster", 57)`.
///
/// The name is the family's own word for the thing it addresses, which is why it is a
/// string and not a variant: a root enum wide enough to hold every family's addressing
/// would grow once per family and mean nothing to any of them. What is shared is the shape
/// — a name and a number — and the rendering built on it.
pub type Coordinate = (Cow<'static, str>, u64);

/// A typed deviation from what a family's writer would emit, carrying its severity, where
/// it sits, and that family's own description.
///
/// This is the projection every family produces and every renderer consumes. A family's own
/// taxonomy is richer — it knows that a checksum failure was a group descriptor's rather
/// than an inode's, as a value rather than as a word — and that taxonomy stays with the
/// family; what crosses into here is what a report has to render and a policy has to
/// threshold.
///
/// A JSON record, a rendered table row, and a SARIF result are projections of this,
/// computed in [`FindingReport`] rather than at the edge: a projection written outside this
/// crate would enumerate the fields from outside, where `#[non_exhaustive]` blocks the
/// exhaustive destructure that keeps it complete, so a fact learned about a finding would
/// silently stop being reported.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Finding {
    /// How serious the deviation is.
    pub severity: Severity,
    /// The family that found it.
    pub family: Family,
    /// The subsystem it was found in, in the family's own vocabulary.
    pub category: Cow<'static, str>,
    /// Byte offset within the image, when the finding is at a known one. Absent where the
    /// family locates the fault by something it cannot convert — a group, an inode number,
    /// a directory entry — rather than by a place in the bytes.
    pub offset: Option<u64>,
    /// The family's own coordinates, in the order it reports them. Empty when the finding
    /// is about the image as a whole.
    pub coordinates: Vec<Coordinate>,
    /// A human-readable description.
    pub detail: String,
}

/// One line of text: the family's word for where the finding is, the severity, the place under
/// the family's own coordinates where it has one, and the description.
impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.category, self.severity.as_str())?;
        if !self.coordinates.is_empty() {
            write!(f, " at {}", location_compact(self))?;
        }
        write!(f, ": {}", self.detail)
    }
}

/// The version of the emitted findings schema — the JSON a report renders and the record
/// each finding renders within it.
///
/// The Rust types are pinned by the compiler and by the crate's API snapshot; the *emitted
/// document* is a contract of its own that neither of those sees, so it carries a version a
/// consumer can branch on. It changes only when the shape changes: a field added, renamed,
/// or removed, or a value's spelling altered. The [SARIF](FindingReport::to_sarif)
/// projection is versioned by SARIF itself and does not carry this.
pub const FINDINGS_SCHEMA_VERSION: u32 = 4;

/// A set of findings and what the scan that produced them managed to look at.
///
/// A lenient read rejects no image, so an empty report means the image is conformant to
/// what its family's writer emits and a non-empty one is a list of findings, not a failure.
/// [`has_fatal`](Self::has_fatal) applies a [`ReadPolicy`](crate::ReadPolicy) threshold back
/// to those findings, and [`to_json`](Self::to_json), [`to_sarif`](Self::to_sarif), and
/// [`to_table`](Self::to_table) project them for a machine or a person.
///
/// A report says through [`is_truncated`](Self::is_truncated) when the scan stopped at its
/// findings cap with the image still unfinished, and through
/// [`source_failures`](Self::source_failures) when the source the image was read from failed
/// a read.
///
/// # Two serializations, and which is the document
///
/// [`to_json`](Self::to_json) and [`to_sarif`](Self::to_sarif) emit *documents*: a shape
/// this crate versions through [`FINDINGS_SCHEMA_VERSION`], leading with that version and
/// with the verdict and count computed from the findings. That is what a consumer parses.
///
/// The `serde` implementation is something else, and deliberately: it serializes the Rust
/// value as it stands, so a caller embedding a report inside a structure of its own gets the
/// fields the type has and nothing derived. It carries no schema version, because it is not
/// the schema. Where the two describe the same thing they agree — a severity and a family
/// are spelled the same in both — and a [`Coordinate`] is a tuple in one and an object in
/// the other because in one it is a Rust tuple and in the other it is a document field.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct FindingReport {
    findings: Vec<Finding>,
    /// Reads the source failed for a reason other than ending, each projected as a finding
    /// would be. See [`source_failures`](Self::source_failures).
    source_failures: Vec<Finding>,
    truncated: bool,
    /// See [`bad_ranges_unasked`](Self::bad_ranges_unasked).
    bad_ranges_unasked: bool,
    /// The findings cap the scan that produced this report ran under, which a caller may
    /// set to anything. Kept so a truncation notice names the bound that actually applied
    /// rather than the default constant, which need not be the same number.
    ///
    /// It is not serialized: the cap is a property of the scan that ran, not of the
    /// report's findings, and `truncated` already says whether it was reached.
    #[cfg_attr(feature = "serde", serde(skip))]
    cap: usize,
}

impl Default for FindingReport {
    /// An empty report from a scan under the default limits.
    fn default() -> Self {
        Self {
            findings: Vec::new(),
            source_failures: Vec::new(),
            truncated: false,
            bad_ranges_unasked: false,
            cap: Self::MAX_FINDINGS,
        }
    }
}

impl FindingReport {
    /// The default of [`Limits::max_findings`](crate::Limits::max_findings): the most
    /// findings one report holds unless a caller names another cap.
    ///
    /// A scan reads an image it has no reason to trust, and how many findings that image
    /// yields is the image's own claim: a handful of crafted structures can name the same
    /// blocks over and over, and each faulty one is a finding carrying an owned
    /// description. The cap is what keeps a report's memory a property of this crate rather
    /// than of the bytes it was pointed at, and it is far past the count anyone reads: a
    /// filesystem with ten thousand findings is diagnosed by its first ten.
    pub const MAX_FINDINGS: usize = 10_000;

    /// A report holding `findings`, from a scan that ran under `cap` and stopped early if
    /// `truncated`.
    ///
    /// A family builds one of these from its own taxonomy; nothing else needs to.
    #[must_use]
    pub fn new(findings: Vec<Finding>, truncated: bool, cap: usize) -> Self {
        Self {
            findings,
            source_failures: Vec::new(),
            truncated,
            bad_ranges_unasked: false,
            cap,
        }
    }

    /// This report, recording `failures` as reads the source failed.
    #[must_use]
    pub fn with_source_failures(mut self, failures: Vec<Finding>) -> Self {
        self.source_failures = failures;
        self
    }

    /// The findings, in the order the scan walked them.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// The reads the source failed while the scan ran, for a reason other than ending, each
    /// as a finding would name where it was.
    ///
    /// A failure of the source is the environment's and not the image's — a disk returning
    /// an error, a network share going away — so none is a finding, and none counts towards
    /// [`worst_severity`](Self::worst_severity) or [`has_fatal`](Self::has_fatal). A source
    /// that *ends* early is the image's, and a short read stays a finding of the family that
    /// met it.
    ///
    /// A scan whose source failed has not looked at what the failed read held, nor at what
    /// that would have led to, so a report holding one is never [clean](Self::is_clean), and
    /// its findings are what the scan met before and around the failures rather than an
    /// account of the image.
    #[must_use]
    pub fn source_failures(&self) -> &[Finding] {
        &self.source_failures
    }

    /// Whether the scan stopped at its findings cap with the image still unfinished.
    ///
    /// A truncated report is a floor, not a full accounting: the image holds at least these
    /// findings, and the scan did not look at the rest of it. Everything derived from the
    /// report — [`worst_severity`](Self::worst_severity), [`has_fatal`](Self::has_fatal) —
    /// is likewise a floor, and [`is_clean`](Self::is_clean) is `false` whatever the report
    /// holds, since a scan that stopped short has seen nothing that would let it call an
    /// image clean.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Whether the reader that scanned had been told which bytes of the image are bad, which the
    /// scan asked nothing of.
    ///
    /// A scan is of the image as it stands. What a structure in one of the
    /// [`BadRanges`](crate::BadRanges) holds is judged like any other, so a finding can be of
    /// what an imager left in a sector's place, and a [clean](Self::is_clean) report says nothing
    /// of what the medium held there. Every rendering of such a report says so.
    #[must_use]
    pub fn bad_ranges_unasked(&self) -> bool {
        self.bad_ranges_unasked
    }

    /// Whether the scan looked at the whole image and found nothing.
    ///
    /// A [`truncated`](Self::is_truncated) report is never clean, however few findings it
    /// holds. The cap can be set low enough that a scan stops before reporting anything —
    /// at zero, before reading a single structure — and an empty report from a scan that
    /// stopped is an absence of looking, not an absence of faults. A report holding a
    /// [source failure](Self::source_failures) is not clean either, for the same reason.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.truncated && self.findings.is_empty() && self.source_failures.is_empty()
    }

    /// The severity of the most serious finding, or `None` when the report is clean.
    #[must_use]
    pub fn worst_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Whether any finding is fatal under `policy` — the same threshold
    /// [`ReadPolicy::Strict`](crate::ReadPolicy) enforces when opening an image. Under
    /// [`ReadPolicy::Lenient`](crate::ReadPolicy) it is always `false`.
    #[must_use]
    pub fn has_fatal(&self, policy: crate::ReadPolicy) -> bool {
        self.findings.iter().any(|f| policy.is_fatal(f.severity))
    }

    /// Render the report as a JSON object: `schema`, `clean` (bool), `count`, `truncated`
    /// (bool), `bad_ranges_unasked` (bool), a `findings` array, and a `source_failures` array
    /// whose records are shaped as the findings' are. A projection computed here, not a stored
    /// wire format.
    ///
    /// Every field is always present: a consumer must be able to tell a complete report from
    /// one that stopped at its findings cap, lost a read to its source, or left
    /// [bad ranges unasked](Self::bad_ranges_unasked), and an absent field would read as
    /// complete. `count` counts the findings.
    ///
    /// The document opens with `"schema"`, holding [`FINDINGS_SCHEMA_VERSION`]. A
    /// downstream parser has a contract that no Rust signature describes, so the emitted
    /// shape names its own version rather than leaving a change to be discovered by a parse
    /// failure.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let mut o = Object::new(&mut out);
        o.u64("schema", u64::from(FINDINGS_SCHEMA_VERSION));
        o.bool("clean", self.is_clean());
        o.u64("count", self.findings.len() as u64);
        o.bool("truncated", self.truncated);
        o.bool("bad_ranges_unasked", self.bad_ranges_unasked);
        let mut findings = o.arr("findings");
        for f in &self.findings {
            push_finding_json(findings.obj(), f);
        }
        findings.end();
        let mut failures = o.arr("source_failures");
        for f in &self.source_failures {
            push_finding_json(failures.obj(), f);
        }
        failures.end();
        o.end();
        out
    }

    /// Render the report as a [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) log: a
    /// single run whose tool is this crate and whose results are the findings, one per
    /// finding, for a static-analysis or forensic pipeline that speaks SARIF.
    ///
    /// Severity maps onto SARIF's three actionable levels — `structural` and `integrity`
    /// are `error`, `conformance` is `warning`, `cosmetic` is `note` — and the exact
    /// severity, family, subsystem, byte offset, and coordinates ride in each result's
    /// `properties`, so nothing the level collapse would lose is lost. The coordinates
    /// become a SARIF logical location, and a known byte offset becomes the physical
    /// location's address. Like [`to_json`](Self::to_json), the document is a pure function
    /// of the report — no tool version or timestamp enters it — so identical findings
    /// render identical bytes.
    ///
    /// A report that stopped at its findings cap carries a warning-level
    /// `toolExecutionNotifications` entry saying so, naming the cap that applied, which is
    /// where SARIF records something about the run rather than about the artifact. Each
    /// [source failure](Self::source_failures) is an error-level entry there, and marks the
    /// invocation as not successful. [Bad ranges](Self::bad_ranges_unasked) the scan asked
    /// nothing of are a note-level one. A report with none of those emits no `invocations` at
    /// all, so the document a clean or short scan renders is unchanged by the cap existing.
    ///
    /// `artifact_uri`, when set, becomes each result's physical artifact location: a reader
    /// reads an anonymous stream, so the image's identity is the caller's to supply. It is
    /// written through unchanged, which makes it a precondition that the string is already
    /// a URI reference as [RFC 3986] defines one. A host path is not: a space is not
    /// allowed in a URI at all, and `#`, `?`, and `%` each mean something else, so a strict
    /// SARIF consumer rejects a document carrying one. Percent-encode a path — every byte
    /// outside `A`-`Z`, `a`-`z`, `0`-`9`, `-`, `.`, `_`, `~`, keeping `/` — before passing
    /// it here.
    ///
    /// [RFC 3986]: https://www.rfc-editor.org/rfc/rfc3986
    #[must_use]
    pub fn to_sarif(&self, artifact_uri: Option<&str>) -> String {
        let mut out = String::new();
        let mut doc = Object::new(&mut out);
        doc.str("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        doc.str("version", "2.1.0");
        let mut runs = doc.arr("runs");
        let mut run = runs.obj();

        let mut tool = run.obj("tool");
        let mut driver = tool.obj("driver");
        driver.str("name", "ferrosys");
        push_sarif_rules(driver.arr("rules"), &self.findings);
        driver.end();
        tool.end();

        let mut results = run.arr("results");
        for f in &self.findings {
            push_sarif_result(results.obj(), f, artifact_uri);
        }
        results.end();

        if self.truncated || self.bad_ranges_unasked || !self.source_failures.is_empty() {
            let mut invocations = run.arr("invocations");
            let mut invocation = invocations.obj();
            // `executionSuccessful` is required of an invocation. A scan that ran to the cap
            // succeeded, and the notification is what says the results stop short of the
            // image; a scan its source failed did not.
            invocation.bool("executionSuccessful", self.source_failures.is_empty());
            let mut notifications = invocation.arr("toolExecutionNotifications");
            let mut notify = |level: &str, text: &str| {
                let mut notification = notifications.obj();
                notification.str("level", level);
                let mut message = notification.obj("message");
                message.str("text", text);
                message.end();
                notification.end();
            };
            for f in &self.source_failures {
                notify("error", &source_failure_line(f));
            }
            if self.truncated {
                notify("warning", &self.truncation_notice());
            }
            if self.bad_ranges_unasked {
                notify("note", BAD_RANGES_UNASKED);
            }
            notifications.end();
            invocation.end();
            invocations.end();
        }

        run.end();
        runs.end();
        doc.end();
        out
    }

    /// Render the report as a fixed-column human table: a header row, then one line per
    /// finding with its severity, category, location, and detail. A clean report renders a
    /// single `no findings` line.
    ///
    /// A [`truncated`](Self::is_truncated) report ends with the notice saying so, whether
    /// or not it holds findings — an empty one is the case where saying so matters most,
    /// since `no findings` on its own would read as a verdict the scan never reached. Each
    /// [source failure](Self::source_failures) is a line after the findings, for the same
    /// reason, and so are [bad ranges](Self::bad_ranges_unasked) the scan asked nothing of.
    #[must_use]
    pub fn to_table(&self) -> String {
        let mut out = self.findings_table();
        if !self.source_failures.is_empty() {
            out.push('\n');
            for f in &self.source_failures {
                out.push_str(&source_failure_line(f));
                out.push('\n');
            }
        }
        if self.truncated {
            out.push('\n');
            out.push_str(&self.truncation_notice());
            out.push('\n');
        }
        if self.bad_ranges_unasked {
            out.push('\n');
            out.push_str(BAD_RANGES_UNASKED);
            out.push('\n');
        }
        out
    }

    /// The findings as the table renders them: a clean `no findings` line, or a header row
    /// and one row per finding.
    fn findings_table(&self) -> String {
        if self.findings.is_empty() {
            return String::from("no findings\n");
        }
        let rows: Vec<(&str, &str, String, &str)> = self
            .findings
            .iter()
            .map(|f| {
                (
                    f.severity.as_str(),
                    f.category.as_ref(),
                    location_compact(f),
                    f.detail.as_str(),
                )
            })
            .collect();
        let mut sev_w = "SEVERITY".len();
        let mut cat_w = "CATEGORY".len();
        let mut loc_w = "LOCATION".len();
        for (s, c, l, _) in &rows {
            sev_w = sev_w.max(s.len());
            cat_w = cat_w.max(c.len());
            loc_w = loc_w.max(l.len());
        }
        let mut out = format!(
            "{:<sev_w$}  {:<cat_w$}  {:<loc_w$}  {}\n",
            "SEVERITY", "CATEGORY", "LOCATION", "DETAIL"
        );
        for (s, c, l, d) in &rows {
            out.push_str(&format!("{s:<sev_w$}  {c:<cat_w$}  {l:<loc_w$}  {d}\n"));
        }
        out
    }

    /// The one sentence a truncated report renders, in whichever projection asks for it.
    ///
    /// It names the cap the scan actually ran under, which is a caller's
    /// [`Limits::max_findings`](crate::Limits::max_findings) and not necessarily
    /// [`MAX_FINDINGS`](Self::MAX_FINDINGS): a report that stopped at seven findings
    /// because seven is what was asked for must not say it stopped at ten thousand.
    fn truncation_notice(&self) -> String {
        format!(
            "report truncated at {} findings; the rest of the image was not scanned",
            self.cap
        )
    }
}

/// The one sentence a report whose scan asked nothing of the reader's bad ranges renders.
const BAD_RANGES_UNASKED: &str = "the scan is of the image as it stands, and does not say what \
     of it lies in the bad ranges the reader was given";

/// The one line a source failure renders as, in the table and in a SARIF notification: what
/// failed, and where the scan was when it did.
fn source_failure_line(f: &Finding) -> String {
    let location = location_compact(f);
    if location == "-" {
        format!("source failure: {}", f.detail)
    } else {
        format!("source failure at {location}: {}", f.detail)
    }
}

/// A family's own typed deviation from what its writer emits, and how it reaches the shared
/// frame.
///
/// Each family keeps its taxonomy typed and its own — its subsystem as a value rather than a
/// word, its location in the coordinates that family's consumers reason about. This is the
/// two things everything above a family needs of one regardless: how serious it is, and what
/// it looks like as a [`Finding`].
pub trait Deviation {
    /// How serious the deviation is.
    fn severity(&self) -> Severity;

    /// Project into the family-agnostic frame, resolving a location addressed in units of
    /// `unit` bytes to the byte offset a [`Finding`] carries.
    ///
    /// The unit is the family's addressing unit — a block for ext, a sector for a FAT — and
    /// it is supplied rather than carried by the deviation because it is a property of the
    /// filesystem the scan ran over rather than of any one finding in it.
    fn to_finding(&self, unit: u32) -> Finding;

    /// Whether this records a read the source failed for a reason other than ending, rather
    /// than a deviation of the filesystem.
    ///
    /// A scan reports such a record among its
    /// [`source_failures`](ScanReport::source_failures) rather than among its findings, so a
    /// failing disk is never a verdict about the filesystem on it.
    fn is_source_failure(&self) -> bool;
}

/// The deviations a read met and read on through, each held once.
///
/// A lenient read rejects no image: where it meets a deviation a strict read refuses, it reads
/// on and hands back what the filesystem holds as best it can. This is its account of where it
/// did, which is what lets a caller say of what it was handed that the filesystem departed
/// from its format on the way. A strict read holds none, since it stops at the first.
///
/// It is the account of the reads one reader has made and no others: a deviation nothing read
/// is not here, and finding every one an image holds is a scan's work.
/// [`FsTree::passed_deviations`](crate::FsTree::passed_deviations) hands it out.
///
/// At most [`MAX`](Self::MAX) are held of the image's own, and
/// [`MAX_BAD_RECORDS`](Self::MAX_BAD_RECORDS) of the records that lie in bytes the caller said are
/// bad, which no scan finds. [`has_more`](Self::has_more) says where a read met another past
/// either bound, so what an image can make a reader hold is bounded.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PassedDeviations {
    findings: Vec<Finding>,
    /// The places in `findings` of those that are a record in listed bytes, ascending.
    bad_records: Vec<usize>,
    /// What each of `findings` is told by.
    held: BTreeSet<Told>,
    /// Whether a deviation of the image's own was met past those held.
    more: bool,
    /// Whether a record in listed bytes was.
    more_bad_records: bool,
    /// How many times a read went past a deviation, one met again counted again: what tells
    /// whether the reads between two looks at this account met any.
    met: u64,
    /// What [`met`](Self::met) was when a walk began to reach the entry it reached last:
    /// where the reads that resolve, list and classify that entry begin.
    reaching: u64,
    /// See [`bad_content`](Self::bad_content).
    bad_content: RangesMet,
    /// See [`bad_bytes`](Self::bad_bytes).
    bad_bytes: RangesMet,
    /// See [`spared_bytes`](Self::spared_bytes).
    spared_bytes: RangesMet,
    /// The first listed bytes of the image that the last read of content took any of it from.
    content_from: Option<BadRange>,
}

/// What tells one finding of an account from another: its words, its offset and its coordinates.
type Told = (String, Option<u64>, Vec<(Cow<'static, str>, u64)>);

impl PassedDeviations {
    /// The most deviations of the image's own that one account holds.
    pub const MAX: usize = 100;

    /// The most records in listed bytes that one account holds.
    pub const MAX_BAD_RECORDS: usize = 10_000;

    /// An account of a read that has met none.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            findings: Vec::new(),
            bad_records: Vec::new(),
            held: BTreeSet::new(),
            more: false,
            more_bad_records: false,
            met: 0,
            reaching: 0,
            bad_content: RangesMet::new(),
            bad_bytes: RangesMet::new(),
            spared_bytes: RangesMet::new(),
            content_from: None,
        }
    }

    /// How many times a read went past a deviation, whether or not it was one already held.
    pub(crate) fn met(&self) -> u64 {
        self.met
    }

    /// Mark where a walk begins to reach an entry: what it meets from here until it hands the
    /// entry out is met resolving, listing and classifying that entry.
    ///
    /// Compiled where a family is: with none there is no walk to mark.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn reach(&mut self) {
        self.reaching = self.met;
    }

    /// What [`met`](Self::met) was when a walk last began to reach an entry.
    pub(crate) fn reaching(&self) -> u64 {
        self.reaching
    }

    /// The deviations met, in the order the reads met them.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Those of [`findings`](Self::findings) that are a record a read rests on and that lies in
    /// the [`BadRanges`](crate::BadRanges) the reader was opened with. The filesystem may be
    /// sound there, so a scan of the image names none of them.
    pub fn bad_records(&self) -> impl Iterator<Item = &Finding> {
        self.bad_records.iter().map(|&at| &self.findings[at])
    }

    /// Those of [`findings`](Self::findings) that are the image's own, which a scan of it finds.
    pub fn of_the_image(&self) -> impl Iterator<Item = &Finding> {
        let mut bad = self.bad_records.iter().peekable();
        self.findings
            .iter()
            .enumerate()
            .filter(move |(at, _)| bad.next_if_eq(&at).is_none())
            .map(|(_, finding)| finding)
    }

    /// Whether a read met another deviation once as many of its kind were held as are.
    #[must_use]
    pub fn has_more(&self) -> bool {
        self.more || self.more_bad_records
    }

    /// Whether a read met another of [`bad_records`](Self::bad_records) once
    /// [`MAX_BAD_RECORDS`](Self::MAX_BAD_RECORDS) were held.
    #[must_use]
    pub fn has_more_bad_records(&self) -> bool {
        self.more_bad_records
    }

    /// Whether the reads met none, and took nothing from the bytes the reader was told are bad.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty() && !self.has_more() && self.bad_bytes.is_empty()
    }

    /// The parts of a file that the last read of a file's content took from the
    /// [`BadRanges`](crate::BadRanges) the reader was opened with, counted from the file's
    /// start. Each read of content begins it again, and one that read a whole file holds the
    /// whole file's.
    ///
    /// The bytes handed out there are the image's own. A part stored compressed is in doubt
    /// whole where any byte it is stored in is listed. So is all that a listed inode or block of
    /// a map leads to in an ext filesystem, a listed inode or extent record in a btrfs or on an
    /// APFS volume, and a listed directory entry or allocation table entry on a FAT or exFAT
    /// volume. Empty where the reader was given no ranges, and where the read gave no byte that
    /// came from one.
    #[must_use]
    pub fn bad_content(&self) -> &RangesMet {
        &self.bad_content
    }

    /// The listed bytes of the image that this reader's reads took something they handed back
    /// from, or found it by.
    ///
    /// Those that are a file's content are among no [`findings`](Self::findings):
    /// [`bad_content`](Self::bad_content) says which parts of the file they are. The list is the
    /// caller's, and a filesystem may be sound in every byte of it.
    ///
    /// A record a read rests on that lies in listed bytes is a finding: a superblock or a boot
    /// sector, a group's descriptor, a tree block, an inode, a directory's storage, or an
    /// attribute. The finding names the first of the listed bytes, and these are all of them.
    #[must_use]
    pub fn bad_bytes(&self) -> &RangesMet {
        &self.bad_bytes
    }

    /// The listed bytes of the image that a read had another copy of, outside the ranges, and
    /// read there. What it handed back came from no listed byte.
    #[must_use]
    pub fn spared_bytes(&self) -> &RangesMet {
        &self.spared_bytes
    }

    /// Begin a read of a file's content, whose account [`bad_content`](Self::bad_content) is.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn begin_content(&mut self) {
        // Most reads follow one that met nothing.
        if !self.bad_content.is_empty() {
            self.bad_content = RangesMet::new();
        }
        self.content_from = None;
    }

    /// The first listed bytes of the image that the read of content in progress, or the last
    /// one, took any of it from.
    pub(crate) fn content_from(&self) -> Option<&BadRange> {
        self.content_from.as_ref()
    }

    /// Record that a read took what it handed back from `range`, or found it by what is there.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn take_listed(&mut self, range: &BadRange) {
        self.bad_bytes.add(range);
    }

    /// The first [`MAX`](Self::MAX) of `met`, and whether there were more: for a read that an image
    /// can ask for the same ranges again and again.
    /// [`leave_listed`](Self::leave_listed) is what says there were.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn first_listed(met: impl Iterator<Item = BadRange>) -> (Vec<BadRange>, bool) {
        let mut met: Vec<BadRange> = met.take(Self::MAX + 1).collect();
        let more = met.len() > Self::MAX;
        met.truncate(Self::MAX);
        (met, more)
    }

    /// Record that a read rested on listed bytes that [`bad_bytes`](Self::bad_bytes) does not hold.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn leave_listed(&mut self) {
        self.bad_bytes.leave_more();
    }

    /// Hold a read that gives the `length` bytes `at` bytes into the filesystem as a file's own
    /// from byte `place` on to the ranges `listed`: refused under a policy that refuses
    /// damage, and otherwise kept as what the read took from them.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn hold_content(
        &mut self,
        policy: crate::ReadPolicy,
        listed: &Listed,
        at: u64,
        length: u64,
        place: u64,
    ) -> Result<(), BadRangeRead> {
        if listed.is_empty() {
            return Ok(());
        }
        for range in listed.within(at, length) {
            let part = listed.in_file(&range, at, place);
            self.take_bad(policy, "the file's content", &range, part)?;
        }
        Ok(())
    }

    /// [`hold_content`](Self::hold_content), for the `length` bytes of a file from `place` on
    /// where they are made from bytes that took in `met` of the ranges, or found by them, which
    /// leaves none of them out of doubt. `what` is what those bytes are, in words.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn hold_made(
        &mut self,
        policy: crate::ReadPolicy,
        what: &'static str,
        met: impl IntoIterator<Item = BadRange>,
        place: u64,
        length: u64,
    ) -> Result<(), BadRangeRead> {
        for range in met {
            let made = BadRange {
                offset: place,
                length,
                why: std::sync::Arc::clone(&range.why),
            };
            self.take_bad(policy, what, &range, made)?;
        }
        Ok(())
    }

    /// Go on past a read of `range` of the image for `part` of a file, or refuse it.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    fn take_bad(
        &mut self,
        policy: crate::ReadPolicy,
        what: &'static str,
        range: &BadRange,
        part: BadRange,
    ) -> Result<(), BadRangeRead> {
        if policy.is_fatal(Severity::Integrity) {
            return Err(BadRangeRead {
                what,
                range: range.clone(),
            });
        }
        self.met = self.met.saturating_add(1);
        self.bad_bytes.add(range);
        self.bad_content.add(&part);
        self.content_from.get_or_insert_with(|| range.clone());
        Ok(())
    }

    /// Record that a read took another copy of `range`, one outside the ranges.
    #[cfg(any(feature = "ext", feature = "fat", feature = "btrfs"))]
    pub(crate) fn spare(&mut self, range: &BadRange) {
        self.spared_bytes.add(range);
    }

    /// Take in what `other` has under [`spared_bytes`](Self::spared_bytes).
    #[cfg(feature = "fat")]
    pub(crate) fn spare_all_of(&mut self, other: &Self) {
        if !other.spared_bytes.is_empty() {
            self.spared_bytes.add_all(&other.spared_bytes);
        }
    }

    /// Hold `err`, a deviation the read in progress met and `anomaly` describes, to `policy`: an
    /// error where the policy refuses it, and otherwise one the read goes on past, recorded here.
    /// `unit` is the filesystem's addressing unit, as [`Deviation::to_finding`] takes it.
    ///
    /// A FAT and an exFAT reader judge every deviation through it.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn hold<E>(
        &mut self,
        policy: crate::ReadPolicy,
        err: E,
        anomaly: &impl Deviation,
        unit: u32,
    ) -> Result<(), E> {
        if policy.is_fatal(anomaly.severity()) {
            return Err(err);
        }
        self.note(anomaly.to_finding(unit));
        Ok(())
    }

    /// Hold a record the read in progress rests on, `what` in words, to having been read from
    /// none of the listed bytes, where `met` are those it was read from: an error where the
    /// policy refuses it, and otherwise a deviation the read goes on past, which `described`
    /// classifies and which names the first of them.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn hold_listed<'m, E: From<BadRangeRead>, A: Deviation>(
        &mut self,
        policy: crate::ReadPolicy,
        what: &'static str,
        met: impl IntoIterator<Item = &'m BadRange>,
        described: impl FnOnce(&E) -> A,
        unit: u32,
    ) -> Result<(), E> {
        let mut met = met.into_iter().peekable();
        let Some(&first) = met.peek() else {
            return Ok(());
        };
        let err = E::from(BadRangeRead {
            what,
            range: first.clone(),
        });
        let anomaly = described(&err);
        if policy.is_fatal(anomaly.severity()) {
            return Err(err);
        }
        self.note_as(anomaly.to_finding(unit), true);
        for range in met {
            self.take_listed(range);
        }
        Ok(())
    }

    /// [`hold_listed`](Self::hold_listed), for what the listing of the directory at `path` rests
    /// on, where a read knows its path. The deviation says that names may be missing from the
    /// directory, and `described` classifies it at the place and in the words it is given.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn hold_rests<E, A, L>(
        &mut self,
        policy: crate::ReadPolicy,
        rests: &crate::walk::Rests<L>,
        path: Option<&[u8]>,
        described: impl FnOnce(&E, L, String) -> A,
        unit: u32,
    ) -> Result<(), E>
    where
        E: From<BadRangeRead> + std::fmt::Display,
        A: Deviation,
        L: Copy,
    {
        if rests.again && !policy.is_fatal(Severity::Integrity) {
            for range in &rests.met {
                self.take_listed(range);
            }
            return Ok(());
        }
        let described = |err: &E| {
            let detail = format!("{err}{}", crate::walk::NAMES_MISSING);
            let detail = match path {
                Some(path) => crate::walk::said_of(path, &detail),
                None => detail,
            };
            described(err, rests.at, detail)
        };
        self.hold_listed(policy, rests.what, &rests.met, described, unit)
    }

    /// Keep in `doubts` the listed bytes `met` that a chain was followed through: the first of
    /// each word the list gives, since all that is past it is in doubt. A later one is taken as
    /// what the read went on through.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn follow_through(
        &mut self,
        policy: crate::ReadPolicy,
        doubts: &mut Vec<BadRange>,
        met: Vec<BadRange>,
    ) {
        for range in met {
            if !doubts.iter().any(|held| held.why == range.why) {
                doubts.push(range);
            } else if !policy.is_fatal(Severity::Integrity) {
                self.take_listed(&range);
            }
        }
    }

    /// Record `finding`, which the read in progress goes on past. One already held is the same
    /// place read again, and is held once. One a strict read goes on past as well is no
    /// departure from what such a read hands back, and is not held.
    ///
    /// Compiled where a family is: with none there is no read to meet one.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn note(&mut self, finding: Finding) {
        self.note_as(finding, false);
    }

    /// [`note`](Self::note), for a finding that is a record in listed bytes where `listed` says
    /// so.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    fn note_as(&mut self, finding: Finding, listed: bool) {
        if !crate::ReadPolicy::Strict.is_fatal(finding.severity) {
            return;
        }
        self.met = self.met.saturating_add(1);
        let listing = self.bad_records.len();
        let (more, held, most) = if listed {
            (&mut self.more_bad_records, listing, Self::MAX_BAD_RECORDS)
        } else {
            (&mut self.more, self.findings.len() - listing, Self::MAX)
        };
        if *more {
            return;
        }
        let told = (
            finding.detail.clone(),
            finding.offset,
            finding.coordinates.clone(),
        );
        if self.held.contains(&told) {
            return;
        }
        if held == most {
            *more = true;
            return;
        }
        self.held.insert(told);
        if listed {
            self.bad_records.push(self.findings.len());
        }
        self.findings.push(finding);
    }
}

/// Build a [`Finding`] from a family's severity, subsystem, description, and named
/// coordinates, resolving the one coordinate that addresses bytes into an offset.
///
/// Every family's projection is this shape: name the coordinates outermost first, drop the
/// ones the deviation does not carry, and turn the unit-addressed one into a byte offset
/// under the filesystem's addressing unit. What differs between them is *which* coordinates
/// and which of those addresses bytes — a block for ext, a sector for a FAT — so those are
/// the arguments and the rest is here.
///
/// `coordinates` are `(name, value)` pairs in the order the family reports them, and a `None`
/// value is a coordinate this deviation does not have. `addressed` is the value that counts
/// in units of `unit` bytes, or [`None`] where the deviation is located only by something
/// whose place depends on the layout rather than on the number — a group, an inode, a
/// cluster — and so carries no offset.
///
/// The multiplication is checked. A block or sector number out of an untrusted image can be
/// anything, and a product that does not fit means the unit is not in the image at all, so
/// there is no offset to name rather than a wrapped one to name wrongly.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) fn project(
    severity: Severity,
    family: Family,
    category: &'static str,
    coordinates: &[(&'static str, Option<u64>)],
    addressed: Option<u64>,
    unit: u32,
    detail: &str,
) -> Finding {
    Finding {
        severity,
        family,
        category: Cow::Borrowed(category),
        offset: addressed.and_then(|value| value.checked_mul(u64::from(unit))),
        coordinates: coordinates
            .iter()
            .filter_map(|&(name, value)| value.map(|value| (Cow::Borrowed(name), value)))
            .collect(),
        detail: detail.to_string(),
    }
}

/// What a whole-filesystem scan found: every [`Deviation`] it met, in the order it walked
/// them.
///
/// A lenient read rejects no image, so an empty report means the filesystem is conformant to
/// what this crate's writer for that family emits, and a non-empty one is a list of findings
/// rather than a failure. [`has_fatal`](Self::has_fatal) applies a
/// [`ReadPolicy`](crate::ReadPolicy) threshold back to those findings.
///
/// This holds the family's own taxonomy, kept typed, which is what a consumer reasoning about
/// that format wants. Rendering it — as JSON, as SARIF, as a table — goes through
/// [`to_report`](Self::to_report), which projects into [`FindingReport`] so one document shape
/// serves every family.
///
/// A report holds at most [`Limits::max_findings`](crate::Limits::max_findings) deviations and
/// says so through [`is_truncated`](Self::is_truncated) when it stopped there.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ScanReport<A> {
    anomalies: Vec<A>,
    /// Reads the source failed. See [`source_failures`](Self::source_failures).
    source_failures: Vec<A>,
    truncated: bool,
    /// See [`bad_ranges_unasked`](Self::bad_ranges_unasked).
    bad_ranges_unasked: bool,
    /// The findings cap the scan that produced this report ran under — the
    /// [`Limits::max_findings`](crate::Limits::max_findings) it was opened with, which a
    /// caller may set to anything. Kept so a truncation notice names the bound that actually
    /// applied rather than the default constant, which need not be the same number.
    ///
    /// It is not serialized: the cap is a property of the scan that ran, not of the report's
    /// findings, and `truncated` already says whether it was reached.
    #[cfg_attr(feature = "serde", serde(skip))]
    cap: usize,
    /// The addressing unit of the filesystem scanned, in bytes, which turns a location into
    /// the byte offset a [`Finding`] carries. Zero for a report no scan produced, where there
    /// is nothing to convert.
    ///
    /// Not serialized for the same reason the cap is not: it describes the filesystem the
    /// scan ran over rather than any finding in it.
    #[cfg_attr(feature = "serde", serde(skip))]
    unit: u32,
}

impl<A> Default for ScanReport<A> {
    /// An empty report from a scan under the default limits.
    fn default() -> Self {
        Self {
            anomalies: Vec::new(),
            source_failures: Vec::new(),
            truncated: false,
            bad_ranges_unasked: false,
            cap: FindingReport::MAX_FINDINGS,
            unit: 0,
        }
    }
}

impl<A> ScanReport<A> {
    /// The deviations found, in scan order.
    #[must_use]
    pub fn anomalies(&self) -> &[A] {
        &self.anomalies
    }

    /// The reads the source failed while the scan ran, for a reason other than ending, in
    /// scan order.
    ///
    /// None is a deviation of the filesystem, and none counts towards
    /// [`worst_severity`](Self::worst_severity) or [`has_fatal`](Self::has_fatal): a disk
    /// returning an error says nothing about the filesystem on it. A report holding one is
    /// never [clean](Self::is_clean), since the scan did not look at what the failed read
    /// held. [`FindingReport::source_failures`] says the rest.
    #[must_use]
    pub fn source_failures(&self) -> &[A] {
        &self.source_failures
    }

    /// Whether the scan stopped at its findings cap with the filesystem still unfinished.
    ///
    /// A truncated report is a floor, not a full accounting: the filesystem holds at least
    /// these findings, and the scan did not look at the rest of it. Everything derived from
    /// the report — [`worst_severity`](Self::worst_severity), [`has_fatal`](Self::has_fatal)
    /// — is likewise a floor, and [`is_clean`](Self::is_clean) is `false` whatever the report
    /// holds, since a scan that stopped short has seen nothing that would let it call a
    /// filesystem clean.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Whether the reader had been told which bytes of the image are bad, which the scan asked
    /// nothing of. [`FindingReport::bad_ranges_unasked`] says the rest.
    #[must_use]
    pub fn bad_ranges_unasked(&self) -> bool {
        self.bad_ranges_unasked
    }

    /// Whether the scan looked at the whole filesystem and found nothing.
    ///
    /// A [`truncated`](Self::is_truncated) report is never clean, however few findings it
    /// holds. The cap can be set low enough that a scan stops before reporting anything — at
    /// zero, before reading a single structure — and an empty report from a scan that stopped
    /// is an absence of looking, not an absence of faults. A report holding a
    /// [source failure](Self::source_failures) is not clean either, for the same reason.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.truncated && self.anomalies.is_empty() && self.source_failures.is_empty()
    }
}

impl<A: Deviation> ScanReport<A> {
    /// A report holding what `met` records, from a scan that ran under `cap` over a
    /// filesystem addressing in units of `unit` bytes, and stopped early if `truncated`.
    ///
    /// The source failures among `met` are held apart from the deviations, in the order they
    /// were met, which is what keeps every family's scan from deciding it at each read.
    ///
    /// Compiled where a family is: with none there is no scan to produce one.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn new(met: Vec<A>, truncated: bool, cap: usize, unit: u32) -> Self {
        let (source_failures, anomalies) = met.into_iter().partition(Deviation::is_source_failure);
        Self {
            anomalies,
            source_failures,
            truncated,
            bad_ranges_unasked: false,
            cap,
            unit,
        }
    }

    /// This report, of a scan by a reader that was `told` of bad ranges.
    ///
    /// Compiled where a family is: with none there is no scan to produce one.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn leaving(mut self, told: &crate::bad_ranges::Listed) -> Self {
        self.bad_ranges_unasked = !told.is_empty();
        self
    }

    /// The severity of the most serious deviation, or `None` when the report is clean.
    #[must_use]
    pub fn worst_severity(&self) -> Option<Severity> {
        self.anomalies.iter().map(Deviation::severity).max()
    }

    /// Whether any deviation the scan found is fatal under `policy` — the same threshold
    /// [`ReadPolicy::Strict`] enforces when opening a filesystem. Under
    /// [`ReadPolicy::Lenient`] it is always `false`.
    ///
    /// This is the scan's verdict, which is not the whole of a strict read. A scan checks the
    /// metadata a strict read checks, but it does not follow every path, so a fault only a
    /// full read reaches leaves the scan clean while the read that reaches it still fails.
    ///
    /// [`ReadPolicy::Strict`]: crate::ReadPolicy::Strict
    /// [`ReadPolicy::Lenient`]: crate::ReadPolicy::Lenient
    #[must_use]
    pub fn has_fatal(&self, policy: crate::ReadPolicy) -> bool {
        self.anomalies.iter().any(|a| policy.is_fatal(a.severity()))
    }

    /// Project the report into the crate's family-agnostic frame, which is what renders.
    ///
    /// Each deviation becomes a [`Finding`] carrying the same severity, its family's own
    /// subsystem word as the category, its coordinates under that family's own names, and —
    /// where the location resolves to one — the byte offset it sits at. Truncation, the cap
    /// that caused it, the source failures, and any bad ranges left unasked carry across, so the
    /// projected report says the same thing about how much of the filesystem was looked at.
    #[must_use]
    pub fn to_report(&self) -> FindingReport {
        let project = |met: &[A]| met.iter().map(|a| a.to_finding(self.unit)).collect();
        let report = FindingReport::new(project(&self.anomalies), self.truncated, self.cap)
            .with_source_failures(project(&self.source_failures));
        FindingReport {
            bad_ranges_unasked: self.bad_ranges_unasked,
            ..report
        }
    }
}

/// What every family says of a filesystem a driver had mounted and did not put down.
///
/// One sentence for every family, because it is one fact each format records in a place of
/// its own: a FAT volume's boot sector or table, an exFAT volume's flags, an ext superblock's
/// state or its journal's recovery flag, a btrfs superblock's log tree, and an APFS checkpoint
/// a write began and did not finish. It says what the
/// record means rather than which field held it, so a caller reads the same line whichever
/// family answered. The record is the format working rather than failing, so a family whose
/// reader hands back everything the filesystem holds reports it at [`Severity::Cosmetic`],
/// and a strict read is unaffected by it. A record that names writes the reader leaves
/// unread is reported in the same sentence at [`Severity::Conformance`], and a strict read of
/// it is refused: a btrfs log tree, which its reader does not replay, and an ext journal
/// needing recovery, where the read is opened to leave it as it is.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) const NOT_CLEANLY_UNMOUNTED: &str =
    "the filesystem was not cleanly unmounted, so its metadata may not describe its contents";

/// What FAT and exFAT say of a volume whose driver recorded a failure of the medium under
/// it. Both formats keep the record beside the unmount state, and it means the same in each.
#[cfg(any(feature = "fat", feature = "exfat"))]
pub(crate) const MEDIUM_FAILURE: &str =
    "a driver recorded a failure of the medium this filesystem is on";

/// A bounded accumulator of deviations, which is what a scan collects into.
///
/// The bound is the whole reason it exists: how many deviations a filesystem yields is that
/// filesystem's own claim, and a handful of crafted structures can name the same blocks over
/// and over. A scan that collected all of them would have its memory decided by the bytes it
/// was pointed at.
///
/// Pushing past the cap drops the deviation and records the truncation, so what a scan holds
/// never exceeds what its report will carry. [`is_full`](Self::is_full) is what lets a scan
/// stop *looking* as well, rather than reading the rest of a filesystem for findings it would
/// discard.
///
/// Compiled where a family is: with none there is no scan to collect into one.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) struct Findings<A> {
    anomalies: Vec<A>,
    cap: usize,
    truncated: bool,
}

#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
impl<A> Findings<A> {
    /// An empty accumulator holding at most `cap` deviations.
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            anomalies: Vec::new(),
            cap,
            truncated: false,
        }
    }

    /// Record `anomaly`, or record that it was dropped because the cap was reached.
    pub(crate) fn push(&mut self, anomaly: A) {
        if self.anomalies.len() >= self.cap {
            self.truncated = true;
        } else {
            self.anomalies.push(anomaly);
        }
    }

    /// How many deviations are held, which a scan compares across a walk to know whether the
    /// walk found one.
    #[cfg(feature = "ext")]
    pub(crate) fn count(&self) -> usize {
        self.anomalies.len()
    }

    /// Whether a deviation held satisfies `is`.
    ///
    /// Compiled where a family asks it: ext and FAT, each of whether a scan has met a fault
    /// already.
    #[cfg(any(feature = "ext", feature = "fat"))]
    pub(crate) fn any(&self, is: impl FnMut(&A) -> bool) -> bool {
        self.anomalies.iter().any(is)
    }

    /// Whether the cap has been reached, so a scan may stop looking rather than keep reading
    /// a filesystem for deviations it would discard.
    ///
    /// Asking is not idle, which is why this takes `&mut self`: a scan that stops here has
    /// not looked at the rest of the filesystem, so reaching the cap *is* the truncation and
    /// is recorded as one. That is what makes a cap of zero produce an empty report that is
    /// not clean — an absence of findings from a scan that never looked is not a verdict
    /// about the image.
    pub(crate) fn is_full(&mut self) -> bool {
        if self.anomalies.len() >= self.cap {
            self.truncated = true;
        }
        self.truncated
    }

    /// Record what `other` holds, and its truncation, as this accumulator's own.
    ///
    /// One deviation is copied at a time and the copying stops at the cap, so carrying a
    /// bounded set into a report costs what the report keeps rather than what the set holds.
    ///
    /// Compiled where a family keeps what its open met for a later scan, which is exFAT's
    /// alone; a family that does the same widens the gate.
    #[cfg(feature = "exfat")]
    pub(crate) fn extend_from(&mut self, other: &Findings<A>)
    where
        A: Clone,
    {
        for anomaly in &other.anomalies {
            if self.is_full() {
                break;
            }
            self.anomalies.push(anomaly.clone());
        }
        self.truncated |= other.truncated;
    }

    /// How many deviations are held, and whether any was dropped: what a gate on the bound
    /// itself asks.
    #[cfg(all(test, feature = "exfat"))]
    pub(crate) fn held(&self) -> (usize, bool) {
        (self.anomalies.len(), self.truncated)
    }
}

#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
impl<A: Deviation> Findings<A> {
    /// The report these deviations make, over a filesystem addressing in units of `unit`
    /// bytes.
    pub(crate) fn into_report(self, unit: u32) -> ScanReport<A> {
        ScanReport::new(self.anomalies, self.truncated, self.cap, unit)
    }

    /// Whether a read of the source failed while these were gathered.
    ///
    /// A question only the whole filesystem answers — which clusters nothing reaches — has
    /// no answer then, since what the failed read held was not looked at.
    ///
    /// Compiled where a family asks such a question of a walk, which is FAT's and exFAT's.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn met_source_failure(&self) -> bool {
        self.anomalies.iter().any(Deviation::is_source_failure)
    }
}

/// Write one finding into `o`: `severity`, `family`, `category`, an `offset` when one is
/// known, a `location` holding the family's own coordinates, and the `detail`.
fn push_finding_json(mut o: Object<'_>, f: &Finding) {
    // Destructured exhaustively on purpose: a field added to `Finding` is a compile error
    // here, which forces a decision about the emitted record rather than letting a new fact
    // about a finding go silently unreported.
    let Finding {
        severity,
        family,
        category,
        offset,
        coordinates,
        detail,
    } = f;
    o.str("severity", severity.as_str());
    o.str("family", family.as_str());
    o.str("category", category);
    if let Some(offset) = offset {
        o.u64("offset", *offset);
    }
    push_coordinates_json(o.obj("location"), coordinates);
    o.str("detail", detail);
    o.end();
}

/// Write a finding's coordinates into `o`, one member per coordinate in the order the family
/// reported them.
fn push_coordinates_json(mut o: Object<'_>, coordinates: &[Coordinate]) {
    for (name, value) in coordinates {
        o.u64(name, *value);
    }
    o.end();
}

/// A compact one-line location for the human table: the coordinates as `name value`, joined
/// by spaces, or `-` when the finding carries none.
fn location_compact(f: &Finding) -> String {
    if f.coordinates.is_empty() {
        return "-".to_string();
    }
    f.coordinates
        .iter()
        .map(|(name, value)| format!("{name} {value}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The SARIF result level a severity maps to. SARIF offers three actionable levels;
/// `structural` and `integrity` both mean the image is unsound, so both are `error`, and
/// the exact severity is preserved in the result's `properties`.
fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Structural | Severity::Integrity => "error",
        Severity::Conformance => "warning",
        Severity::Cosmetic => "note",
    }
}

/// Append the SARIF `rules` array: one rule per distinct category present, in the order the
/// categories first appear, so every `ruleId` a result names is defined without emitting a
/// rule for a subsystem the scan said nothing about.
///
/// A rule is identified by `family/category`, because two families' subsystems may share a
/// word — a `directory` finding about a FAT is not a `directory` finding about an ext4 — and
/// a SARIF consumer grouping by `ruleId` would otherwise merge them.
fn push_sarif_rules(mut rules: Array<'_>, findings: &[Finding]) {
    let mut seen: Vec<String> = Vec::new();
    for f in findings {
        let id = rule_id(f);
        if seen.contains(&id) {
            continue;
        }
        let mut rule = rules.obj();
        rule.str("id", &id);
        rule.str("name", &id);
        let mut description = rule.obj("shortDescription");
        description.str(
            "text",
            &format!("{} {} finding", f.family.as_str(), f.category),
        );
        description.end();
        rule.end();
        seen.push(id);
    }
    rules.end();
}

/// The SARIF rule a finding belongs to: the family and its own subsystem word.
fn rule_id(f: &Finding) -> String {
    format!("{}/{}", f.family.as_str(), f.category)
}

/// Append one SARIF result: its rule, level (from the severity), message (the detail), a
/// location carrying the artifact, the byte offset, and the logical address when any is
/// known, and the full typed value in `properties`.
fn push_sarif_result(mut result: Object<'_>, f: &Finding, artifact_uri: Option<&str>) {
    result.str("ruleId", &rule_id(f));
    result.str("level", sarif_level(f.severity));
    let mut message = result.obj("message");
    message.str("text", &f.detail);
    message.end();

    // Emit `locations` only when there is something to record: an empty location object
    // would carry nothing.
    let has_address = !f.coordinates.is_empty();
    if artifact_uri.is_some() || f.offset.is_some() || has_address {
        let mut locations = result.arr("locations");
        let mut location = locations.obj();
        if artifact_uri.is_some() || f.offset.is_some() {
            let mut physical = location.obj("physicalLocation");
            if let Some(uri) = artifact_uri {
                let mut artifact = physical.obj("artifactLocation");
                artifact.str("uri", uri);
                artifact.end();
            }
            if let Some(offset) = f.offset {
                let mut address = physical.obj("address");
                address.u64("absoluteAddress", offset);
                address.end();
            }
            physical.end();
        }
        if has_address {
            let mut logical = location.arr("logicalLocations");
            let mut named = logical.obj();
            named.str("fullyQualifiedName", &location_compact(f));
            named.end();
            logical.end();
        }
        location.end();
        locations.end();
    }

    push_sarif_properties(result.obj("properties"), f);
    result.end();
}

/// Append the SARIF `properties` bag: the exact severity, family, and category as strings,
/// the byte offset when known, and each coordinate — everything SARIF's three-level `level`
/// and its location model cannot themselves carry.
fn push_sarif_properties(mut o: Object<'_>, f: &Finding) {
    o.str("severity", f.severity.as_str());
    o.str("family", f.family.as_str());
    o.str("category", &f.category);
    if let Some(offset) = f.offset {
        o.u64("offset", offset);
    }
    for (name, value) in &f.coordinates {
        o.u64(name, *value);
    }
    o.end();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every case here needs a family to attribute a finding to, and a build with no family
    /// compiles no `Family` variant. The rendering is the same whichever family reports it,
    /// so one is enough.
    #[cfg(feature = "ext")]
    fn finding(
        severity: Severity,
        category: &'static str,
        coords: &[(&'static str, u64)],
    ) -> Finding {
        Finding {
            severity,
            family: Family::Ext,
            category: Cow::Borrowed(category),
            offset: None,
            coordinates: coords
                .iter()
                .map(|(n, v)| (Cow::Borrowed(*n), *v))
                .collect(),
            detail: "something is wrong".to_string(),
        }
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_finding_is_one_line_naming_its_place_where_it_has_one() {
        let placed = finding(Severity::Integrity, "Inode", &[("inode", 13)]);
        assert_eq!(
            placed.to_string(),
            "Inode (integrity) at inode 13: something is wrong"
        );
        let whole = finding(Severity::Conformance, "Journal", &[]);
        assert_eq!(
            whole.to_string(),
            "Journal (conformance): something is wrong"
        );
    }

    #[cfg(feature = "ext")]
    #[test]
    fn what_a_read_passed_over_is_held_once_and_up_to_its_bound() {
        let mut passed = PassedDeviations::new();
        assert!(passed.is_empty() && !passed.has_more());

        let at = |block| finding(Severity::Integrity, "Inode", &[("block", block)]);
        passed.note(at(0));
        passed.note(at(0));
        assert_eq!(passed.findings(), [at(0)], "one place read twice is one");

        for block in 0..PassedDeviations::MAX as u64 {
            passed.note(at(block));
        }
        assert_eq!(passed.findings().len(), PassedDeviations::MAX);
        assert!(!passed.has_more(), "the bound is met and not passed");

        passed.note(at(u64::MAX));
        assert_eq!(passed.findings().len(), PassedDeviations::MAX);
        assert!(passed.has_more() && !passed.is_empty());

        // Records in listed bytes have a bound of their own, and are told from the image's.
        for block in 0..=PassedDeviations::MAX as u64 {
            passed.note_as(at(1 << 32 | block), true);
        }
        assert_eq!(passed.bad_records().count(), PassedDeviations::MAX + 1);
        assert_eq!(passed.of_the_image().count(), PassedDeviations::MAX);
        assert!(passed.of_the_image().all(|f| f.coordinates[0].1 < 1 << 32));
        assert!(!passed.has_more_bad_records());
        for block in 0..=PassedDeviations::MAX_BAD_RECORDS as u64 {
            passed.note_as(at(1 << 33 | block), true);
        }
        let held = passed.bad_records().count();
        assert_eq!(held, PassedDeviations::MAX_BAD_RECORDS);
        assert!(passed.has_more_bad_records());
    }

    #[test]
    fn severity_orders_least_to_most_serious() {
        // A policy sets its fatal line by comparison, so the order is the contract.
        assert!(Severity::Cosmetic < Severity::Conformance);
        assert!(Severity::Conformance < Severity::Integrity);
        assert!(Severity::Integrity < Severity::Structural);
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_finding_renders_its_coordinates_as_a_location_object() {
        let mut f = finding(Severity::Integrity, "group descriptor", &[("group", 3)]);
        f.offset = Some(4096);
        let report = FindingReport::new(vec![f], false, 10);
        let json = report.to_json();
        assert!(json.contains("\"family\":\"ext\""), "{json}");
        assert!(json.contains("\"category\":\"group descriptor\""), "{json}");
        assert!(json.contains("\"offset\":4096"), "{json}");
        assert!(json.contains("\"location\":{\"group\":3}"), "{json}");
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_finding_with_no_coordinates_renders_an_empty_location() {
        // The member is always present, so a consumer reads one shape rather than two.
        let report = FindingReport::new(
            vec![finding(Severity::Cosmetic, "superblock", &[])],
            false,
            10,
        );
        assert!(report.to_json().contains("\"location\":{}"));
        // And the table says so rather than leaving the column blank.
        assert!(report.to_table().contains(" -  "));
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_clean_report_is_clean_and_a_truncated_one_never_is() {
        let clean = FindingReport::default();
        assert!(clean.is_clean());
        assert_eq!(clean.worst_severity(), None);
        assert_eq!(clean.to_table(), "no findings\n");

        // A scan that stopped short has seen nothing that would let it call an image clean,
        // however few findings it gathered on the way.
        let stopped = FindingReport::new(Vec::new(), true, 0);
        assert!(!stopped.is_clean());
        let table = stopped.to_table();
        assert!(table.contains("truncated at 0 findings"), "{table}");
        assert!(stopped.to_json().contains("\"truncated\":true"));
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_report_whose_scan_asked_nothing_of_the_bad_ranges_says_so_in_every_rendering() {
        let asked = FindingReport::default();
        let unasked = FindingReport {
            bad_ranges_unasked: true,
            ..FindingReport::default()
        };
        assert!(unasked.is_clean(), "the scan found nothing in the image");
        for (report, said) in [(asked, false), (unasked, true)] {
            assert_eq!(report.bad_ranges_unasked(), said);
            let json = report.to_json();
            assert!(json.contains(&format!("\"bad_ranges_unasked\":{said}")));
            assert_eq!(report.to_table().contains(BAD_RANGES_UNASKED), said);
            let sarif = report.to_sarif(None);
            assert_eq!(sarif.contains(BAD_RANGES_UNASKED), said, "{sarif}");
            assert_eq!(sarif.contains("\"level\":\"note\""), said, "{sarif}");
            assert!(!sarif.contains("\"executionSuccessful\":false"), "{sarif}");
        }
    }

    #[cfg(feature = "ext")]
    #[test]
    fn the_worst_severity_is_the_maximum() {
        let report = FindingReport::new(
            vec![
                finding(Severity::Cosmetic, "superblock", &[]),
                finding(Severity::Structural, "inode", &[("inode", 12)]),
                finding(Severity::Conformance, "directory", &[]),
            ],
            false,
            10,
        );
        assert_eq!(report.worst_severity(), Some(Severity::Structural));
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_sarif_rule_is_named_for_the_family_as_well_as_the_subsystem() {
        // Two families can both call a subsystem `directory`, and a consumer grouping by
        // ruleId would merge findings about different formats if the family were dropped.
        let report = FindingReport::new(
            vec![finding(Severity::Structural, "directory", &[])],
            false,
            10,
        );
        let sarif = report.to_sarif(None);
        assert!(sarif.contains("\"id\":\"ext/directory\""), "{sarif}");
        assert!(sarif.contains("\"ruleId\":\"ext/directory\""), "{sarif}");
        assert!(sarif.contains("\"level\":\"error\""), "{sarif}");
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_known_byte_offset_becomes_a_sarif_address() {
        let mut f = finding(Severity::Integrity, "superblock", &[]);
        f.offset = Some(1024);
        let sarif = FindingReport::new(vec![f], false, 10).to_sarif(None);
        assert!(sarif.contains("\"absoluteAddress\":1024"), "{sarif}");
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_detail_reaches_a_document_escaped() {
        // A finding's detail carries the image's own bytes, and both projections put it in
        // a JSON string. The escaping is `crate::escape`'s and is tested there; what is
        // asserted here is that the projections go through it, so nothing an image chose
        // reaches a document able to act on whatever prints it.
        let mut f = finding(Severity::Structural, "directory", &[]);
        f.detail = "a name \u{1b}[2J\u{202e} chose".to_string();
        for document in [
            FindingReport::new(vec![f.clone()], false, 10).to_json(),
            FindingReport::new(vec![f], false, 10).to_sarif(None),
        ] {
            assert!(document.contains(r"\u001b[2J\u202e chose"), "{document}");
            assert!(!document.chars().any(char::is_control), "{document}");
        }
    }
}
