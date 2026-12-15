// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Command result types shared by producers and output code.

use serde::Serialize;

/// A line of `abd update --json`.
#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "lowercase")]
pub enum Update {
    Start {
        lists: usize,
    },
    List {
        url: String,
        state: ListState,
        rules: Option<usize>,
        error: Option<String>,
    },
    Done {
        updated: usize,
        unchanged: usize,
        failed: usize,
        exclusions_ready: bool,
        exclusions_failed: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListState {
    Fetching,
    Updated,
    Unchanged,
    Failed,
}

#[derive(Debug, PartialEq, Eq, serde::Deserialize, Serialize)]
pub struct RulesCheck {
    pub rules: usize,
    pub issues: Vec<Issue>,
}

#[derive(Debug, PartialEq, Eq, serde::Deserialize, Serialize)]
pub struct Issue {
    pub line: usize,
    pub text: String,
    pub kind: IssueKind,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    Invalid,
    Unsupported,
    Inapplicable,
    Untrusted,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub blocked: bool,
    pub rule: Option<String>,
    /// The address of the list the rule is in, `rules` for the user's.
    pub source: Option<String>,
    pub exception: Option<String>,
    /// The address of the list the exception is in, `rules` for the user's.
    pub exception_source: Option<String>,
    /// Identifies the rule files used for a method-specific diagnostic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTrial {
    pub rule: String,
    pub app: String,
    pub host: String,
    pub url: Option<String>,
    pub method: Option<String>,
    pub page: Option<String>,
    pub kind: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RulePreview {
    pub matched: bool,
}

#[derive(Debug, Serialize)]
pub struct RuleEdit {
    pub changed: bool,
}

/// A line of `abd watch --json`: a request, or a connection.
#[derive(Debug, Serialize)]
pub struct Event {
    /// Milliseconds since the epoch.
    pub time: u64,
    pub app: String,
    pub verdict: Seen,
    pub host: String,
    pub url: Option<String>,
    pub page: Option<String>,
    pub kind: Option<&'static str>,
    pub reason: Option<Reason>,
    pub stage: Stage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<LocalAction>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rewritten: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Dns,
    Connection,
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalAction {
    Temporary,
    Redirect,
    Substitute,
}

/// What became of a request or a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    Blocked,
    Allowed,
    HostBlocked,
    Passed,
    DnsFailed,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTransport {
    Udp,
    Tcp,
    Doh,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsOutcome {
    Blocked,
    AliasBlocked,
    Reply,
    Truncated,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct DnsEvent {
    pub transport: DnsTransport,
    pub query_type: u16,
    pub outcome: DnsOutcome,
    pub elapsed_ms: u64,
    pub rcode: Option<u8>,
}

/// Events left out because the watcher fell behind.
#[derive(Debug, Serialize)]
pub struct Dropped {
    pub dropped: u64,
}

/// Why a connection is handed on unread, as `abd watch` names it.
#[derive(Debug, PartialEq, Eq, Clone, Copy, serde::Serialize)]
#[serde(into = "&'static str")]
pub enum Reason {
    /// The app does not accept us for the host.
    Pinned,
    /// URL filtering is off or HTTPS inspection is unavailable.
    DomainOnly,
    /// One or more HTTPS exclusion sources have no usable copy.
    ExclusionsPending,
    /// An exclusion list names the host.
    Excluded,
    /// The user trusts the host.
    Trusted,
    /// The user let this app reach this host for a limited time.
    Temporary,
    /// The server's certificate says not to decrypt.
    Sensitive,
    /// No host name in the ClientHello.
    NoName,
    /// The app cannot be made to trust us yet.
    Untrusted,
    /// The server could not be verified.
    Unverified,
}

impl Reason {
    pub(crate) const ALL: [Self; 10] = [
        Self::Pinned,
        Self::DomainOnly,
        Self::ExclusionsPending,
        Self::Excluded,
        Self::Trusted,
        Self::Temporary,
        Self::Sensitive,
        Self::NoName,
        Self::Untrusted,
        Self::Unverified,
    ];
}

// Stats and live decisions use the same stable names across versions.
impl From<Reason> for &'static str {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Pinned => "pinned",
            Reason::DomainOnly => "hosts_only",
            Reason::ExclusionsPending => "exclusions_pending",
            Reason::Excluded => "excluded",
            Reason::Trusted => "trusted",
            Reason::Temporary => "temporary",
            Reason::Sensitive => "sensitive",
            Reason::NoName => "no_name",
            Reason::Untrusted => "untrusted",
            Reason::Unverified => "unverified",
        }
    }
}

#[derive(serde::Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TemporaryMode {
    AllowHost,
    AllowPath,
    SkipHttps,
}

#[derive(serde::Deserialize, Serialize, Debug, Clone)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum TemporaryCommand {
    List,
    Grant {
        app: String,
        host: String,
        mode: TemporaryMode,
        address: Option<String>,
        minutes: u16,
    },
    Revoke {
        id: String,
    },
}

#[derive(serde::Deserialize, Serialize, Debug, Clone)]
pub struct TemporaryEntry {
    pub id: String,
    pub app: String,
    pub host: String,
    pub mode: TemporaryMode,
    pub address: Option<String>,
    pub remaining_ms: u64,
}

#[derive(serde::Deserialize, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TemporaryIssue {
    Conflict,
    Full,
    Inactive,
}

#[derive(serde::Deserialize, Serialize, Debug, Default)]
pub struct TemporaryState {
    pub entries: Vec<TemporaryEntry>,
    pub issue: Option<TemporaryIssue>,
}
