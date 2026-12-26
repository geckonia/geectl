//! The authenticated user's OBS notifications (`GET
//! /my/notifications`): the queue behind the web UI's
//! notification count — comments, request state changes, and
//! the rest, newest first.
//!
//! The endpoint is part of the API routes
//! (`Person::NotificationsController`), not a web-UI session
//! surface: it answers the same credentials as every other OBS
//! read, with XML. Filters are `kind`, `state`
//! (`unread`/`read`, default unread), `project`, and `group`.
//! The server pages at 30, or up to 300 with `show_maximum=1`;
//! the read pages until it holds the advertised count, bounded,
//! so a count the pages never reach is an error, never a
//! silently partial list. Read-only: marking a notification
//! read is a separate write this module does not perform.

use super::ObsClient;
use super::elements;
use super::meta_envelope;
use super::single_element_text;
use super::tag_attr;
use crate::debug::strip_terminal_controls;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::valid_obs_name;
use crate::url::build_url;

/// One OBS notification for the authenticated user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// The notification id.
    pub id: u64,
    /// The server's one-line title. Free text from other users'
    /// actions: terminal controls are stripped at parse.
    pub title: String,
    /// The event kind, underscored (`comment_for_request`,
    /// `request_statechange`, `request_create`, ...).
    pub event_type: String,
    /// The comment text, for comment events.
    pub comment: Option<String>,
    /// The event description, when the payload carries one.
    pub description: Option<String>,
    /// The request state, for request events.
    pub state: Option<String>,
    /// When the event happened, as the server spells it.
    pub when: Option<String>,
    /// Who caused the event, when the payload names them.
    pub who: Option<String>,
    /// The request the notification is about, when it is about
    /// one.
    pub request_number: Option<u64>,
}

/// Which notifications to list: the `kind`/`state`/`project`/
/// `group` filters of `GET /my/notifications`. The default is
/// every unread notification, the UI's count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotificationQuery {
    /// Only this kind (`comments`, `requests`,
    /// `incoming_requests`, ...; the server's filter list).
    /// `None` is `all`.
    pub kind: Option<String>,
    /// Only read notifications instead of unread ones.
    pub read: bool,
    /// Only notifications for this project.
    pub project: Option<String>,
    /// Only notifications for this group.
    pub group: Option<String>,
}

/// The `kind` filters the server accepts
/// (`Person::NotificationsController::ALLOWED_FILTERS`).
pub const NOTIFICATION_KINDS: &[&str] = &[
    "all",
    "comments",
    "requests",
    "incoming_requests",
    "outgoing_requests",
    "relationships_created",
    "relationships_deleted",
    "build_failures",
    "reports",
    "reviews",
    "workflow_runs",
    "appealed_decisions",
    "decisions",
    "member_on_groups",
];

/// Parse one page of a notifications document: the advertised
/// total count and the page's notifications. None when the
/// document is not a notifications page — an unexpected
/// response is an error, never an empty list. A notification
/// without a numeric id, a title, or an event type fails the
/// page: a skipped row could hide exactly the comment the
/// caller is triaging.
pub(crate) fn parse_notifications_page(body: &str) -> Option<(u64, Vec<Notification>)> {
    let (root, inner) = meta_envelope(body, "notifications").ok()?;
    let count: u64 = tag_attr(&root, "count")?.trim().parse().ok()?;
    let mut notifications = Vec::new();
    for (element, element_inner) in elements(inner, "notification").ok()? {
        let id: u64 = tag_attr(&element, "id")?.trim().parse().ok()?;
        let text = |tag: &str| -> Option<Option<String>> {
            match single_element_text(&element_inner, tag, "notification", "OBS notification") {
                Ok(value) => Some(
                    value
                        .map(|value| strip_terminal_controls(value.trim()))
                        .filter(|value| !value.is_empty()),
                ),
                Err(_) => None,
            }
        };
        notifications.push(Notification {
            id,
            title: text("title")??,
            event_type: text("event_type")??,
            comment: text("comment")?,
            description: text("description")?,
            state: text("state")?,
            when: text("when")?,
            who: text("who")?,
            request_number: match text("request_number")? {
                Some(value) => Some(value.trim().parse().ok()?),
                None => None,
            },
        });
    }
    Some((count, notifications))
}

impl ObsClient<'_> {
    /// List the authenticated user's notifications (`GET
    /// /my/notifications`), newest first, following the
    /// server's paging until the advertised count is held.
    /// Requires credentials (validated at client construction).
    /// The page walk is bounded: a count the pages never reach
    /// fails naming the filter to narrow, never a partial list
    /// presented as the whole queue.
    pub fn notifications(
        &self,
        query: &NotificationQuery,
    ) -> Result<Vec<Notification>, GeectlError> {
        if let Some(kind) = &query.kind
            && !NOTIFICATION_KINDS.contains(&kind.as_str())
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "unknown notification kind: {kind:?} (known: {})",
                    NOTIFICATION_KINDS.join(", ")
                ),
            ));
        }
        if let Some(project) = &query.project
            && !valid_obs_name(project)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if let Some(group) = &query.group
            && !valid_obs_name(group)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS group name: {group:?}"),
            ));
        }
        // `show_maximum` lifts the page to the server's 300-row
        // maximum; past that, `page` walks the rest.
        const PAGE_CAP: usize = 100;
        let mut all: Vec<Notification> = Vec::new();
        let mut page = 1usize;
        loop {
            if page > PAGE_CAP {
                return Err(GeectlError::new(
                    ErrorKind::SearchTooBroad,
                    format!(
                        "the notifications list exceeds the bounded read of {PAGE_CAP} pages; narrow it with a kind, project, or group filter and retry"
                    ),
                ));
            }
            let page_arg = page.to_string();
            let mut params: Vec<(&str, &str)> = vec![("show_maximum", "1"), ("page", &page_arg)];
            if let Some(kind) = &query.kind {
                params.push(("kind", kind));
            }
            if query.read {
                params.push(("state", "read"));
            }
            if let Some(project) = &query.project {
                params.push(("project", project));
            }
            if let Some(group) = &query.group {
                params.push(("group", group));
            }
            let url = build_url(&self.base, &["my", "notifications"], &params);
            let body = self.http.get_with(&url, &self.credentials)?;
            let (count, items) = parse_notifications_page(&body).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS notifications response",
                )
            })?;
            let page_len = items.len();
            if page == 1 && page_len > count as usize {
                // More rows than the advertised total on the
                // first page is a contradictory document, never
                // a list to silently shorten.
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS notifications response: {page_len} rows on the first page but count {count} advertised"
                    ),
                ));
            }
            // A notification arriving between pages shifts the
            // offsets, so a later page can repeat ids already
            // held; dedupe by id and keep paging until the
            // unique rows reach the advertised count, or the
            // tail would be missed behind the duplicates.
            for item in items {
                if !all.iter().any(|held| held.id == item.id) {
                    all.push(item);
                }
            }
            if all.len() >= count as usize {
                // The count can shrink between pages (a
                // notification read elsewhere); never return
                // more than the latest advertised total.
                all.truncate(count as usize);
                break;
            }
            if page_len == 0 {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the OBS notifications list ended early: {count} advertised but only {} read",
                        all.len()
                    ),
                ));
            }
            page += 1;
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const PAGE: &str = "<notifications count=\"2\">\
        <total_pages>1</total_pages><current_page>1</current_page>\
        <notification id=\"94564848\">\
        <title>Request 1407906 commented by staging-bot</title>\
        <event_type>comment_for_request</event_type>\
        <comment>please fix</comment>\
        <when>2026-12-26T09:00:00</when><who>staging-bot</who>\
        <request_number>1407906</request_number>\
        </notification>\
        <notification id=\"94579566\">\
        <title>Request 1395817 changed from new to accepted</title>\
        <event_type>request_statechange</event_type>\
        <state>accepted</state><request_number>1395817</request_number>\
        </notification>\
        </notifications>";

    #[test]
    fn notifications_parse_the_server_document() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/my/notifications?show_maximum=1&page=1",
            PAGE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let notifications = client.notifications(&NotificationQuery::default()).unwrap();
        assert_eq!(notifications.len(), 2);
        assert_eq!(notifications[0].id, 94564848);
        assert_eq!(notifications[0].event_type, "comment_for_request");
        assert_eq!(notifications[0].comment.as_deref(), Some("please fix"));
        assert_eq!(notifications[0].request_number, Some(1407906));
        assert_eq!(notifications[1].state.as_deref(), Some("accepted"));
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.get_calls()[0].1, "the read is credentialed");
    }

    #[test]
    fn notifications_empty_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/my/notifications?show_maximum=1&page=1",
            "<notifications count=\"0\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .notifications(&NotificationQuery::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn notifications_page_past_one_page() {
        let page1 = "<notifications count=\"2\"><notification id=\"2\">\
            <title>b</title><event_type>request_create</event_type></notification></notifications>";
        let page2 = "<notifications count=\"2\"><notification id=\"1\">\
            <title>a</title><event_type>request_create</event_type></notification></notifications>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/my/notifications?show_maximum=1&page=1&kind=comments&state=read",
                page1,
            )
            .with_get(
                "https://api.opensuse.org/my/notifications?show_maximum=1&page=2&kind=comments&state=read",
                page2,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let query = NotificationQuery {
            kind: Some("comments".to_string()),
            read: true,
            project: None,
            group: None,
        };
        let notifications = client.notifications(&query).unwrap();
        assert_eq!(
            notifications.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![2, 1]
        );
    }

    #[test]
    fn notifications_dedupe_ids_shifted_between_pages() {
        // A notification arriving between pages shifts offsets:
        // page 2 repeats id 2, and the tail (id 1) sits behind
        // the duplicate. The read dedupes and keeps paging
        // until the unique rows reach the count.
        fn page(ids: &[u64]) -> String {
            let mut body = "<notifications count=\"3\">".to_string();
            for id in ids {
                body.push_str(&format!(
                    "<notification id=\"{id}\"><title>t{id}</title>\
                     <event_type>request_create</event_type></notification>"
                ));
            }
            body.push_str("</notifications>");
            body
        }
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/my/notifications?show_maximum=1&page=1",
                &page(&[3, 2]),
            )
            .with_get(
                "https://api.opensuse.org/my/notifications?show_maximum=1&page=2",
                &page(&[2, 1]),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let notifications = client.notifications(&NotificationQuery::default()).unwrap();
        assert_eq!(
            notifications.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
    }

    #[test]
    fn notifications_first_page_overlong_is_an_error() {
        // More rows than the advertised count is contradictory,
        // never a list to silently shorten (count=0 included).
        for body in [
            "<notifications count=\"1\">\
             <notification id=\"2\"><title>b</title><event_type>request_create</event_type></notification>\
             <notification id=\"1\"><title>a</title><event_type>request_create</event_type></notification>\
             </notifications>",
            "<notifications count=\"0\">\
             <notification id=\"1\"><title>a</title><event_type>request_create</event_type></notification>\
             </notifications>",
        ] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/my/notifications?show_maximum=1&page=1",
                body,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .notifications(&NotificationQuery::default())
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
        }
    }

    #[test]
    fn notifications_unexpected_response_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/my/notifications?show_maximum=1&page=1",
            "<person><login>alice</login></person>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .notifications(&NotificationQuery::default())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn notifications_unknown_kind_fails_before_any_read() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let query = NotificationQuery {
            kind: Some("bogus".to_string()),
            ..NotificationQuery::default()
        };
        let err = client.notifications(&query).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn notifications_require_credentials() {
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }
}
