//! Wire representation of the comparison alongside the held raw and native
//! observations. The full diagnostic views keep their original JSON form.
use crate::{
    ntfs_source_view::{SecurityView, TimestampView},
    ntfs_stream_attestation::{Check, MATCHED_DETAIL},
};
use serde::{Serialize, Serializer};

#[derive(Serialize)]
struct StoredCheck<'a> {
    matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

impl<'a> From<&'a Check> for StoredCheck<'a> {
    fn from(check: &'a Check) -> Self {
        Self {
            matched: check.matched,
            detail: (!check.matched || check.detail != MATCHED_DETAIL).then_some(&check.detail),
        }
    }
}

pub(super) fn check<S: Serializer>(value: &Check, serializer: S) -> Result<S::Ok, S::Error> {
    StoredCheck::from(value).serialize(serializer)
}

pub(super) fn optional_check<S: Serializer>(
    value: &Option<Check>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value.as_ref().map(StoredCheck::from).serialize(serializer)
}

/// An absent native timestamp array equals the stored array.
pub(super) fn timestamps<S: Serializer>(
    value: &Option<TimestampView>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct StoredTimes<'a> {
        stored: &'a [u64; 4],
        #[serde(skip_serializing_if = "Option::is_none")]
        native_before: Option<&'a [u64; 4]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        native_after: Option<&'a [u64; 4]>,
        cached_access_differs: bool,
        preservation_authority: &'static str,
    }
    value
        .as_ref()
        .map(|view| StoredTimes {
            stored: &view.stored,
            native_before: (view.native_before != view.stored).then_some(&view.native_before),
            native_after: (view.native_after != view.stored).then_some(&view.native_after),
            cached_access_differs: view.cached_access_differs,
            preservation_authority: view.preservation_authority,
        })
        .serialize(serializer)
}

/// The complete API descriptor remains in the pinned native report. The
/// expected tree needs its own copy only for differing security views.
pub(super) fn security<S: Serializer>(
    value: &Option<SecurityView>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct StoredSecurity<'a> {
        stored_sha256: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        api_descriptor_hex: Option<&'a str>,
        api_matches_stored: bool,
        api_stable: bool,
        target_must_reproduce_both_views: bool,
    }
    value
        .as_ref()
        .map(|view| StoredSecurity {
            stored_sha256: &view.stored_sha256,
            api_descriptor_hex: (!view.api_matches_stored).then_some(&view.api_descriptor_hex),
            api_matches_stored: view.api_matches_stored,
            api_stable: view.api_stable,
            target_must_reproduce_both_views: view.target_must_reproduce_both_views,
        })
        .serialize(serializer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct Row {
        #[serde(serialize_with = "check")]
        check: Check,
        #[serde(serialize_with = "timestamps")]
        times: Option<TimestampView>,
        #[serde(serialize_with = "security")]
        security: Option<SecurityView>,
    }

    #[test]
    fn comparison_omits_redundant_facts_and_retains_distinct_evidence() {
        let mut row = Row {
            check: Check::from(Ok(())),
            times: Some(TimestampView {
                stored: [1, 2, 3, 4],
                native_before: [1, 2, 3, 4],
                native_after: [1, 5, 3, 4],
                cached_access_differs: true,
                preservation_authority: "the frozen source",
            }),
            security: Some(SecurityView {
                stored_sha256: "a".repeat(64),
                api_descriptor_hex: "0102".repeat(64),
                api_matches_stored: true,
                api_stable: true,
                target_must_reproduce_both_views: true,
            }),
        };
        let compact = serde_json::to_value(&row).unwrap();
        assert_eq!(compact["check"], serde_json::json!({"matched":true}));
        assert_eq!(compact["times"]["stored"], serde_json::json!([1, 2, 3, 4]));
        assert!(compact["times"].get("native_before").is_none());
        assert_eq!(
            compact["times"]["native_after"],
            serde_json::json!([1, 5, 3, 4])
        );
        assert!(compact["security"].get("api_descriptor_hex").is_none());
        assert_eq!(compact["security"]["stored_sha256"], "a".repeat(64));

        // Differing views need their own exact bytes. Custom success notes
        // and refusals both retain their original text.
        row.security.as_mut().unwrap().api_matches_stored = false;
        row.check.detail = "contents were held to proved extents".into();
        let distinct = serde_json::to_value(&row).unwrap();
        assert_eq!(
            distinct["security"]["api_descriptor_hex"],
            "0102".repeat(64)
        );
        assert_eq!(distinct["check"]["detail"], row.check.detail);
        row.check = Check::from(Err(anyhow::anyhow!("the comparison refused")));
        assert_eq!(
            serde_json::to_value(&row).unwrap()["check"]["detail"],
            row.check.detail
        );
    }
}
