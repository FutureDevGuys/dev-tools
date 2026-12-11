//! Where Dev Tools products are published, and how to find the newest one.
//!
//! Every product and the release administrator use this one description, so a
//! change to the repository, its hosts or its list format is made once.

use super::{
    select_stable_release_assets_with_fallback, ArtifactUrlPolicy, HttpsPolicy,
    SelectedReleaseAssets, RELEASE_INDEX_LIMIT,
};
use anyhow::{bail, Context, Result};
use std::time::Duration;

const LIST_URL: &str = "https://api.github.com/repos/FutureDevGuys/dev-tools/releases?per_page=100";
const PAGE_LIMIT: u64 = 4 * 1024 * 1024;
const PAGE_COUNT_LIMIT: u32 = 100;
/// GitHub's page size when a URL does not choose one, and the most it returns.
const DEFAULT_PAGE_SIZE: usize = 30;
const LARGEST_PAGE_SIZE: usize = 100;

/// Base of every published asset's canonical download URL.
pub const PRODUCT_DOWNLOAD_BASE: &str =
    "https://github.com/FutureDevGuys/dev-tools/releases/download/";

/// The only place a signed product manifest may point its artifact.
pub fn product_artifact_url_policy() -> ArtifactUrlPolicy {
    ArtifactUrlPolicy::GitHubRelease {
        owner: "FutureDevGuys".into(),
        repository: "dev-tools".into(),
    }
}

/// Hosts that serve the release list and the published assets.
pub fn product_https_policy(user_agent: String) -> HttpsPolicy {
    HttpsPolicy {
        allowed_hosts: [
            "api.github.com",
            "github.com",
            "objects.githubusercontent.com",
            "github-releases.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        max_redirects: 3,
        timeout: Duration::from_secs(30),
        user_agent,
    }
}

/// Find the newest stable release of `product`, however many releases exist.
///
/// `fetch_page` receives each list page's URL and size bound. `list_url`
/// replaces the published list's address. The returned metadata URLs are not
/// yet trusted: the documents behind them still need normal authentication.
pub fn latest_product_release(
    product: &str,
    list_url: Option<&str>,
    fetch_page: impl FnMut(&str, u64) -> Result<Vec<u8>>,
) -> Result<SelectedReleaseAssets> {
    select_stable_release_assets_with_fallback(
        &read_release_list(list_url.unwrap_or(LIST_URL), fetch_page)?,
        product,
        "dev-tools-root.json",
        &format!("{product}-stable.json"),
        Some(PRODUCT_DOWNLOAD_BASE),
    )
}

/// Join every page into one list. The first request uses `list_url` unchanged,
/// and its `per_page` decides which page is the last. A plain file answers every
/// page with the same releases, so a repeated page also ends the list.
fn read_release_list(
    list_url: &str,
    mut fetch_page: impl FnMut(&str, u64) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut releases: Vec<serde_json::Value> = Vec::new();
    let mut total_bytes = 0_usize;
    let mut page_url = list_url.to_owned();
    for page in 1..=PAGE_COUNT_LIMIT {
        let bytes = fetch_page(&page_url, PAGE_LIMIT)?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > RELEASE_INDEX_LIMIT {
            bail!("release index exceeds its public size contract");
        }
        let mut entries: Vec<serde_json::Value> =
            serde_json::from_slice(&bytes).context("parse stable release index")?;
        let count = entries.len();
        let repeated = entries
            .first()
            .is_some_and(|first| releases.first() == Some(first));
        if !repeated {
            releases.append(&mut entries);
        }

        let mut next = url::Url::parse(list_url).context("parse release index URL")?;
        let page_size = next
            .query_pairs()
            .find(|(name, _)| name == "per_page")
            .and_then(|(_, value)| value.parse().ok())
            .unwrap_or(DEFAULT_PAGE_SIZE)
            .clamp(1, LARGEST_PAGE_SIZE);
        if repeated || count < page_size {
            return serde_json::to_vec(&releases).context("encode stable release index");
        }
        next.query_pairs_mut()
            .append_pair("page", &(page + 1).to_string());
        page_url = next.into();
    }
    bail!("release index has too many pages")
}
