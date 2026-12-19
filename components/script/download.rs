/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::sync::Arc;

use content_security_policy::sandboxing_directive::SandboxingFlagSet;
use embedder_traits::{AllowOrDeny, EmbedderMsg};
use headers::ContentDisposition;
use net_traits::blob_url_store::UrlWithBlobClaim;
use net_traits::request::{BackpressureMode, Initiator, Referrer, RequestBuilder};
use net_traits::{
    CoreResourceMsg, FetchChannels, FetchMetadata, FetchResponseMsg, Metadata, ReferrerPolicy,
};
use script_bindings::refcounted::Trusted;
use servo_base::generic_channel::{GenericCallback, SendError};
use servo_base::id::BrowsingContextId;
use web_atoms::local_name;

use crate::dom::bindings::reflector::DomGlobal;
use crate::dom::links::relations::{LinkRelations, hyperlink_referrer_policy};
use crate::dom::{Element, NodeTraits, UserNavigationInvolvement};
use crate::url::ensure_blob_referenced_by_url_is_kept_alive;

/// <https://html.spec.whatwg.org/multipage/links.html#downloading-hyperlinks>
pub(crate) fn download_hyperlink(
    subject: &Element,
    link_relations: LinkRelations,
    hyperlink_suffix: Option<String>,
    #[expect(unused)] user_involvement: UserNavigationInvolvement,
) {
    fn early_checks(subject: &Element) -> Result<(), ()> {
        // 1: If subject cannot navigate, then return.
        if subject.cannot_navigate() {
            return Err(());
        }

        // 2: If subject's node document's active sandboxing flag set has the
        //    sandboxed downloads browsing context flag set, then return.
        if subject.owner_document().has_active_sandboxing_flag(
            SandboxingFlagSet::SANDBOXED_DOWNLOADS_BROWSING_CONTEXT_FLAG,
        ) {
            return Err(());
        }
        Ok(())
    }
    if early_checks(subject).is_err() {
        return;
    }

    // 3: Let urlString be the result of encoding-parsing-and-serializing a URL
    //    given subject's href attribute value, relative to subject's
    //    node document.
    // 4: If urlString is failure, then return.
    let document = subject.owner_document();
    let Some(mut url_string) = subject
        .get_attribute_string_ref(&local_name!("href"))
        .and_then(|href| document.encoding_parse_a_url(&href.value()).ok())
        .map(|url| url.to_string())
    else {
        return;
    };

    // 5: If hyperlinkSuffix is non-null, then append it to urlString.
    if let Some(suffix) = hyperlink_suffix {
        url_string.push_str(suffix.as_str());
    }
    let Ok(url) = document.encoding_parse_a_url(&url_string) else {
        return;
    };
    let url = Arc::new(ensure_blob_referenced_by_url_is_kept_alive(
        &document.global(),
        url,
    ));

    // 6: Let referrerPolicy be subject's hyperlink referrer policy.
    let referrer_policy = hyperlink_referrer_policy(subject, link_relations);
    let referrer = if referrer_policy == ReferrerPolicy::NoReferrer {
        Arc::new(Referrer::NoReferrer)
    } else {
        Arc::new(document.window().as_global_scope().get_referrer())
    };

    // 7: If userInvolvement is not "browser UI":
    // TODO: These steps require Navigation API. Draft PR open as of this writing. See issue #31869
    /*if user_involvement != UserNavigationInvolvement::BrowserUI {
        // 7.1: Assert: subject has a download attribute.
        // 7.2: Let navigation be subject's relevant global object's
        //      navigation API.
        // 7.3: Let filename be the value of subject's download attribute.
        // 7.4: Let continue be the result of firing a download request
        //      navigate event at navigation with destinationURL set to
        //      urlString, userInvolvement set to userInvolvement,
        //      sourceElement set to subject, and filename set to filename.
        // 7.5: If continue is false, then return.
        // 7.6: Inform the navigation API about aborting navigation given
        //      subject's node navigable.
    }*/

    // 8: Optionally, the user agent may return, if it believes doing so would
    //    safeguard the user from a potentially hostile download.
    let download_attribute = Arc::new(subject.get_attribute_string_value(&local_name!("download")));
    let subject = Trusted::new(subject);
    let task_source = document
        .task_manager()
        .navigation_and_traversal_task_source()
        .to_sendable();
    let servo_url = url.url();
    let callback = GenericCallback::<AllowOrDeny>::new(move |res| {
        let Ok(AllowOrDeny::Allow) = res else { return };
        let download_attribute = download_attribute.clone();
        let subject = subject.clone();
        let url = url.clone();
        let referrer = referrer.clone();
        task_source.queue(task!(download_link_embedder_callback: move || {
            let subject = &subject.root();

            // The spec assumes that step 8 is synchronous.
            // Repeat steps 1-2 in case the document changed.
            if early_checks(subject).is_err() {
                return;
            }

            download_task(
                subject,
                url.as_ref().clone(),
                referrer.as_ref().clone(),
                referrer_policy,
                download_attribute
            );
        }));
    })
    .unwrap();
    document
        .window()
        .send_to_embedder(EmbedderMsg::RequestHyperlinkDownload(
            document.webview_id(),
            servo_url,
            callback,
        ));
}

/// <https://html.spec.whatwg.org/multipage/links.html#downloading-hyperlinks>
fn download_task(
    subject: &Element,
    url: UrlWithBlobClaim,
    referrer: Referrer,
    referrer_policy: ReferrerPolicy,
    download_attribute: Arc<Option<String>>,
) {
    // Steps 1-8 are performed in download_hyperlink.

    // 9: Let request be a new request whose URL is urlString, client is entry
    //    settings object, initiator is "download", destination is the empty
    //    string, referrer policy is referrerPolicy, and whose
    //    use-URL-credentials flag is set.
    let request = RequestBuilder::new(subject.owner_global().webview_id(), url, referrer)
        .initiator(Initiator::Download)
        .referrer_policy(referrer_policy)
        .backpressure_mode(BackpressureMode::Controlled { initial_bytes: 0 });
    let mut state = DownloadState::AwaitingResponseHead;
    let browsing_context_id = subject.owner_window().window_proxy().browsing_context_id();
    let fetch_callback = GenericCallback::new(move |msg| {
        handle_fetch_message(&mut state, msg, browsing_context_id, &download_attribute)
    })
    .unwrap();
    let message = CoreResourceMsg::Fetch(request, FetchChannels::ResponseMsg(fetch_callback));

    // 10: Fetch request, with processResponse set to the following steps given
    //     response response:
    // 10.1: Handle as a download response with subject's node navigable and null.
    let _ = subject
        .owner_window()
        .as_global_scope()
        .core_resource_thread()
        .send(message);
}

enum DownloadState {
    AwaitingResponseHead,
    Streaming,
    Rejected,
}

fn handle_fetch_message(
    state: &mut DownloadState,
    message: Result<FetchResponseMsg, SendError>,
    browsing_context_id: BrowsingContextId,
    download_attribute: &Option<String>,
) {
    let Ok(msg) = message else {
        *state = DownloadState::Rejected;
        return;
    };

    match (&mut *state, msg) {
        (
            DownloadState::AwaitingResponseHead,
            FetchResponseMsg::ProcessResponse(request_id, Ok(metadata)),
        ) => {
            handle_as_download(&metadata, download_attribute);
            *state = DownloadState::Streaming;
        },
        (DownloadState::Streaming, FetchResponseMsg::ProcessResponseChunk(request_id, bytes)) => {
            // TODO: forward
        },
        (DownloadState::Streaming, FetchResponseMsg::ProcessResponseEOF(request_id, result, _)) => {
            // TODO: forward
        },
        _ => (),
    }
}

/// <https://html.spec.whatwg.org/multipage/links.html#handle-as-a-download>
pub(crate) fn handle_as_download(
    response: &Metadata,
    download_attribute: &Option<String>,
) -> String {
    // 1: Let suggestedFilename be the result of getting the suggested filename for response.
    let suggested_filename = get_the_suggested_filename(response, download_attribute);

    // 2: Let download behavior be the result of WebDriver BiDi download will
    //    begin with navigable and a new WebDriver BiDi navigation status whose
    //    id is navigationId, status is "pending", url is response's URL,
    //    suggestedFilename is suggestedFilename, and downloadResponse is
    //    response.
    // 3: If download behavior is not null and download behavior's allowed is
    //    false:
    // 3.1: Invoke WebDriver BiDi download end with navigable and a new
    //      WebDriver BiDi navigation status whose id is navigationId, status
    //      is "canceled", url is response's URL, and downloadResponse is
    //      response.
    // 3.2: Return
    // 4: If download behavior is not null, let destinationFolder be download
    //    behavior's destinationFolder.
    // TODO

    // 5: Run these steps in parallel:
    // 5.1: Run implementation-defined steps to save response for later use.
    //      If destinationFolder is not null, the user agent should save the
    //      file to that path. If the user agent needs a filename, the user
    //      agent should use the suggestedFilename.
    suggested_filename

    // 5.2: If any of the following are true:
    // - the download is canceled by the user;
    // - the download is canceled by the user agent;
    // - an error occurs (for example, a network error, not enough storage, an
    //   unavailable destination folder);
    // Then:
    // 5.2.1: Invoke WebDriver BiDi download end with navigable and a new
    //        WebDriver BiDi navigation status whose id is navigationId, status
    //        is "canceled", url is response's URL.
    // 5.2.2: Return
    // 5.3: When the download completes successfully, invoke WebDriver BiDi
    //      download end with navigable and a new WebDriver BiDi navigation
    //      status whose id is navigationId, status is "complete",
    //      downloadedFilepath is an absolute path of the downloaded file if
    //      available, otherwise null, url is response's URL, and
    //      downloadResponse is response.
    // TODO
}

/// <https://html.spec.whatwg.org/multipage/links.html#getting-the-suggested-filename>
fn get_the_suggested_filename(response: &Metadata, download_attribute: &Option<String>) -> String {
    // 1: Let filename be the undefined value.
    // 2: If response has a `Content-Disposition` header, that header specifies
    //    the attachment disposition type, and the header includes filename
    //    information, then let filename have the value specified by the
    //    header, and jump to the step labeled sanitize below. [RFC6266]
    let content_disposition = response
        .headers
        .and_then(|s| s.get(http::header::CONTENT_DISPOSITION))
        .and_then(|value| value.to_str().ok())
        .and_then(|str| str.parse::<ContentDisposition>().ok());
    //let filename = if response.headers.map(|headers| headers.)
    todo!()
}
