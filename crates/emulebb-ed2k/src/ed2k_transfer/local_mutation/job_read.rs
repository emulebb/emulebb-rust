//! Retained metadata reads, with execution hydration admitted explicitly.
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

use super::read_result::RetainedRead;
use super::*;
use crate::ed2k_transfer as transfer;
use anyhow::Context;
use emulebb_metadata::{
    DOWNLOAD_CHANGE_BATCH_LIMIT, DOWNLOAD_CONTENT_PAGE_LIMIT, DownloadContentHead,
    DownloadContentPage, DownloadJobRecord, JobId, JobToken, MetadataDownloadHostnameHint,
    MetadataStorageInventory, MetadataStorageInventoryTooLarge, MetadataStore,
};

const DOWNLOAD_HOSTNAME_HINT_PAGE_SIZE: usize = 4;

#[derive(Clone)]
pub(in crate::ed2k_transfer) enum JobRead {
    Exact(JobId),
    StorageInventory,
    Detail(JobId),
    Parts(JobId, Option<u32>, usize),
    VerifiedParts(emulebb_metadata::JobToken),
    Query(emulebb_metadata::DownloadJobQuery),
    ContentHeads(Vec<JobId>),
    ContentUpperJob,
    ContentPage(Option<JobId>, Option<JobId>, usize),
    Counts,
    TransferStatusCounts(Vec<JobId>),
    UploadFile([u8; 16]),
    UploadFiles(Vec<[u8; 16]>, Arc<super::capacity::UploadReadPermit>),
    ServerPage(emulebb_metadata::MetadataServerQuery),
    Server(i64),
    ServerSummary(Option<(String, u16)>),
    LibraryStatistics([u8; 16]),
    LibraryQuery(emulebb_metadata::LibraryFileQuery),
    LibraryFile([u8; 16]),
    LibraryFileDetail([u8; 16]),
    LibraryLocations([u8; 16], i64, usize),
    Scheduling(
        Arc<transfer::Ed2kTransferRuntime>,
        emulebb_metadata::JobToken,
        Option<u64>,
    ),
    Execution(emulebb_metadata::JobToken),
    SelectExecution(emulebb_metadata::JobToken),
    Sources(emulebb_metadata::JobToken, i64, usize),
    SourceAvailability(emulebb_metadata::MetadataDownloadAvailabilityQuery),
    UsefulSources(Vec<emulebb_metadata::JobToken>, [u8; 16]),
    SourceScarcity(emulebb_metadata::MetadataDownloadScarcityQuery),
    LiveSourceScarcity(
        emulebb_metadata::MetadataDownloadScarcityQuery,
        u64,
        Arc<Vec<bool>>,
        std::time::Instant,
    ),
    Comments(emulebb_metadata::JobToken, i64, usize),
    Source(
        emulebb_metadata::JobToken,
        emulebb_metadata::DownloadSourceId,
    ),
    Endpoints(emulebb_metadata::JobToken, i64, usize, bool),
    HostnameHints(JobToken, Option<(String, NonZeroU16)>),
    Names(emulebb_metadata::JobToken, i64, usize),
    Latest([u8; 16]),
    Publish(Option<[u8; 16]>, usize),
    Page(Option<JobId>, usize, bool),
    RememberedCandidates(Option<JobId>, usize),
    Delivery(Option<JobId>, usize),
    Retirement(Option<JobId>, usize),
    Deletion(Option<JobId>, usize),
    Removed(Option<JobId>, usize),
}
pub(in crate::ed2k_transfer) enum JobReadResult {
    Exact(Option<RetainedRead<DownloadJobRecord>>),
    StorageInventory(RetainedRead<MetadataStorageInventory>),
    Detail(Option<RetainedRead<emulebb_metadata::MetadataDownloadDetail>>),
    Parts(Option<RetainedRead<emulebb_metadata::MetadataDownloadPartPage>>),
    VerifiedParts(Option<RetainedRead<emulebb_metadata::MetadataDownloadVerifiedParts>>),
    Query(RetainedRead<emulebb_metadata::DownloadJobPage>),
    ContentHeads(Option<RetainedRead<Vec<DownloadContentHead>>>),
    ContentUpperJob(Option<JobId>),
    ContentPage(RetainedRead<DownloadContentPage>),
    Counts(RetainedRead<emulebb_metadata::DownloadJobCounts>),
    TransferStatusCounts(RetainedRead<(u64, emulebb_metadata::MetadataTransferCounts)>),
    UploadFile(Option<RetainedRead<emulebb_metadata::MetadataUploadFileSummary>>),
    UploadFiles(RetainedRead<emulebb_metadata::MetadataUploadFileBatch>),
    ServerPage(RetainedRead<emulebb_metadata::MetadataServerPage>),
    Server(Option<RetainedRead<emulebb_metadata::MetadataServerRecord>>),
    ServerSummary(RetainedRead<emulebb_metadata::MetadataServerSummary>),
    LibraryStatistics(Option<RetainedRead<emulebb_metadata::MetadataFileUploadStatistics>>),
    LibraryQuery(RetainedRead<emulebb_metadata::MetadataLibraryFilePage>),
    LibraryFile(Option<RetainedRead<emulebb_metadata::MetadataLibraryFile>>),
    LibraryFileDetail(Option<RetainedRead<emulebb_metadata::MetadataLibraryFileDetail>>),
    LibraryLocations(Option<RetainedRead<emulebb_metadata::MetadataLibraryLocationPage>>),
    Scheduling(Option<transfer::DownloadSchedulingState>),
    Execution(Option<transfer::ResidentManifest>),
    Sources(RetainedRead<emulebb_metadata::MetadataDownloadSourcePage>),
    SourceAvailability(RetainedRead<Vec<emulebb_metadata::MetadataDownloadSourceAvailability>>),
    UsefulSources(Vec<u8>),
    SourceScarcity(bool),
    LiveSourceRarePart(Option<u32>),
    Comments(RetainedRead<emulebb_metadata::MetadataDownloadCommentPage>),
    Source(RetainedRead<Option<emulebb_metadata::MetadataDownloadSourceEntry>>),
    Endpoints(RetainedRead<Vec<emulebb_metadata::MetadataDownloadSourceEndpoint>>),
    HostnameHints(RetainedRead<Vec<MetadataDownloadHostnameHint>>),
    Names(RetainedRead<Vec<emulebb_metadata::MetadataDownloadNameEntry>>),
    Page(RetainedRead<Vec<DownloadJobRecord>>),
    RememberedCandidates(RetainedRead<emulebb_metadata::RememberedDownloadPage>),
    Ids(RetainedRead<Vec<JobId>>),
    Publish(Option<RetainedRead<Vec<emulebb_metadata::MetadataTransferPublishEntry>>>),
}

impl LocalMutationRegistry {
    pub(in crate::ed2k_transfer) fn submit_job_read(
        &self,
        runtime: &transfer::Ed2kTransferRuntime,
        request: JobRead,
    ) -> Result<oneshot::Receiver<Result<JobReadResult>>> {
        let charge = match request {
            JobRead::Query(query) => {
                ensure!(
                    (1..=200).contains(&query.limit),
                    "invalid download job page size"
                );
                ensure!(
                    query.category_id.is_none_or(|id| id > 0),
                    "invalid download category ID"
                );
                2 * 1024 * 1024 + 4096
            }
            JobRead::Counts | JobRead::ContentUpperJob => 4096,
            JobRead::ContentPage(_, _, limit) => {
                ensure!(
                    (1..=DOWNLOAD_CONTENT_PAGE_LIMIT).contains(&limit),
                    "invalid download content page size"
                );
                32 * 1024
            }
            JobRead::ContentHeads(ref jobs) => {
                ensure!(
                    jobs.len() <= DOWNLOAD_CHANGE_BATCH_LIMIT,
                    LocalMutationError::TooLarge
                );
                jobs.capacity()
                    .checked_mul(std::mem::size_of::<JobId>())
                    .and_then(|bytes| bytes.checked_add(128 * 1024))
                    .ok_or(LocalMutationError::TooLarge)?
            }
            JobRead::UploadFile(_) | JobRead::UploadFiles(..) => {
                emulebb_metadata::UPLOAD_FILE_BATCH_BYTES
            }
            JobRead::ServerPage(query) => {
                ensure!(
                    (1..=200).contains(&query.limit) && query.after_id.is_none_or(|id| id > 0),
                    emulebb_metadata::MetadataServerReadError::InvalidQuery
                );
                emulebb_metadata::SERVER_READ_MAX_BYTES
            }
            JobRead::Server(id) => {
                ensure!(
                    id > 0,
                    emulebb_metadata::MetadataServerReadError::InvalidQuery
                );
                emulebb_metadata::SERVER_READ_MAX_BYTES
            }
            JobRead::ServerSummary(ref endpoint) => {
                ensure!(
                    endpoint
                        .as_ref()
                        .is_none_or(|(address, port)| !address.is_empty()
                            && address.capacity() <= 1024
                            && *port > 0),
                    emulebb_metadata::MetadataServerReadError::InvalidQuery
                );
                emulebb_metadata::SERVER_READ_MAX_BYTES
            }
            JobRead::LibraryStatistics(_) => 64 * 1024,
            JobRead::LibraryFile(_) | JobRead::LibraryFileDetail(_) => 2 * 1024 * 1024,
            JobRead::LibraryQuery(ref query) => {
                ensure!(
                    (1..=200).contains(&query.limit)
                        && query.root_id.is_none_or(|id| id > 0)
                        && query.tag.as_ref().is_none_or(|name| name.capacity() <= 64
                            && emulebb_metadata::valid_category_name(name))
                        && query
                            .search
                            .as_ref()
                            .is_none_or(|value| value.capacity() <= 65_536),
                    "invalid library query"
                );
                2 * 1024 * 1024
            }
            JobRead::LibraryLocations(_, after, limit) => {
                ensure!(
                    after >= 0 && (1..=200).contains(&limit),
                    "invalid library location page"
                );
                emulebb_metadata::LIBRARY_READ_MAX_BYTES
            }
            JobRead::TransferStatusCounts(ref ids) => ids
                .capacity()
                .checked_mul(std::mem::size_of::<JobId>())
                .and_then(|bytes| bytes.checked_add(4096))
                .context("transfer status request size overflow")?,
            JobRead::Scheduling(..) => transfer::download_scheduling::WORK_BYTES,
            JobRead::UsefulSources(ref tokens, _) => {
                ensure!(tokens.len() <= 32, "invalid useful-source page");
                128 * 1024
            }
            JobRead::VerifiedParts(_)
            | JobRead::SourceScarcity(_)
            | JobRead::LiveSourceScarcity(..) => 128 * 1024,
            JobRead::Parts(_, _, limit) => {
                ensure!((1..=256).contains(&limit), "invalid part page size");
                32 * 1024
            }
            JobRead::Source(..) => 1024 * 1024 + 4096,
            JobRead::SourceAvailability(query) => {
                ensure!(
                    (1..=256).contains(&query.limit),
                    "invalid availability page size"
                );
                1024 * 1024 + 4096
            }
            JobRead::Endpoints(_, after, limit, _) => {
                ensure!(
                    after >= 0 && (1..=256).contains(&limit),
                    "invalid source endpoint page"
                );
                32 * 1024
            }
            JobRead::HostnameHints(..) => 4096,
            JobRead::Sources(_, after, limit)
            | JobRead::Names(_, after, limit)
            | JobRead::Comments(_, after, limit) => {
                ensure!(
                    after >= 0 && (1..=256).contains(&limit),
                    "invalid peer diagnostic page"
                );
                1024 * 1024 + 4096
            }
            JobRead::RememberedCandidates(_, limit) => {
                ensure!(
                    (1..=256).contains(&limit),
                    "invalid remembered source page size"
                );
                4096 + 64 * limit
            }
            JobRead::Page(_, limit, _)
            | JobRead::Delivery(_, limit)
            | JobRead::Retirement(_, limit)
            | JobRead::Deletion(_, limit)
            | JobRead::Removed(_, limit) => {
                ensure!((1..=256).contains(&limit), "invalid job read page size");
                if matches!(request, JobRead::Page(..)) {
                    2 * 1024 * 1024 + 4096
                } else {
                    8192
                }
            }
            JobRead::Publish(_, limit) => {
                ensure!((1..=256).contains(&limit), "invalid publication page");
                2 * 1024 * 1024 + 4096
            }
            JobRead::StorageInventory => MetadataStore::STORAGE_INVENTORY_BYTES,
            JobRead::Latest(_) => 1024 * 1024,
            JobRead::Exact(_) | JobRead::Detail(_) => 1024 * 1024,
            JobRead::Execution(_) | JobRead::SelectExecution(_) => 6 * 1024 * 1024,
        };
        let mut state = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        Self::reap(&mut state);
        let (lease, mut resident) =
            if let JobRead::Execution(token) | JobRead::SelectExecution(token) = request {
                let (resident, lease) = self.residents.reserve_with(token.job_id, || {
                    Self::reserve_unit(&mut state, charge, false, false)
                })?;
                (lease, Some(resident))
            } else if let JobRead::UploadFiles(_, ref permit) = request {
                (
                    Self::reserve_upload_worker(&mut state, charge, Arc::clone(permit))?,
                    None,
                )
            } else {
                (
                    Self::reserve_task(&mut state, charge, false, false, false)?,
                    None,
                )
            };
        let metadata = runtime.metadata.clone();
        let accounting = runtime.parked_credit_flush_parts();
        let cache = Arc::clone(&runtime.manifest_cache);
        let content_locks = Arc::clone(&runtime.content_locks);
        let categories = Arc::clone(&runtime.category_assignment_gate);
        #[cfg(test)]
        let mut gate = state.publication_gate.take();
        let (sender, receipt) = oneshot::channel();
        let read_queued_at =
            matches!(&request, JobRead::LibraryQuery(_) | JobRead::Detail(_)).then(Instant::now);
        Self::spawn_unit_reply(&mut state, lease, sender, move |capacity| {
            #[cfg(test)]
            if !matches!(request, JobRead::SelectExecution(_))
                && let Some((reached, release)) = gate.take()
            {
                let _ = reached.send(());
                let _ = release.recv();
            }
            // WHY: callers can retain pages after worker completion/reaping. Move
            // the existing charge with the actual backing, never with its sender.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match request {
                JobRead::Query(query) => metadata.download_job_page(query).map(|value| {
                    JobReadResult::Query(RetainedRead::new(value, capacity.take_result()))
                }),
                JobRead::ContentHeads(jobs) => {
                    metadata.download_content_heads(&jobs).map(|value| {
                        JobReadResult::ContentHeads(
                            value.map(|value| RetainedRead::new(value, capacity.take_result())),
                        )
                    })
                }
                JobRead::ContentUpperJob => metadata
                    .download_content_upper_job()
                    .map(JobReadResult::ContentUpperJob),
                JobRead::ContentPage(after, upper, limit) => metadata
                    .download_content_page(after, upper, limit)
                    .map(|value| {
                        JobReadResult::ContentPage(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::Scheduling(runtime, token, expected) => runtime
                    .classify_or_yield_download(token, expected)
                    .map(JobReadResult::Scheduling),
                JobRead::Counts => metadata.download_job_counts().map(|value| {
                    JobReadResult::Counts(RetainedRead::new(value, capacity.take_result()))
                }),
                JobRead::TransferStatusCounts(ids) => {
                    metadata.transfer_status_counts(&ids).map(|value| {
                        JobReadResult::TransferStatusCounts(RetainedRead::new(
                            value,
                            capacity.take_result(),
                        ))
                    })
                }
                JobRead::UploadFiles(hashes, _permit) => {
                    metadata.upload_file_summaries(&hashes).map(|value| {
                        JobReadResult::UploadFiles(RetainedRead::new(value, capacity.take_result()))
                    })
                }
                JobRead::UploadFile(hash) => metadata.upload_file_summary(&hash).map(|value| {
                    JobReadResult::UploadFile(
                        value.map(|value| RetainedRead::new(value, capacity.take_result())),
                    )
                }),
                JobRead::ServerPage(query) => metadata.server_page(query).map(|value| {
                    JobReadResult::ServerPage(RetainedRead::new(value, capacity.take_result()))
                }),
                JobRead::Server(id) => metadata.server_by_id(id).map(|value| {
                    JobReadResult::Server(
                        value.map(|value| RetainedRead::new(value, capacity.take_result())),
                    )
                }),
                JobRead::ServerSummary(endpoint) => metadata
                    .server_summary(
                        endpoint
                            .as_ref()
                            .map(|(address, port)| (address.as_str(), *port)),
                    )
                    .map(|value| {
                        JobReadResult::ServerSummary(RetainedRead::new(
                            value,
                            capacity.take_result(),
                        ))
                    }),
                JobRead::LibraryStatistics(hash) => {
                    accounting.publish_file_statistics()?;
                    metadata
                        .file_upload_statistics(&hex::encode(hash))
                        .map(|value| {
                            JobReadResult::LibraryStatistics(
                                value.map(|value| RetainedRead::new(value, capacity.take_result())),
                            )
                        })
                }
                JobRead::LibraryQuery(query) => {
                    let started = Instant::now();
                    let queued_at = read_queued_at.expect("library read has an admission time");
                    let published = accounting.publish_file_statistics();
                    if queued_at.elapsed() >= Duration::from_secs(1) {
                        tracing::warn!(
                            worker_wait_ms = (started - queued_at).as_millis(),
                            statistics_publish_ms = started.elapsed().as_millis(),
                            succeeded = published.is_ok(),
                            "slow library file page preparation"
                        );
                    }
                    published?;
                    metadata
                        .library_file_page(&query, emulebb_metadata::LIBRARY_READ_MAX_BYTES)
                        .map(|page| {
                            JobReadResult::LibraryQuery(RetainedRead::new(
                                page,
                                capacity.take_result(),
                            ))
                        })
                }
                JobRead::LibraryFile(hash) => {
                    accounting.publish_file_statistics()?;
                    metadata.library_file(&hash).map(|file| {
                        JobReadResult::LibraryFile(
                            file.map(|file| RetainedRead::new(file, capacity.take_result())),
                        )
                    })
                }
                JobRead::LibraryFileDetail(hash) => {
                    accounting.publish_file_statistics()?;
                    metadata.library_file_detail(&hash).map(|file| {
                        JobReadResult::LibraryFileDetail(
                            file.map(|file| RetainedRead::new(file, capacity.take_result())),
                        )
                    })
                }
                JobRead::LibraryLocations(hash, after, limit) => metadata
                    .library_locations(
                        &hex::encode(hash),
                        after,
                        limit,
                        emulebb_metadata::LIBRARY_READ_MAX_BYTES,
                    )
                    .map(|value| {
                        JobReadResult::LibraryLocations(
                            value.map(|value| RetainedRead::new(value, capacity.take_result())),
                        )
                    }),
                JobRead::Detail(id) => {
                    let queued_at = read_queued_at.expect("download detail has an admission time");
                    let started = Instant::now();
                    let detail = metadata.download_job_detail(id);
                    if queued_at.elapsed() >= Duration::from_secs(1) {
                        tracing::warn!(
                            job_id = %id,
                            worker_wait_ms = (started - queued_at).as_millis(),
                            metadata_read_ms = started.elapsed().as_millis(),
                            succeeded = detail.is_ok(),
                            "slow download detail worker"
                        );
                    }
                    detail.map(|value| {
                        JobReadResult::Detail(
                            value.map(|value| RetainedRead::new(value, capacity.take_result())),
                        )
                    })
                }
                JobRead::Parts(id, after, limit) => metadata
                    .download_job_parts_after(id, after, limit)
                    .map(|value| {
                        JobReadResult::Parts(
                            value.map(|value| RetainedRead::new(value, capacity.take_result())),
                        )
                    }),
                JobRead::VerifiedParts(token) => {
                    metadata.download_job_verified_parts(token).map(|value| {
                        JobReadResult::VerifiedParts(
                            value.map(|value| RetainedRead::new(value, capacity.take_result())),
                        )
                    })
                }
                JobRead::Endpoints(token, after, limit, callbacks_only) => {
                    let rows = if callbacks_only {
                        metadata.download_job_server_callback_endpoints_after(token, after, limit)
                    } else {
                        metadata.download_job_source_endpoints_after(token, after, limit)
                    };
                    rows.map(|value| {
                        JobReadResult::Endpoints(RetainedRead::new(value, capacity.take_result()))
                    })
                }
                JobRead::HostnameHints(token, after) => metadata
                    .download_hostname_hints_after(
                        token,
                        after.as_ref().map(|(host, port)| (host.as_str(), *port)),
                        DOWNLOAD_HOSTNAME_HINT_PAGE_SIZE,
                    )
                    .map(|hints| {
                        JobReadResult::HostnameHints(RetainedRead::new(
                            hints,
                            capacity.take_result(),
                        ))
                    }),
                JobRead::Sources(token, after, limit) => metadata
                    .download_job_sources_after(token, after, limit)
                    .map(|value| {
                        JobReadResult::Sources(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::Comments(token, after, limit) => metadata
                    .download_job_comments_after(token, after, limit)
                    .map(|value| {
                        JobReadResult::Comments(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::Source(token, selector) => {
                    metadata.download_job_source(token, selector).map(|value| {
                        JobReadResult::Source(RetainedRead::new(value, capacity.take_result()))
                    })
                }
                JobRead::Names(token, after, limit) => metadata
                    .download_job_names_after(token, after, limit)
                    .map(|value| {
                        JobReadResult::Names(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::StorageInventory => metadata
                    .storage_inventory()
                    .map_err(|error| {
                        if error.is::<MetadataStorageInventoryTooLarge>() {
                            LocalMutationError::TooLarge.into()
                        } else {
                            error
                        }
                    })
                    .map(|value| {
                        JobReadResult::StorageInventory(RetainedRead::new(
                            value,
                            capacity.take_result(),
                        ))
                    }),
                JobRead::Exact(id) => metadata.download_job(id).map(|value| {
                    JobReadResult::Exact(
                        value.map(|value| RetainedRead::new(value, capacity.take_result())),
                    )
                }),
                JobRead::Execution(token) | JobRead::SelectExecution(token) => {
                    let selected = matches!(request, JobRead::SelectExecution(_));
                    let observed = if selected {
                        Some(metadata.capture_download_availability()?)
                    } else {
                        None
                    };
                    let manifest =
                        transfer::transfer_sql::stream_execution_from_metadata(&metadata, token)?;
                    let manifest = manifest
                        .map(|manifest| {
                            resident
                                .take()
                                .expect("admitted resident")
                                .publish(manifest)
                        })
                        .transpose()?;
                    if !selected
                        || manifest
                            .as_ref()
                            .is_none_or(|manifest| manifest.pieces.is_empty())
                    {
                        return Ok(JobReadResult::Execution(manifest));
                    }
                    let manifest = manifest.expect("selected execution geometry");
                    #[cfg(test)]
                    if let Some((reached, release)) = gate.take() {
                        let _ = reached.send(());
                        let _ = release.recv();
                    }
                    let _content =
                        transfer::store::scoped_lock(&content_locks, manifest.file_hash.clone())
                            .blocking_lock_owned();
                    // Match progress/patch publication: content before category.
                    // A queued category writer must not strand a reader while
                    // it waits for content held by another publication owner.
                    let _category = categories.blocking_read();
                    let mut cache = cache.blocking_lock();
                    if let Some(current) = cache
                        .get(&token.job_id)
                        .filter(|current| current.token == token)
                    {
                        // A current resident owns cache-only progress. A private
                        // SQL snapshot must never replace that live authority.
                        return Ok(JobReadResult::Execution(Some(current.clone())));
                    }
                    let cache_claim = cache.claim_insert()?;
                    metadata
                        .publish_observed_download_execution(
                            token,
                            observed.as_ref().expect("selection observation"),
                            || {
                                cache.insert_claimed(token.job_id, manifest.clone(), cache_claim);
                                Ok(JobReadResult::Execution(Some(manifest)))
                            },
                        )
                        .map_err(|error| {
                            if error.is::<emulebb_metadata::MetadataAvailabilityChanged>() {
                                LocalMutationError::Busy.into()
                            } else {
                                error
                            }
                        })
                }
                JobRead::Publish(after, limit) => metadata
                    .try_download_publish_entries_after(after.map(hex::encode).as_deref(), limit)
                    .map(|value| {
                        JobReadResult::Publish(
                            value.map(|value| RetainedRead::new(value, capacity.take_result())),
                        )
                    }),
                JobRead::Latest(hash) => {
                    metadata
                        .latest_download_job(&hex::encode(hash))
                        .map(|value| {
                            JobReadResult::Exact(
                                value.map(|value| RetainedRead::new(value, capacity.take_result())),
                            )
                        })
                }
                JobRead::Page(after, limit, runnable) => metadata
                    .download_jobs_after(after, limit, runnable)
                    .map(|value| {
                        JobReadResult::Page(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::RememberedCandidates(after, limit) => metadata
                    .remembered_download_candidates(after, limit)
                    .map(|value| {
                        JobReadResult::RememberedCandidates(RetainedRead::new(
                            value,
                            capacity.take_result(),
                        ))
                    }),
                JobRead::LiveSourceScarcity(query, size, available, observed) => {
                    if observed.elapsed() > transfer::ED2K_RARE_PART_EVIDENCE_MAX_AGE {
                        Ok(JobReadResult::LiveSourceRarePart(None))
                    } else {
                        metadata
                            .download_job_live_source_rare_part(query, size, &available)
                            .map(JobReadResult::LiveSourceRarePart)
                    }
                }
                JobRead::SourceScarcity(query) => metadata
                    .download_job_has_rare_source_part(query)
                    .map(JobReadResult::SourceScarcity),
                JobRead::UsefulSources(tokens, session) => metadata
                    .download_useful_source_counts(
                        &tokens,
                        session,
                        time::OffsetDateTime::now_utc().unix_timestamp().max(0),
                        30,
                    )
                    .map(JobReadResult::UsefulSources),
                JobRead::SourceAvailability(query) => metadata
                    .download_job_source_availability(query)
                    .map(|value| {
                        JobReadResult::SourceAvailability(RetainedRead::new(
                            value,
                            capacity.take_result(),
                        ))
                    }),
                JobRead::Delivery(after, limit) => metadata
                    .pending_delivery_jobs_after(after, limit)
                    .map(|value| {
                        JobReadResult::Ids(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::Retirement(after, limit) => metadata
                    .pending_transfer_retirement_jobs_after(after, limit)
                    .map(|value| {
                        JobReadResult::Ids(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::Removed(after, limit) => metadata
                    .removed_download_jobs_after(after, limit)
                    .map(|value| {
                        JobReadResult::Ids(RetainedRead::new(value, capacity.take_result()))
                    }),
                JobRead::Deletion(after, limit) => metadata
                    .pending_transfer_deletion_jobs_after(after, limit)
                    .map(|value| {
                        JobReadResult::Ids(RetainedRead::new(value, capacity.take_result()))
                    }),
            }));
            let (result, outcome) = match result {
                Ok(result) => (result, 0),
                Err(_) => (Err(LocalMutationError::Unknown.into()), 2),
            };
            (result, outcome)
        });
        Ok(receipt)
    }
}
impl transfer::Ed2kTransferRuntime {
    /// One catalog count and optional indexed endpoint lookup, without a list read.
    pub async fn server_summary(
        &self,
        endpoint: Option<(String, u16)>,
    ) -> Result<RetainedRead<emulebb_metadata::MetadataServerSummary>> {
        let JobReadResult::ServerSummary(summary) = self
            .read_job_metadata(JobRead::ServerSummary(endpoint))
            .await?
        else {
            unreachable!()
        };
        Ok(summary)
    }

    /// Bounded persisted server pages use the existing admitted metadata owner.
    pub async fn server_page(
        &self,
        query: emulebb_metadata::MetadataServerQuery,
    ) -> Result<RetainedRead<emulebb_metadata::MetadataServerPage>> {
        let JobReadResult::ServerPage(page) =
            self.read_job_metadata(JobRead::ServerPage(query)).await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    /// Select an immutable server ID without collecting protocol/runtime lists.
    pub async fn server_by_id(
        &self,
        id: i64,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataServerRecord>>> {
        let JobReadResult::Server(server) = self.read_job_metadata(JobRead::Server(id)).await?
        else {
            unreachable!()
        };
        Ok(server)
    }

    /// One retained library summary without a file probe or execution hydration.
    pub async fn library_file(
        &self,
        hash: &str,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataLibraryFile>>> {
        let hash: emulebb_kad_proto::Ed2kHash = hash.parse()?;
        let JobReadResult::LibraryFile(file) =
            self.read_job_metadata(JobRead::LibraryFile(hash.0)).await?
        else {
            unreachable!()
        };
        Ok(file)
    }
    /// Local hash metadata and live captured counters through the admitted read
    /// owner. This does not admit payload storage or hydrate an execution.
    pub async fn library_file_detail(
        &self,
        hash: &str,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataLibraryFileDetail>>> {
        let hash: emulebb_kad_proto::Ed2kHash = hash.parse()?;
        let JobReadResult::LibraryFileDetail(file) = self
            .read_job_metadata(JobRead::LibraryFileDetail(hash.0))
            .await?
        else {
            unreachable!()
        };
        Ok(file)
    }

    /// A thin library page, with current captured statistics, through the same
    /// admitted owner as other reads. Includes work headroom for name folding.
    pub async fn library_file_page(
        &self,
        query: emulebb_metadata::LibraryFileQuery,
    ) -> Result<RetainedRead<emulebb_metadata::MetadataLibraryFilePage>> {
        let JobReadResult::LibraryQuery(page) =
            self.read_job_metadata(JobRead::LibraryQuery(query)).await?
        else {
            unreachable!()
        };
        Ok(page)
    }
    /// Publish captured counters without checkpointing durable credit, then read
    /// one scalar snapshot through the admitted owner. No execution is hydrated.
    pub async fn library_file_statistics(
        &self,
        hash: &str,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataFileUploadStatistics>>> {
        let hash: emulebb_kad_proto::Ed2kHash = hash.parse()?;
        let JobReadResult::LibraryStatistics(stats) = self
            .read_job_metadata(JobRead::LibraryStatistics(hash.0))
            .await?
        else {
            unreachable!()
        };
        Ok(stats)
    }

    /// Read a bounded cached copy window through the admitted metadata owner.
    /// The result retains its allowance; no file or execution is opened.
    pub async fn library_locations(
        &self,
        hash: &str,
        after: i64,
        limit: usize,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataLibraryLocationPage>>> {
        let hash: emulebb_kad_proto::Ed2kHash = hash.parse()?;
        let JobReadResult::LibraryLocations(page) = self
            .read_job_metadata(JobRead::LibraryLocations(hash.0, after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    /// Read the admitted caption prefix under the caller's list request.
    pub async fn upload_file_summaries(
        &self,
        hashes: Vec<[u8; 16]>,
        permit: Arc<super::capacity::UploadReadPermit>,
    ) -> Result<RetainedRead<emulebb_metadata::MetadataUploadFileBatch>> {
        let JobReadResult::UploadFiles(summaries) = self
            .read_job_metadata(JobRead::UploadFiles(hashes, permit))
            .await?
        else {
            unreachable!()
        };
        Ok(summaries)
    }

    /// Cached upload captions through the existing bounded metadata worker.
    /// Retained results own their temporary allowance; no manifest is hydrated.
    pub async fn upload_file_summary(
        &self,
        hash: &str,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataUploadFileSummary>>> {
        let hash: emulebb_kad_proto::Ed2kHash = hash.parse()?;
        let JobReadResult::UploadFile(summary) =
            self.read_job_metadata(JobRead::UploadFile(hash.0)).await?
        else {
            unreachable!()
        };
        Ok(summary)
    }

    /// Classify only an already cached/current execution. The shared worker
    /// owns its temporary frequency buffers; cancellation cannot release that
    /// credit before the worker and its resident read loan actually finish.
    pub async fn download_scheduling_state(
        self: &Arc<Self>,
        token: emulebb_metadata::JobToken,
    ) -> Result<Option<transfer::DownloadSchedulingState>> {
        let JobReadResult::Scheduling(state) = self
            .read_job_metadata(JobRead::Scheduling(Arc::clone(self), token, None))
            .await?
        else {
            unreachable!()
        };
        Ok(state)
    }

    /// Recheck current protection and accepted progress before requesting a safe
    /// yield. Capacity remains owned until producers and retirement settle.
    pub async fn request_download_yield(
        self: &Arc<Self>,
        token: emulebb_metadata::JobToken,
        expected_bytes: u64,
    ) -> Result<bool> {
        let JobReadResult::Scheduling(state) = self
            .read_job_metadata(JobRead::Scheduling(
                Arc::clone(self),
                token,
                Some(expected_bytes),
            ))
            .await?
        else {
            unreachable!()
        };
        Ok(state.is_some_and(|state| state.yielding))
    }

    /// Caller must release job/content guards before retrying Busy. No read
    /// waits for registry capacity while a writer could need its held guard.
    pub(in crate::ed2k_transfer) async fn read_job_metadata(
        &self,
        request: JobRead,
    ) -> Result<JobReadResult> {
        self.local_mutations
            .submit_job_read(self, request)?
            .await
            .map_err(|_| LocalMutationError::Unknown)?
    }
    /// Retry an authoritative status read under brief persistence contention.
    /// The operation must be read-only and release its admission on failure.
    /// Neither the caller nor the operation may hold a job or content guard or
    /// another result lease across attempts.
    pub async fn retry_persistence_status_read<T, F>(&self, read: impl Fn() -> F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        const RETRY_INTERVAL: Duration = Duration::from_millis(50);
        const RETRY_TIMEOUT: Duration = Duration::from_secs(1);

        fn is_busy(error: &anyhow::Error) -> bool {
            matches!(
                error.downcast_ref::<LocalMutationError>(),
                Some(LocalMutationError::Busy)
            )
        }

        match read().await {
            Err(error) if is_busy(&error) => {}
            result => return result,
        }
        // A failed projection can wake a capacity listener by dropping its own
        // source lease. Pace retries so that this cannot cause a busy loop.
        // Only one caller waits under saturation, with the usual admission caps.
        let _waiter = self
            .local_mutations
            .status_read_waiter
            .try_lock()
            .map_err(|_| LocalMutationError::Busy)?;
        let deadline = tokio::time::Instant::now() + RETRY_TIMEOUT;
        loop {
            let next_attempt = tokio::time::Instant::now() + RETRY_INTERVAL;
            if next_attempt >= deadline {
                return Err(LocalMutationError::Busy.into());
            }
            tokio::time::sleep_until(next_attempt).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(LocalMutationError::Busy.into());
            }
            match read().await {
                Err(error) if is_busy(&error) => {}
                result => return result,
            }
        }
    }

    /// Newest-ID native browsing. The existing owner performs SQLite work and
    /// the returned backing keeps its registry charge until final consumption.
    pub async fn query_download_jobs(
        &self,
        query: emulebb_metadata::DownloadJobQuery,
    ) -> Result<RetainedRead<emulebb_metadata::DownloadJobPage>> {
        let JobReadResult::Query(page) = self.read_job_metadata(JobRead::Query(query)).await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    /// Fixed-size historical-completion counters, without scanning job rows.
    pub async fn download_job_counts(
        &self,
    ) -> Result<RetainedRead<emulebb_metadata::DownloadJobCounts>> {
        let JobReadResult::Counts(counts) = self.read_job_metadata(JobRead::Counts).await? else {
            unreachable!()
        };
        Ok(counts)
    }

    /// Await authoritative dashboard counts in a single admitted metadata read.
    pub async fn transfer_status_counts(
        &self,
        selected: Vec<JobId>,
    ) -> Result<RetainedRead<(u64, emulebb_metadata::MetadataTransferCounts)>> {
        let JobReadResult::TransferStatusCounts(counts) = self
            .read_job_metadata(JobRead::TransferStatusCounts(selected))
            .await?
        else {
            unreachable!()
        };
        Ok(counts)
    }

    pub async fn download_source_endpoints_after(
        &self,
        token: emulebb_metadata::JobToken,
        after: i64,
        limit: usize,
    ) -> Result<RetainedRead<Vec<emulebb_metadata::MetadataDownloadSourceEndpoint>>> {
        self.source_endpoints_after(token, after, limit, false)
            .await
    }

    /// Read one retained page of unresolved file-link sources in hostname and port order.
    pub async fn download_hostname_hints_after(
        &self,
        token: JobToken,
        after: Option<(&str, NonZeroU16)>,
    ) -> Result<RetainedRead<Vec<MetadataDownloadHostnameHint>>> {
        ensure!(
            after.is_none_or(|(host, _)| !host.is_empty() && host.len() <= 254),
            "invalid hostname hint cursor"
        );
        let after = after.map(|(host, port)| (host.to_owned(), port));
        let JobReadResult::HostnameHints(hints) = self
            .read_job_metadata(JobRead::HostnameHints(token, after))
            .await?
        else {
            unreachable!()
        };
        Ok(hints)
    }

    /// Bounded, generation-fenced server LowID candidates ordered by source row ID.
    pub async fn download_server_callback_endpoints_after(
        &self,
        token: emulebb_metadata::JobToken,
        after: i64,
        limit: usize,
    ) -> Result<RetainedRead<Vec<emulebb_metadata::MetadataDownloadSourceEndpoint>>> {
        self.source_endpoints_after(token, after, limit, true).await
    }

    async fn source_endpoints_after(
        &self,
        token: emulebb_metadata::JobToken,
        after: i64,
        limit: usize,
        callbacks_only: bool,
    ) -> Result<RetainedRead<Vec<emulebb_metadata::MetadataDownloadSourceEndpoint>>> {
        let JobReadResult::Endpoints(page) = self
            .read_job_metadata(JobRead::Endpoints(token, after, limit, callbacks_only))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    /// Current-session observed rarity, computed off the async executor without
    /// hydrating a manifest or retaining an unbounded peer-identity set.
    pub async fn download_source_has_rare_part(
        &self,
        token: emulebb_metadata::JobToken,
        user_hash: [u8; 16],
    ) -> Result<bool> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp().max(0);
        let query = emulebb_metadata::MetadataDownloadScarcityQuery {
            token,
            session_id: self.source_discovery_session,
            observed_since_s: now.saturating_sub(30),
            observed_until_s: now,
            user_hash,
        };
        let JobReadResult::SourceScarcity(rare) = self
            .read_job_metadata(JobRead::SourceScarcity(query))
            .await?
        else {
            unreachable!()
        };
        Ok(rare)
    }

    /// Borrow prepared-socket availability through the retained read. This never
    /// stores an inbound socket address as an outbound source hint. Observer
    /// cancellation leaves its shared backing charged until the worker settles.
    pub async fn download_live_source_rare_opportunity(
        &self,
        token: emulebb_metadata::JobToken,
        file_size: u64,
        peer: std::net::SocketAddr,
        user_hash: [u8; 16],
        available: Arc<Vec<bool>>,
        observed: std::time::Instant,
    ) -> Result<Option<transfer::Ed2kRarePartOpportunity>> {
        if user_hash == [0; 16] {
            return Ok(None);
        }
        ensure!(
            available.len() <= 65534 && available.capacity() <= 65536,
            "unsupported live source geometry"
        );
        let now = time::OffsetDateTime::now_utc().unix_timestamp().max(0);
        let query = emulebb_metadata::MetadataDownloadScarcityQuery {
            token,
            session_id: self.source_discovery_session,
            observed_since_s: now.saturating_sub(30),
            observed_until_s: now,
            user_hash,
        };
        let JobReadResult::LiveSourceRarePart(part) = self
            .read_job_metadata(JobRead::LiveSourceScarcity(
                query, file_size, available, observed,
            ))
            .await?
        else {
            unreachable!()
        };
        // Database contention must not renew a captured network observation.
        Ok(part
            .filter(|_| observed.elapsed() <= transfer::ED2K_RARE_PART_EVIDENCE_MAX_AGE)
            .map(|part_index| transfer::Ed2kRarePartOpportunity {
                prepared_token: token,
                peer,
                user_hash,
                part_index,
                observed_at: observed,
            }))
    }

    /// Saturating counts of distinct peers that recently offered missing data.
    pub async fn download_useful_source_counts(
        &self,
        tokens: Vec<emulebb_metadata::JobToken>,
    ) -> Result<Vec<u8>> {
        let JobReadResult::UsefulSources(counts) = self
            .read_job_metadata(JobRead::UsefulSources(
                tokens,
                self.source_discovery_session,
            ))
            .await?
        else {
            unreachable!()
        };
        Ok(counts)
    }

    /// Current runtime/session observations only. Caller supplies an explicit
    /// freshness interval; persisted status never implies permanent reachability.
    pub async fn download_source_availability_after(
        &self,
        token: emulebb_metadata::JobToken,
        observed_since_s: i64,
        observed_until_s: i64,
        after_source_id: i64,
        limit: usize,
    ) -> Result<RetainedRead<Vec<emulebb_metadata::MetadataDownloadSourceAvailability>>> {
        let query = emulebb_metadata::MetadataDownloadAvailabilityQuery {
            token,
            session_id: self.source_discovery_session,
            observed_since_s,
            observed_until_s,
            after_source_id,
            limit,
        };
        let JobReadResult::SourceAvailability(page) = self
            .read_job_metadata(JobRead::SourceAvailability(query))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }
    pub async fn download_sources_after(
        &self,
        token: emulebb_metadata::JobToken,
        after: i64,
        limit: usize,
    ) -> Result<RetainedRead<emulebb_metadata::MetadataDownloadSourcePage>> {
        let JobReadResult::Sources(page) = self
            .read_job_metadata(JobRead::Sources(token, after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }
    pub async fn download_comments_after(
        &self,
        token: emulebb_metadata::JobToken,
        after: i64,
        limit: usize,
    ) -> Result<RetainedRead<emulebb_metadata::MetadataDownloadCommentPage>> {
        let JobReadResult::Comments(page) = self
            .read_job_metadata(JobRead::Comments(token, after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    pub async fn download_source(
        &self,
        token: emulebb_metadata::JobToken,
        id: emulebb_metadata::DownloadSourceId,
    ) -> Result<RetainedRead<Option<emulebb_metadata::MetadataDownloadSourceEntry>>> {
        let JobReadResult::Source(source) =
            self.read_job_metadata(JobRead::Source(token, id)).await?
        else {
            unreachable!()
        };
        Ok(source)
    }
    pub async fn download_names_after(
        &self,
        token: emulebb_metadata::JobToken,
        after: i64,
        limit: usize,
    ) -> Result<RetainedRead<Vec<emulebb_metadata::MetadataDownloadNameEntry>>> {
        let JobReadResult::Names(page) = self
            .read_job_metadata(JobRead::Names(token, after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }
    pub async fn download_detail(
        &self,
        id: JobId,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataDownloadDetail>>> {
        let JobReadResult::Detail(detail) = self.read_job_metadata(JobRead::Detail(id)).await?
        else {
            unreachable!()
        };
        Ok(detail)
    }

    pub async fn download_parts_after(
        &self,
        id: JobId,
        after: Option<u32>,
        limit: usize,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataDownloadPartPage>>> {
        let JobReadResult::Parts(page) = self
            .read_job_metadata(JobRead::Parts(id, after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    /// Read only durable verification bits for a waiting job. The existing
    /// transient loan follows the returned bitmap; no resident view is created.
    pub async fn download_verified_parts(
        &self,
        token: emulebb_metadata::JobToken,
    ) -> Result<Option<RetainedRead<emulebb_metadata::MetadataDownloadVerifiedParts>>> {
        let JobReadResult::VerifiedParts(parts) = self
            .read_job_metadata(JobRead::VerifiedParts(token))
            .await?
        else {
            unreachable!()
        };
        Ok(parts)
    }

    pub async fn storage_inventory(&self) -> Result<RetainedRead<MetadataStorageInventory>> {
        let JobReadResult::StorageInventory(paths) =
            self.read_job_metadata(JobRead::StorageInventory).await?
        else {
            unreachable!()
        };
        Ok(paths)
    }

    pub async fn download_job(&self, id: JobId) -> Result<Option<RetainedRead<DownloadJobRecord>>> {
        let JobReadResult::Exact(job) = self.read_job_metadata(JobRead::Exact(id)).await? else {
            unreachable!()
        };
        Ok(job)
    }
    pub async fn download_content_heads(
        &self,
        jobs: Vec<JobId>,
    ) -> Result<Option<RetainedRead<Vec<DownloadContentHead>>>> {
        let JobReadResult::ContentHeads(heads) =
            self.read_job_metadata(JobRead::ContentHeads(jobs)).await?
        else {
            unreachable!()
        };
        Ok(heads)
    }
    pub async fn download_content_upper_job(&self) -> Result<Option<JobId>> {
        let JobReadResult::ContentUpperJob(upper) =
            self.read_job_metadata(JobRead::ContentUpperJob).await?
        else {
            unreachable!()
        };
        Ok(upper)
    }
    pub async fn download_content_page(
        &self,
        after: Option<JobId>,
        upper: Option<JobId>,
        limit: usize,
    ) -> Result<RetainedRead<DownloadContentPage>> {
        let JobReadResult::ContentPage(page) = self
            .read_job_metadata(JobRead::ContentPage(after, upper, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }
    pub async fn download_jobs_after(
        &self,
        after: Option<JobId>,
        limit: usize,
        runnable_only: bool,
    ) -> Result<RetainedRead<Vec<DownloadJobRecord>>> {
        let JobReadResult::Page(page) = self
            .read_job_metadata(JobRead::Page(after, limit, runnable_only))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    pub async fn remembered_download_candidates(
        &self,
        after: Option<JobId>,
        limit: usize,
    ) -> Result<RetainedRead<emulebb_metadata::RememberedDownloadPage>> {
        let JobReadResult::RememberedCandidates(page) = self
            .read_job_metadata(JobRead::RememberedCandidates(after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }
    /// Compact content publisher page. Final outgoing admission still uses the
    /// shared eligibility fence; this read cannot bypass packet-time checks.
    pub async fn publish_entries_after(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Option<RetainedRead<Vec<emulebb_metadata::MetadataTransferPublishEntry>>>> {
        let after = after
            .map(str::parse::<emulebb_kad_proto::Ed2kHash>)
            .transpose()?
            .map(|hash| hash.0);
        let JobReadResult::Publish(page) = self
            .read_job_metadata(JobRead::Publish(after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(page)
    }

    pub async fn pending_output_deletion_jobs_after(
        &self,
        after: Option<JobId>,
        limit: usize,
    ) -> Result<RetainedRead<Vec<JobId>>> {
        let JobReadResult::Ids(ids) = self
            .read_job_metadata(JobRead::Deletion(after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(ids)
    }

    pub async fn pending_delivery_jobs_after(
        &self,
        after: Option<JobId>,
        limit: usize,
    ) -> Result<RetainedRead<Vec<JobId>>> {
        let JobReadResult::Ids(ids) = self
            .read_job_metadata(JobRead::Delivery(after, limit))
            .await?
        else {
            unreachable!()
        };
        Ok(ids)
    }
}

#[cfg(test)]
mod tests;
