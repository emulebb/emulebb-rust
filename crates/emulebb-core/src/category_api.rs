use super::*;
use crate::persistence_owner::category::{CategoryCommand, CategorySharingContext};
use emulebb_ed2k::ed2k_transfer::{LocalMutationError, bounded_json_len};
use serde::Serialize;
use std::ops::Bound::{Excluded, Unbounded};

pub const CATEGORY_PAGE_WIRE_BYTES: usize = 2 * 1024 * 1024;
pub const CATEGORY_PAGE_MAX_ROWS: usize = 100;

pub struct CategoryPage {
    pub categories: Vec<Category>,
    pub next_id: Option<i64>,
}

impl EmulebbCore {
    /// Read one page from the authoritative category cache in durable ID order.
    /// The framing callback supplies the response envelope with an empty row array.
    pub async fn category_page<T: Serialize>(
        &self,
        after: i64,
        limit: usize,
        framing: impl Fn(Option<i64>) -> T,
    ) -> Result<LibraryReply<CategoryPage>> {
        anyhow::ensure!(
            after >= 0 && (1..=CATEGORY_PAGE_MAX_ROWS).contains(&limit),
            "invalid category page"
        );
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let state = self.state.lock().await;
        self.persistence_owner.check_coherent_state()?;
        let mut remaining = state
            .categories
            .range((Excluded(after), Unbounded))
            .peekable();
        let mut rows = 0;
        let mut wire_bytes = 0usize;
        let mut clone_bytes = 0usize;
        let mut next_id = None;
        while rows < limit {
            let Some((&id, category)) = remaining.next() else {
                break;
            };
            let continuation = remaining.peek().is_some().then_some(id);
            let framing = bounded_json_len(&framing(continuation), CATEGORY_PAGE_WIRE_BYTES)
                .map_err(|_| PersistenceError::Worker)?;
            let available = CATEGORY_PAGE_WIRE_BYTES
                .saturating_sub(framing)
                .saturating_sub(wire_bytes)
                .saturating_sub(usize::from(rows != 0));
            let text_bytes = category.name.len()
                + category.temp_dir.as_ref().map_or(0, String::len)
                + category.destination_dir.as_ref().map_or(0, String::len)
                + category.comment.len();
            let row_bytes = if text_bytes > available {
                None
            } else {
                match bounded_json_len(category, available) {
                    Ok(bytes) => Some(bytes),
                    Err(error)
                        if matches!(
                            error.downcast_ref::<LocalMutationError>(),
                            Some(LocalMutationError::TooLarge)
                        ) =>
                    {
                        None
                    }
                    Err(error) => return Err(PersistenceError::Storage(error.to_string()).into()),
                }
            };
            let Some(row_bytes) = row_bytes else {
                if rows == 0 {
                    return Err(PersistenceError::TooLarge.into());
                }
                break;
            };
            wire_bytes += row_bytes + usize::from(rows != 0);
            clone_bytes += std::mem::size_of::<Category>() + text_bytes;
            rows += 1;
            next_id = continuation;
        }
        let lease = owner.reserve_category_page(clone_bytes)?;
        let mut categories = Vec::with_capacity(rows);
        categories.extend(
            state
                .categories
                .range((Excluded(after), Unbounded))
                .take(rows)
                .map(|(_, value)| value.clone()),
        );
        Ok(LibraryReply {
            value: CategoryPage {
                categories,
                next_id,
            },
            lease,
        })
    }

    pub async fn category(&self, category_id: i64) -> Result<Option<Category>> {
        let state = self.state.lock().await;
        self.persistence_owner.check_coherent_state()?;
        Ok(state.categories.get(&category_id).cloned())
    }

    pub async fn category_by_name(&self, name: &str) -> Result<Option<Category>> {
        anyhow::ensure!(
            emulebb_metadata::valid_category_name(name),
            "invalid category name"
        );
        let state = self.state.lock().await;
        self.persistence_owner.check_coherent_state()?;
        Ok(state
            .categories
            .values()
            .find(|category| category.name.eq_ignore_ascii_case(name))
            .cloned())
    }

    pub async fn create_category(&self, request: CategoryCreate) -> Result<Category> {
        let resolve_path = |value| categories::resolve_category_path(&self.profile_dir, value);
        let draft = Category {
            id: 0,
            name: categories::normalize_category_name(request.name)?,
            temp_dir: request.temp_dir.flatten().map(resolve_path).transpose()?,
            destination_dir: request
                .destination_dir
                .flatten()
                .map(resolve_path)
                .transpose()?,
            comment: request.comment.unwrap_or_default(),
        };
        let sharing = self.category_sharing_context();
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        owner
            .category(CategoryCommand::Create {
                value: draft,
                sharing,
            })
            .await??
            .context("category was not created")
    }

    pub async fn update_category(
        &self,
        id: i64,
        request: CategoryUpdate,
    ) -> Result<Option<Category>> {
        let path = |value| match value {
            Some(Some(value)) => categories::resolve_category_path(&self.profile_dir, value)
                .map(|resolved| Some(Some(resolved))),
            unchanged_or_clear => Ok(unchanged_or_clear),
        };
        let sharing = self.category_sharing_context();
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner
            .category(CategoryCommand::Update {
                id,
                temp: path(request.temp_dir)?,
                destination: path(request.destination_dir)?,
                comment: request.comment,
                sharing,
            })
            .await??)
    }

    pub async fn delete_category(&self, id: i64) -> Result<Option<Category>> {
        let sharing = self.category_sharing_context();
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner
            .category(CategoryCommand::Delete {
                id,
                sharing,
                download_events: Arc::clone(&self.download_events),
            })
            .await??)
    }

    pub(crate) fn category_sharing_context(&self) -> CategorySharingContext {
        CategorySharingContext {
            runtime: Arc::clone(&self.ed2k_transfers),
            incoming: Arc::clone(&self.category_incoming_dir),
            root_change: Arc::clone(&self.shared_root_change),
            probe_sender: Arc::downgrade(&self.category_probe_sender),
        }
    }
}
