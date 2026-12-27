use std::ops::{Bound, RangeBounds};

use chrono::{DateTime, TimeZone, Utc};

use presage::{
    AvatarBytes,
    libsignal_service::{
        Profile,
        content::Metadata,
        prelude::{Content, ProfileKey, Uuid},
        protocol::{Aci, ServiceId},
        zkgroup::GroupMasterKeyBytes,
    },
    model::{
        contacts::Contact,
        groups::{Group, GroupSenderKey, SharedDevice},
        jobs::{Job, QueuedJob},
        replicas::{Freshness, Replica},
    },
    proto::{Verified, verified},
    store::{ContentsStore, MessageIterationOrder, MessagesQueryParams, StickerPack, Thread},
};
use sqlx::{Row, query, query_as, query_scalar, types::Json};
use tracing::warn;

use crate::{
    SqliteStore, SqliteStoreError,
    data::{SqlContact, SqlGroup, SqlMessage, SqlProfile, SqlStickerPack},
    error::SqlxErrorExt,
};

impl ContentsStore for SqliteStore {
    type ContentsStoreError = SqliteStoreError;

    type ContactsIter =
        Box<dyn Iterator<Item = Result<Contact, Self::ContentsStoreError>> + Send + Sync>;

    type GroupsIter = Box<
        dyn Iterator<Item = Result<(GroupMasterKeyBytes, Group), Self::ContentsStoreError>>
            + Send
            + Sync,
    >;

    type MessagesIter = Box<
        dyn DoubleEndedIterator<Item = Result<Content, Self::ContentsStoreError>> + Send + Sync,
    >;

    type StickerPacksIter =
        Box<dyn Iterator<Item = Result<StickerPack, Self::ContentsStoreError>> + Send + Sync>;

    async fn clear_profiles(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM profiles")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM profile_keys")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM profile_avatars")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_contents(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM thread_messages")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM threads")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts_verification_state")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM group_avatars")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM sticker_packs")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM stories")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM hidden_story_contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM hidden_story_groups")
            .execute(&mut *transaction)
            .await?;
        // Nothing is owed for what is gone, and the storage manifest is read again.
        query!("DELETE FROM jobs")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM replicas WHERE kind = 'storage-manifest'")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_messages(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM thread_messages")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM threads")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_thread(&mut self, thread: &Thread) -> Result<(), Self::ContentsStoreError> {
        let (group_master_key, recipient_id) = thread.unzip();
        query!(
            "DELETE FROM thread_messages WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)",
            group_master_key,
            recipient_id,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn save_message(
        &self,
        thread: &Thread,
        Content { metadata, body }: Content,
    ) -> Result<(), Self::ContentsStoreError> {
        let mut tx = self.begin_write().await?;

        let thread_id = match thread {
            Thread::Contact(service_id) => {
                let uuid = service_id.raw_uuid();
                query_scalar!(
                    "INSERT INTO threads(recipient_id, group_master_key) VALUES (?1, NULL)
                    ON CONFLICT DO UPDATE SET recipient_id = ?1 RETURNING id",
                    uuid,
                )
                .fetch_one(&mut *tx)
                .await?
            }
            Thread::Group(master_key_bytes) => {
                let master_key_bytes = master_key_bytes.as_slice();
                query_scalar!(
                    "INSERT INTO threads(recipient_id, group_master_key) VALUES (NULL, ?1)
                    ON CONFLICT DO UPDATE SET group_master_key = ?1 RETURNING id",
                    master_key_bytes
                )
                .fetch_one(&mut *tx)
                .await?
            }
        };

        let Metadata {
            sender,
            destination,
            sender_device,
            client_timestamp: timestamp,
            needs_receipt,
            unidentified_sender,
            server_guid: _,
            was_plaintext,
            server_timestamp: _,
            pni_verified,
        } = metadata;

        let sender_device: u8 = sender_device.into();
        let sender_service_id = sender.service_id_string();
        let destination_service_id = destination.service_id_string();

        let proto_bytes = prost::Message::encode_to_vec(&body.into_proto());
        let timestamp = timestamp.timestamp_millis();

        query!(
            "INSERT OR REPLACE INTO thread_messages (
                ts,
                thread_id,
                sender_service_id,
                sender_device_id,
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            )
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            timestamp,
            thread_id,
            sender_service_id,
            sender_device,
            destination_service_id,
            needs_receipt,
            unidentified_sender,
            proto_bytes,
            was_plaintext,
            pni_verified.as_ref().map(|p| p.service_id_string())
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn keep_decrypted(&mut self, content: &Content) -> Result<u64, Self::ContentsStoreError> {
        let Metadata {
            sender,
            destination,
            sender_device,
            client_timestamp,
            needs_receipt,
            unidentified_sender,
            server_guid: _,
            was_plaintext,
            server_timestamp,
            pni_verified,
        } = &content.metadata;
        let timestamp = client_timestamp.timestamp_millis();
        let server_timestamp = server_timestamp.timestamp_millis();
        let sender_device: u8 = (*sender_device).into();
        let sender_service_id = sender.service_id_string();
        let destination_service_id = destination.service_id_string();
        let proto_bytes = prost::Message::encode_to_vec(&content.body.clone().into_proto());
        let pni_verified = pni_verified.as_ref().map(|p| p.service_id_string());
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO decrypted_contents (ts, server_ts, sender_service_id, sender_device_id, destination_service_id, needs_receipt, unidentified_sender, content_body, was_plaintext, pni_verified) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(timestamp)
        .bind(server_timestamp)
        .bind(sender_service_id)
        .bind(sender_device as i64)
        .bind(destination_service_id)
        .bind(needs_receipt)
        .bind(unidentified_sender)
        .bind(proto_bytes)
        .bind(was_plaintext)
        .bind(pni_verified)
        .fetch_one(&self.db)
        .await?;
        u64::try_from(id).map_err(|_| SqliteStoreError::InvalidFormat)
    }

    async fn decrypted(&self) -> Result<Vec<(u64, Content)>, Self::ContentsStoreError> {
        let rows = sqlx::query(
            "SELECT id, ts, server_ts, sender_service_id, sender_device_id, destination_service_id, needs_receipt, unidentified_sender, content_body, was_plaintext, pni_verified FROM decrypted_contents ORDER BY id",
        )
        .fetch_all(&self.db)
        .await?;
        rows.into_iter()
            .map(|row| {
                let id = u64::try_from(row.try_get::<i64, _>("id")?)
                    .map_err(|_| SqliteStoreError::InvalidFormat)?;
                let message = SqlMessage {
                    ts: row.try_get("ts")?,
                    server_ts: row.try_get("server_ts")?,
                    sender_service_id: row.try_get("sender_service_id")?,
                    sender_device_id: row.try_get("sender_device_id")?,
                    destination_service_id: row.try_get("destination_service_id")?,
                    needs_receipt: row.try_get("needs_receipt")?,
                    unidentified_sender: row.try_get("unidentified_sender")?,
                    content_body: row.try_get("content_body")?,
                    was_plaintext: row.try_get("was_plaintext")?,
                    pni_verified: row.try_get("pni_verified")?,
                };
                Ok((id, message.try_into()?))
            })
            .collect()
    }

    async fn tried(&mut self, id: u64) -> Result<u32, Self::ContentsStoreError> {
        let id = i64::try_from(id).map_err(|_| SqliteStoreError::InvalidFormat)?;
        let tries = sqlx::query_scalar::<_, i64>(
            "UPDATE decrypted_contents SET tries = tries + 1 WHERE id = ? RETURNING tries",
        )
        .bind(id)
        .fetch_one(&self.db)
        .await?;
        u32::try_from(tries).map_err(|_| SqliteStoreError::InvalidFormat)
    }

    async fn handled(&mut self, id: u64) -> Result<(), Self::ContentsStoreError> {
        let id = i64::try_from(id).map_err(|_| SqliteStoreError::InvalidFormat)?;
        sqlx::query("DELETE FROM decrypted_contents WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_message(
        &mut self,
        thread: &Thread,
        sender: &ServiceId,
        timestamp: u64,
    ) -> Result<bool, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let sender_service_id = sender.service_id_string();
        let (group_master_key, recipient_id) = thread.unzip();
        let res = query!(
            "DELETE FROM thread_messages
            WHERE ts = ? AND sender_service_id = ? AND thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)",
            timestamp,
            sender_service_id,
            group_master_key,
            recipient_id,
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete_messages(
        &mut self,
        thread: &Thread,
        targets: &[(ServiceId, u64)],
    ) -> Result<Vec<Content>, Self::ContentsStoreError> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let (group_master_key, recipient_id) = thread.unzip();
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        let mut deleted = Vec::with_capacity(targets.len());
        for &(sender, timestamp) in targets {
            let timestamp: i64 = timestamp
                .try_into()
                .map_err(|_| SqliteStoreError::InvalidFormat)?;
            let sender_service_id = sender.service_id_string();
            let rows = query_as!(
                SqlMessage,
                r#"DELETE FROM thread_messages
                WHERE ts = ? AND sender_service_id = ? AND thread_id = (
                    SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)
                RETURNING
                    ts AS "ts: _",
                    server_ts AS "server_ts: _",
                    sender_service_id,
                    sender_device_id AS "sender_device_id: _",
                    destination_service_id,
                    needs_receipt,
                    unidentified_sender,
                    content_body,
                    was_plaintext,
                    pni_verified"#,
                timestamp,
                sender_service_id,
                group_master_key,
                recipient_id,
            )
            .fetch_all(&mut *transaction)
            .await?;
            for row in rows {
                deleted.push(row.try_into()?);
            }
        }
        transaction.commit().await.into_protocol_error()?;
        Ok(deleted)
    }

    async fn message(
        &self,
        thread: &Thread,
        sender: &ServiceId,
        timestamp: u64,
    ) -> Result<Option<Content>, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let sender_service_id = sender.service_id_string();
        let (group_master_key, recipient_id) = thread.unzip();
        let message = query_as!(
            SqlMessage,
            r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE ts = ? AND sender_service_id = ? AND thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)"#,
            timestamp,
            sender_service_id,
            group_master_key,
            recipient_id,
        )
        .fetch_optional(&self.db)
        .await?;
        message.map(|m| m.try_into()).transpose()
    }

    async fn messages<R: RangeBounds<u64>, P: Into<MessagesQueryParams<R>>>(
        &self,
        thread: &Thread,
        params: P,
    ) -> Result<Self::MessagesIter, Self::ContentsStoreError> {
        let params = params.into();
        let (group_master_key, recipient_id) = thread.unzip();

        // The range as the first and last time in it, so that the thread's messages are found
        // by their time rather than all tested.
        let first = match params.range.start_bound() {
            Bound::Included(&ts) => to_sql_ts(ts),
            Bound::Excluded(&ts) => to_sql_ts(ts).saturating_add(1),
            Bound::Unbounded => i64::MIN,
        };
        let last = match params.range.end_bound() {
            Bound::Included(&ts) => to_sql_ts(ts),
            Bound::Excluded(&ts) => to_sql_ts(ts).saturating_sub(1),
            Bound::Unbounded => i64::MAX,
        };

        // A limited page holds all the messages at its last timestamp, more than `limit` if
        // several share it: a following page starts past that timestamp, and two senders'
        // messages at one millisecond are both kept.
        let rows = match (params.limit, params.order) {
            (Some(0), _) => Vec::new(),
            _ if first > last => Vec::new(),
            (None, MessageIterationOrder::TimestampDescending) => {
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ?1 OR recipient_id = ?2)
                AND ts BETWEEN ?3 AND ?4
            ORDER BY ts DESC, sender_service_id DESC"#,
                    group_master_key,
                    recipient_id,
                    first,
                    last
                )
                .fetch_all(&self.db)
                .await?
            }
            (None, MessageIterationOrder::TimestampAscending) => {
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ?1 OR recipient_id = ?2)
                AND ts BETWEEN ?3 AND ?4
            ORDER BY ts ASC, sender_service_id"#,
                    group_master_key,
                    recipient_id,
                    first,
                    last
                )
                .fetch_all(&self.db)
                .await?
            }
            (Some(limit), MessageIterationOrder::TimestampDescending) => {
                let offset = i64::try_from(limit - 1).unwrap_or(i64::MAX);
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ?1 OR recipient_id = ?2)
                AND ts BETWEEN ?3 AND ?4
                AND ts >= coalesce((
                    SELECT ts FROM thread_messages
                    WHERE thread_id = (
                        SELECT id FROM threads WHERE group_master_key = ?1 OR recipient_id = ?2)
                        AND ts BETWEEN ?3 AND ?4
                    ORDER BY ts DESC
                    LIMIT 1 OFFSET ?5
                ), ?3)
            ORDER BY ts DESC, sender_service_id DESC"#,
                    group_master_key,
                    recipient_id,
                    first,
                    last,
                    offset
                )
                .fetch_all(&self.db)
                .await?
            }
            (Some(limit), MessageIterationOrder::TimestampAscending) => {
                let offset = i64::try_from(limit - 1).unwrap_or(i64::MAX);
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ?1 OR recipient_id = ?2)
                AND ts BETWEEN ?3 AND ?4
                AND ts <= coalesce((
                    SELECT ts FROM thread_messages
                    WHERE thread_id = (
                        SELECT id FROM threads WHERE group_master_key = ?1 OR recipient_id = ?2)
                        AND ts BETWEEN ?3 AND ?4
                    ORDER BY ts ASC
                    LIMIT 1 OFFSET ?5
                ), ?4)
            ORDER BY ts ASC, sender_service_id"#,
                    group_master_key,
                    recipient_id,
                    first,
                    last,
                    offset
                )
                .fetch_all(&self.db)
                .await?
            }
        };

        Ok(Box::new(rows.into_iter().map(TryInto::try_into)))
    }

    async fn clear_contacts(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts_verification_state")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn save_contact(&mut self, contact: &Contact) -> Result<(), Self::ContentsStoreError> {
        let profile_key: &[u8] = contact.profile_key.as_ref();
        let avatar_bytes = contact.avatar.as_ref().map(|a| a.reader.to_vec());
        let phone_number = contact.phone_number.as_ref().map(|p| p.to_string());

        let mut tx = self.begin_write().await?;

        query!(
            "INSERT OR REPLACE INTO contacts
            VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            contact.uuid,
            phone_number,
            contact.name,
            profile_key,
            contact.expire_timer,
            contact.expire_timer_version,
            contact.inbox_position,
            avatar_bytes,
        )
        .execute(&mut *tx)
        .await?;

        let Verified {
            identity_key,
            state,
            ..
        } = &contact.verified;
        let is_verified = match verified::State::try_from(state.unwrap_or_default()) {
            Err(_) | Ok(verified::State::Default) => None,
            Ok(verified::State::Unverified) => Some(false),
            Ok(verified::State::Verified) => Some(true),
        };

        if let Some(identity_key) = identity_key {
            query!(
                "INSERT OR REPLACE INTO contacts_verification_state(
                    destination_aci, identity_key, is_verified
                ) VALUES(?, ?, ?)",
                contact.uuid,
                identity_key,
                is_verified,
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(())
    }

    async fn contacts(&self) -> Result<Self::ContactsIter, Self::ContentsStoreError> {
        let sql_contacts = query_as!(
            SqlContact,
            r#"SELECT
                uuid AS "uuid: _",
                phone_number,
                name,
                profile_key,
                expire_timer,
                expire_timer_version,
                inbox_position,
                avatar,
                destination_aci AS "destination_aci: _",
                identity_key,
                is_verified
            FROM contacts c
            LEFT JOIN contacts_verification_state cv ON c.uuid = cv.destination_aci
            ORDER BY c.inbox_position"#
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_contacts.into_iter().map(TryInto::try_into)))
    }

    async fn contact_by_id(
        &self,
        id: &ServiceId,
    ) -> Result<Option<Contact>, Self::ContentsStoreError> {
        let id = id.raw_uuid();
        query_as!(
            SqlContact,
            r#"SELECT
                uuid AS "uuid: _",
                phone_number,
                name,
                profile_key,
                expire_timer,
                expire_timer_version,
                inbox_position,
                avatar,
                destination_aci AS "destination_aci: _",
                identity_key,
                is_verified
            FROM contacts c
            LEFT JOIN contacts_verification_state cv ON c.uuid = cv.destination_aci
            WHERE c.uuid = ?"#,
            id
        )
        .fetch_optional(&self.db)
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn clear_groups(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM group_avatars")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM left_groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_groups")
            .execute(&mut *transaction)
            .await?;
        // The storage manifest is read again.
        query!("DELETE FROM replicas WHERE kind = 'storage-manifest'")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn save_group(
        &self,
        master_key: GroupMasterKeyBytes,
        group: impl Into<Group>,
    ) -> Result<(), Self::ContentsStoreError> {
        let group = group.into();
        // Each member puts their own profile key in the group: sends, pictures and profiles
        // take it from here, as Signal-Desktop does, for a member who never wrote to us alone.
        let member_keys: Vec<(Uuid, [u8; 32])> = group
            .members
            .iter()
            .map(|member| (member.aci.into(), member.profile_key.get_bytes()))
            .collect();
        let g = SqlGroup::from_group(&master_key, group);
        let master_key = g.master_key.as_ref();
        let mut transaction = self.begin_write().await?;
        for (uuid, key) in &member_keys {
            let key = key.as_slice();
            query_scalar!(
                "INSERT OR REPLACE INTO profile_keys (uuid, key) VALUES (?, ?)",
                uuid,
                key
            )
            .execute(&mut *transaction)
            .await?;
        }
        query!(
            "INSERT OR REPLACE INTO groups VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            master_key,
            g.title,
            g.revision,
            g.invite_link_password,
            g.access_control,
            g.avatar,
            g.description,
            g.members,
            g.pending_members,
            g.requesting_members,
            g.disappearing_messages_timer,
            g.announcements_only,
            g.terminated,
        )
        .execute(&mut *transaction)
        .await?;
        query!("DELETE FROM left_groups WHERE master_key = ?", master_key)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn mark_group_left(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        let master_key = master_key.as_slice();
        query!(
            "INSERT OR IGNORE INTO left_groups (master_key) VALUES (?)",
            master_key
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn is_group_left(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<bool, Self::ContentsStoreError> {
        let master_key = master_key.as_slice();
        let left = query_scalar!(
            "SELECT EXISTS(SELECT 1 FROM left_groups WHERE master_key = ?)",
            master_key
        )
        .fetch_one(&self.db)
        .await?;
        Ok(left != 0)
    }

    async fn group_sender_key(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<Option<GroupSenderKey>, Self::ContentsStoreError> {
        let master_key = master_key.as_slice();
        let Some(row) = query!(
            "SELECT distribution_id, created_at FROM group_sender_keys WHERE master_key = ?",
            master_key,
        )
        .fetch_optional(&self.db)
        .await?
        else {
            return Ok(None);
        };
        let Ok(distribution_id) = Uuid::parse_str(&row.distribution_id) else {
            return Ok(None);
        };
        Ok(Some(GroupSenderKey {
            distribution_id,
            created_at: row.created_at.try_into().unwrap_or_default(),
        }))
    }

    async fn save_group_sender_key(
        &self,
        master_key: GroupMasterKeyBytes,
        key: GroupSenderKey,
    ) -> Result<(), Self::ContentsStoreError> {
        let master_key = master_key.as_slice();
        let distribution_id = key.distribution_id.to_string();
        let created_at = i64::try_from(key.created_at).unwrap_or(i64::MAX);
        let mut transaction = self.begin_write().await?;
        query!(
            "DELETE FROM sender_key_shared WHERE distribution_id IN
                (SELECT distribution_id FROM group_sender_keys WHERE master_key = ?)",
            master_key,
        )
        .execute(&mut *transaction)
        .await?;
        query!(
            "INSERT OR REPLACE INTO group_sender_keys (master_key, distribution_id, created_at)
                VALUES (?, ?, ?)",
            master_key,
            distribution_id,
            created_at,
        )
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn sender_key_shared(
        &self,
        distribution_id: Uuid,
    ) -> Result<Vec<SharedDevice>, Self::ContentsStoreError> {
        let distribution_id = distribution_id.to_string();
        let rows = query!(
            "SELECT service_id, device_id, registration_id FROM sender_key_shared
                WHERE distribution_id = ?",
            distribution_id,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(SharedDevice {
                    service_id: ServiceId::parse_from_service_id_string(&row.service_id)?,
                    device_id: row.device_id.try_into().ok()?,
                    registration_id: row.registration_id.try_into().ok()?,
                })
            })
            .collect())
    }

    async fn share_sender_key(
        &self,
        distribution_id: Uuid,
        devices: &[SharedDevice],
    ) -> Result<(), Self::ContentsStoreError> {
        let distribution_id = distribution_id.to_string();
        let mut transaction = self.begin_write().await?;
        for device in devices {
            let service_id = device.service_id.service_id_string();
            query!(
                "INSERT OR REPLACE INTO sender_key_shared
                    (distribution_id, service_id, device_id, registration_id) VALUES (?, ?, ?, ?)",
                distribution_id,
                service_id,
                device.device_id,
                device.registration_id,
            )
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    async fn set_blocked(
        &mut self,
        thread: &Thread,
        blocked: bool,
    ) -> Result<(), Self::ContentsStoreError> {
        match (thread, blocked) {
            (Thread::Contact(service_id), true) => {
                let uuid = service_id.raw_uuid();
                query!(
                    "INSERT OR IGNORE INTO blocked_contacts (uuid) VALUES (?)",
                    uuid
                )
                .execute(&self.db)
                .await?;
            }
            (Thread::Contact(service_id), false) => {
                let uuid = service_id.raw_uuid();
                query!("DELETE FROM blocked_contacts WHERE uuid = ?", uuid)
                    .execute(&self.db)
                    .await?;
            }
            (Thread::Group(master_key), true) => {
                let master_key = master_key.as_slice();
                query!(
                    "INSERT OR IGNORE INTO blocked_groups (master_key) VALUES (?)",
                    master_key
                )
                .execute(&self.db)
                .await?;
            }
            (Thread::Group(master_key), false) => {
                let master_key = master_key.as_slice();
                query!(
                    "DELETE FROM blocked_groups WHERE master_key = ?",
                    master_key
                )
                .execute(&self.db)
                .await?;
            }
        }
        Ok(())
    }

    async fn is_blocked(&self, thread: &Thread) -> Result<bool, Self::ContentsStoreError> {
        let blocked = match thread {
            Thread::Contact(service_id) => {
                let uuid = service_id.raw_uuid();
                query_scalar!(
                    "SELECT EXISTS(SELECT 1 FROM blocked_contacts WHERE uuid = ?)",
                    uuid
                )
                .fetch_one(&self.db)
                .await?
            }
            Thread::Group(master_key) => {
                let master_key = master_key.as_slice();
                query_scalar!(
                    "SELECT EXISTS(SELECT 1 FROM blocked_groups WHERE master_key = ?)",
                    master_key
                )
                .fetch_one(&self.db)
                .await?
            }
        };
        Ok(blocked != 0)
    }

    async fn blocked(&self) -> Result<Vec<Thread>, Self::ContentsStoreError> {
        let contacts = query_scalar!(r#"SELECT uuid AS "uuid: Uuid" FROM blocked_contacts"#)
            .fetch_all(&self.db)
            .await?;
        let groups = query_scalar!("SELECT master_key FROM blocked_groups")
            .fetch_all(&self.db)
            .await?;
        Ok(contacts
            .into_iter()
            .map(|uuid| Thread::Contact(Aci::from(uuid).into()))
            .chain(
                groups
                    .into_iter()
                    .filter_map(|master_key| Some(Thread::Group(master_key.try_into().ok()?))),
            )
            .collect())
    }

    async fn groups(&self) -> Result<Self::GroupsIter, Self::ContentsStoreError> {
        let sql_groups = query_as!(
            SqlGroup,
            r#"SELECT
                master_key,
                title,
                revision AS "revision: _",
                invite_link_password,
                access_control AS "access_control: _",
                avatar,
                description,
                members AS "members: _",
                pending_members AS "pending_members: _",
                requesting_members AS "requesting_members: _",
                disappearing_messages_timer,
                announcements_only AS "announcements_only: bool",
                terminated AS "terminated: bool"
            FROM groups"#,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_groups.into_iter().map(SqlGroup::into_group)))
    }

    async fn group(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<Option<Group>, Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query_as!(
            SqlGroup,
            r#"SELECT
                master_key,
                title,
                revision AS "revision: _",
                invite_link_password,
                access_control AS "access_control: _",
                avatar,
                description,
                members AS "members: _",
                pending_members AS "pending_members: _",
                requesting_members AS "requesting_members: _",
                disappearing_messages_timer,
                announcements_only AS "announcements_only: bool",
                terminated AS "terminated: bool"
            FROM groups
            WHERE master_key = ?
            LIMIT 1"#,
            master_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?
        .map(|g| g.into_group().map(|(_master_key, group)| group))
        .transpose()
    }

    async fn save_group_avatar(
        &self,
        master_key: GroupMasterKeyBytes,
        path: &str,
        avatar: &AvatarBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query!(
            "INSERT OR REPLACE INTO group_avatars(group_master_key, bytes, path) VALUES (?, ?, ?)",
            master_key_bytes,
            avatar,
            path,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn group_avatar(
        &self,
        master_key: GroupMasterKeyBytes,
        path: &str,
    ) -> Result<Option<AvatarBytes>, Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query_scalar!(
            "SELECT bytes FROM group_avatars WHERE group_master_key = ? AND path = ?",
            master_key_bytes,
            path,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(From::from)
    }

    async fn upsert_profile_key(
        &mut self,
        uuid: &Uuid,
        key: ProfileKey,
    ) -> Result<bool, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let res = query_scalar!(
            "INSERT OR REPLACE INTO profile_keys (uuid, key) VALUES (?, ?)",
            uuid,
            profile_key_bytes
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn profile_key(
        &self,
        service_id: &ServiceId,
    ) -> Result<Option<ProfileKey>, Self::ContentsStoreError> {
        let uuid = service_id.raw_uuid();
        let profile_key = query_scalar!("SELECT key FROM profile_keys WHERE uuid = ?", uuid)
            .fetch_optional(&self.db)
            .await?
            .and_then(|bytes| bytes.try_into().ok().map(ProfileKey::create));
        Ok(profile_key)
    }

    async fn save_profile(
        &mut self,
        uuid: Uuid,
        key: ProfileKey,
        profile: Profile,
        fetched_at: DateTime<Utc>,
    ) -> Result<(), Self::ContentsStoreError> {
        self.upsert_profile_key(&uuid, key).await?;
        let Profile {
            name,
            about,
            about_emoji,
            avatar,
            unrestricted_unidentified_access,
        } = profile;
        let (given_name, family_name) = name.map(|n| (n.given_name, n.family_name)).unzip();
        let family_name = family_name.flatten();
        let fetched_at = fetched_at.timestamp_millis();
        query!(
            "INSERT OR REPLACE INTO profiles(
                uuid,
                given_name,
                family_name,
                about,
                about_emoji,
                avatar,
                unrestricted_unidentified_access,
                fetched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            uuid,
            given_name,
            family_name,
            about,
            about_emoji,
            avatar,
            unrestricted_unidentified_access,
            fetched_at,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn profile(
        &self,
        uuid: Uuid,
        key: ProfileKey,
    ) -> Result<Option<Profile>, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let profile = query_as!(
            SqlProfile,
            "SELECT
                p.given_name,
                p.family_name,
                p.about,
                p.about_emoji,
                p.avatar,
                p.unrestricted_unidentified_access
            FROM profile_keys pk
            INNER JOIN profiles p ON p.uuid = pk.uuid
            WHERE pk.uuid = ? AND pk.key = ?",
            uuid,
            profile_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(profile.map(|p| p.into()))
    }

    async fn profile_fetched_at(
        &self,
        uuid: Uuid,
        key: ProfileKey,
    ) -> Result<Option<DateTime<Utc>>, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let fetched_at = query_scalar!(
            "SELECT p.fetched_at
            FROM profile_keys pk
            INNER JOIN profiles p ON p.uuid = pk.uuid
            WHERE pk.uuid = ? AND pk.key = ?",
            uuid,
            profile_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?
        .flatten();
        Ok(fetched_at.and_then(|ms| Utc.timestamp_millis_opt(ms).single()))
    }

    async fn save_profile_avatar(
        &mut self,
        uuid: Uuid,
        _key: ProfileKey,
        path: &str,
        avatar: &AvatarBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        query!(
            "INSERT OR REPLACE INTO profile_avatars(uuid, bytes, path) VALUES (?, ?, ?)",
            uuid,
            avatar,
            path,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn profile_avatar(
        &self,
        uuid: Uuid,
        _key: ProfileKey,
        path: &str,
    ) -> Result<Option<AvatarBytes>, Self::ContentsStoreError> {
        query_scalar!(
            "SELECT bytes FROM profile_avatars WHERE uuid = ? AND path = ?",
            uuid,
            path,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(From::from)
    }

    async fn add_sticker_pack(
        &mut self,
        pack: &StickerPack,
    ) -> Result<(), Self::ContentsStoreError> {
        let manifest_json = Json(&pack.manifest);
        query!(
            "INSERT OR REPLACE INTO sticker_packs(id, key, manifest) VALUES(?, ?, ?)",
            pack.id,
            pack.key,
            manifest_json,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn sticker_pack(
        &self,
        id: &[u8],
    ) -> Result<Option<StickerPack>, Self::ContentsStoreError> {
        let pack = query_as!(
            SqlStickerPack,
            r#"SELECT id, key, manifest AS "manifest: _" FROM sticker_packs WHERE id = ?"#,
            id
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(pack.map(From::from))
    }

    async fn has_sticker_pack(&self, id: &[u8]) -> Result<bool, Self::ContentsStoreError> {
        Ok(query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM sticker_packs WHERE id = ?) AS "installed: bool""#,
            id
        )
        .fetch_one(&self.db)
        .await?)
    }

    async fn sticker_pack_ids(&self) -> Result<Vec<Vec<u8>>, Self::ContentsStoreError> {
        Ok(query_scalar!("SELECT id FROM sticker_packs")
            .fetch_all(&self.db)
            .await?)
    }

    async fn remove_sticker_pack(&mut self, id: &[u8]) -> Result<bool, Self::ContentsStoreError> {
        let res = query!("DELETE FROM sticker_packs WHERE id = ?", id)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn sticker_packs(&self) -> Result<Self::StickerPacksIter, Self::ContentsStoreError> {
        let sql_packs = query_as!(
            SqlStickerPack,
            r#"SELECT id, key, manifest AS "manifest: _" FROM sticker_packs"#,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_packs.into_iter().map(|pack| Ok(pack.into()))))
    }

    async fn replica(
        &self,
        replica: &Replica,
    ) -> Result<Option<Freshness>, Self::ContentsStoreError> {
        let (kind, id) = (replica.kind(), replica.id());
        let row = query!(
            r#"SELECT version AS "version: u64", fetched_at AS "fetched_at: u64"
            FROM replicas WHERE kind = ? AND id = ?"#,
            kind,
            id,
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(row.map(|row| Freshness {
            version: row.version,
            fetched_at: row.fetched_at,
        }))
    }

    async fn set_replica(
        &mut self,
        replica: &Replica,
        freshness: Freshness,
    ) -> Result<(), Self::ContentsStoreError> {
        let (kind, id) = (replica.kind(), replica.id());
        let version = freshness.version.map(|version| version as i64);
        let fetched_at = freshness.fetched_at as i64;
        query!(
            "INSERT OR REPLACE INTO replicas (kind, id, version, fetched_at) VALUES (?, ?, ?, ?)",
            kind,
            id,
            version,
            fetched_at,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn enqueue_job(&mut self, job: &Job) -> Result<(), Self::ContentsStoreError> {
        let key = job.key();
        let job = serde_json::to_string(job)?;
        query!(
            "INSERT INTO jobs (key, job) VALUES (?, ?)
            ON CONFLICT (key) DO UPDATE SET
                job = excluded.job, generation = generation + 1, attempts = 0, due_at = 0
            WHERE job <> excluded.job",
            key,
            job,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn jobs(&self) -> Result<Vec<QueuedJob>, Self::ContentsStoreError> {
        let rows = query!(
            r#"SELECT
                id AS "id!: i64",
                job,
                generation AS "generation: u64",
                attempts AS "attempts: u32",
                due_at AS "due_at: u64"
            FROM jobs ORDER BY id"#
        )
        .fetch_all(&self.db)
        .await?;
        let mut jobs = Vec::with_capacity(rows.len());
        for row in rows {
            match serde_json::from_str(&row.job) {
                Ok(job) => jobs.push(QueuedJob {
                    id: u64::try_from(row.id).map_err(|_| SqliteStoreError::InvalidFormat)?,
                    job,
                    generation: row.generation,
                    attempts: row.attempts,
                    due_at: row.due_at,
                }),
                // Another version's: dropped, lest the others don't run for it.
                Err(error) => {
                    warn!(%error, id = row.id, "dropping a queued job that doesn't read");
                    query!("DELETE FROM jobs WHERE id = ?", row.id)
                        .execute(&self.db)
                        .await?;
                }
            }
        }
        Ok(jobs)
    }

    async fn finish_job(&mut self, job: &QueuedJob) -> Result<(), Self::ContentsStoreError> {
        let (id, generation) = (job.id as i64, job.generation as i64);
        query!(
            "DELETE FROM jobs WHERE id = ? AND generation = ?",
            id,
            generation
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn retry_job(
        &mut self,
        job: &QueuedJob,
        due_at: u64,
    ) -> Result<(), Self::ContentsStoreError> {
        let (id, generation) = (job.id as i64, job.generation as i64);
        let due_at = due_at as i64;
        query!(
            "UPDATE jobs SET attempts = attempts + 1, due_at = ?
            WHERE id = ? AND generation = ?",
            due_at,
            id,
            generation,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn thread_for_sender_and_timestamp(
        &self,
        sender: &ServiceId,
        timestamp: u64,
    ) -> Result<Option<Thread>, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let sender_service_id = sender.service_id_string();
        let thread = query!(r#"SELECT group_master_key, recipient_id AS "recipient_id: Uuid" FROM threads JOIN thread_messages ON threads.id = thread_messages.thread_id WHERE sender_service_id = ? AND ts = ?"#, sender_service_id, timestamp)
            .fetch_optional(&self.db).await?;

        let Some(thread) = thread else {
            return Ok(None);
        };

        match (thread.group_master_key, thread.recipient_id) {
            (Some(group_master_key), None) => {
                Ok(group_master_key.try_into().ok().map(Thread::Group))
            }
            (None, Some(contact)) => Ok(Some(Thread::Contact(ServiceId::Aci(contact.into())))),
            _ => panic!("Thread table stored both group master key and recipient"),
        }
    }
}

trait ThreadExt {
    fn group_master_key(&self) -> Option<&[u8]>;
    fn recipient_id(&self) -> Option<Uuid>;

    fn unzip(&self) -> (Option<&[u8]>, Option<Uuid>) {
        (self.group_master_key(), self.recipient_id())
    }
}

impl ThreadExt for Thread {
    fn group_master_key(&self) -> Option<&[u8]> {
        match self {
            Thread::Contact(_) => None,
            Thread::Group(master_key) => Some(master_key.as_slice()),
        }
    }

    fn recipient_id(&self) -> Option<Uuid> {
        match self {
            Thread::Contact(service_id) => Some(service_id.raw_uuid()),
            Thread::Group(_) => None,
        }
    }
}

fn to_sql_ts(ts: u64) -> i64 {
    i64::try_from(ts).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::OnNewIdentity;

    #[tokio::test]
    async fn upsert_profile_key_reports_the_write() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let uuid = Uuid::nil();
        let key = ProfileKey::create([1u8; 32]);

        assert!(store.upsert_profile_key(&uuid, key).await?);
        assert!(store.upsert_profile_key(&uuid, key).await?);

        Ok(())
    }

    #[tokio::test]
    async fn saving_a_left_group_clears_the_mark() -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let master_key = [1u8; 32];

        assert!(!store.is_group_left(master_key).await?);
        store.mark_group_left(master_key).await?;
        store.mark_group_left(master_key).await?;
        assert!(store.is_group_left(master_key).await?);

        let group = Group {
            title: "group".into(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 1,
            members: vec![],
            pending_members: vec![],
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
            announcements_only: false,
            terminated: false,
        };
        store.save_group(master_key, group).await?;
        assert!(!store.is_group_left(master_key).await?);

        Ok(())
    }

    #[tokio::test]
    async fn sticker_pack_lookups_follow_installs() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let pack = StickerPack {
            id: vec![1; 16],
            key: vec![2; 32],
            manifest: presage::store::StickerPackManifest {
                title: "pack".into(),
                author: "author".into(),
                cover: None,
                stickers: vec![],
            },
        };

        assert!(!store.has_sticker_pack(&pack.id).await?);
        assert!(store.sticker_pack_ids().await?.is_empty());
        store.add_sticker_pack(&pack).await?;
        assert!(store.has_sticker_pack(&pack.id).await?);
        assert!(!store.has_sticker_pack(&[3; 16]).await?);
        assert_eq!(store.sticker_pack_ids().await?, vec![pack.id.clone()]);
        store.remove_sticker_pack(&pack.id).await?;
        assert!(!store.has_sticker_pack(&pack.id).await?);
        Ok(())
    }

    #[tokio::test]
    async fn a_groups_members_profile_keys_are_kept() -> Result<(), Box<dyn std::error::Error>> {
        use presage::libsignal_service::{groups_v2::Role, protocol::Aci};
        use presage::model::groups::Member;
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let aci = Aci::from(Uuid::from_bytes([7u8; 16]));
        let key = ProfileKey::create([9u8; 32]);
        let group = Group {
            title: "group".into(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 1,
            members: vec![Member {
                aci,
                role: Role::Default,
                profile_key: key,
                joined_at_revision: 1,
                label: None,
                label_emoji: None,
            }],
            pending_members: vec![],
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
            announcements_only: false,
            terminated: false,
        };
        assert!(store.profile_key(&aci.into()).await?.is_none());
        let group = Group {
            announcements_only: true,
            terminated: true,
            ..group
        };
        store.save_group([2u8; 32], group).await?;
        let saved = store.group([2u8; 32]).await?.expect("the group");
        assert!(saved.announcements_only && saved.terminated);
        let kept = store
            .profile_key(&aci.into())
            .await?
            .expect("a member's key");
        assert_eq!(kept.get_bytes(), key.get_bytes());

        Ok(())
    }

    #[tokio::test]
    async fn delete_messages_returns_deleted_contents() -> Result<(), Box<dyn std::error::Error>> {
        use presage::libsignal_service::content::ContentBody;
        use presage::proto::DataMessage;

        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let alice = ServiceId::Aci(Aci::from(Uuid::from_u128(1)));
        let bob = ServiceId::Aci(Aci::from(Uuid::from_u128(2)));
        let thread = Thread::Contact(alice);
        for (sender, ts, body) in [
            (alice, 100u64, "one"),
            (alice, 200, "two"),
            (bob, 300, "three"),
        ] {
            let at = DateTime::from_timestamp_millis(ts as i64).unwrap();
            let content = Content {
                metadata: Metadata {
                    sender,
                    destination: alice,
                    sender_device: 1u8.try_into().unwrap(),
                    client_timestamp: at,
                    server_timestamp: at,
                    needs_receipt: false,
                    unidentified_sender: false,
                    server_guid: None,
                    was_plaintext: false,
                    pni_verified: None,
                },
                body: ContentBody::DataMessage(DataMessage {
                    timestamp: Some(ts),
                    body: Some(body.into()),
                    ..Default::default()
                }),
            };
            store.save_message(&thread, content).await?;
        }

        let deleted = store
            .delete_messages(&thread, &[(alice, 100), (bob, 200), (alice, 999)])
            .await?;
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].metadata.sender, alice);
        assert_eq!(deleted[0].metadata.client_timestamp.timestamp_millis(), 100);

        let remaining: Vec<i64> = store
            .messages(&thread, ..)
            .await?
            .map(|r| r.unwrap().metadata.client_timestamp.timestamp_millis())
            .collect();
        assert_eq!(remaining, [300, 200]);

        Ok(())
    }

    #[tokio::test]
    async fn messages_range_and_index() -> Result<(), Box<dyn std::error::Error>> {
        use presage::libsignal_service::content::ContentBody;
        use presage::proto::DataMessage;
        use sqlx::Row as _;

        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let sender = ServiceId::Aci(Aci::from(Uuid::from_u128(1)));
        let thread = Thread::Contact(sender);
        for ts in [100u64, 200, 300] {
            let at = DateTime::from_timestamp_millis(ts as i64).unwrap();
            let content = Content {
                metadata: Metadata {
                    sender,
                    destination: sender,
                    sender_device: 1u8.try_into().unwrap(),
                    client_timestamp: at,
                    server_timestamp: at,
                    needs_receipt: false,
                    unidentified_sender: false,
                    server_guid: None,
                    was_plaintext: false,
                    pni_verified: None,
                },
                body: ContentBody::DataMessage(DataMessage {
                    timestamp: Some(ts),
                    body: Some(format!("m{ts}")),
                    ..Default::default()
                }),
            };
            store.save_message(&thread, content).await?;
        }

        let asc: Vec<u64> = store
            .messages(
                &thread,
                MessagesQueryParams {
                    range: ..u64::MAX,
                    limit: None,
                    order: MessageIterationOrder::TimestampAscending,
                },
            )
            .await?
            .map(|r| r.unwrap().metadata.client_timestamp.timestamp_millis() as u64)
            .collect();
        assert_eq!(asc, [100, 200, 300]);

        let desc: Vec<u64> = store
            .messages(
                &thread,
                MessagesQueryParams {
                    range: 100..=300,
                    limit: Some(2),
                    order: MessageIterationOrder::TimestampDescending,
                },
            )
            .await?
            .map(|r| r.unwrap().metadata.client_timestamp.timestamp_millis() as u64)
            .collect();
        assert_eq!(desc, [300, 200]);

        let plan: Vec<String> = sqlx::query(
            "EXPLAIN QUERY PLAN
             SELECT ts FROM thread_messages
             WHERE thread_id = (SELECT id FROM threads WHERE recipient_id = ?1)
               AND ts BETWEEN ?2 AND ?3
             ORDER BY ts DESC, sender_service_id DESC
             LIMIT ?4",
        )
        .bind(sender.raw_uuid())
        .bind(0i64)
        .bind(1000i64)
        .bind(50i64)
        .fetch_all(&store.db)
        .await?
        .into_iter()
        .map(|row| row.get::<String, _>(3))
        .collect();
        assert!(
            plan.iter()
                .any(|line| line.contains("thread_messages_thread_ts_sender")),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|line| line.contains("TEMP B-TREE")),
            "{plan:?}"
        );

        Ok(())
    }

    fn message(sender: ServiceId, ts: u64, body: presage::proto::DataMessage) -> Content {
        use chrono::TimeZone;
        let at = chrono::Utc.timestamp_millis_opt(ts as i64).unwrap();
        Content {
            metadata: Metadata {
                sender,
                destination: sender,
                sender_device: 1.try_into().unwrap(),
                client_timestamp: at,
                server_timestamp: at,
                needs_receipt: false,
                unidentified_sender: false,
                server_guid: None,
                was_plaintext: false,
                pni_verified: None,
            },
            body: body.into(),
        }
    }

    fn data(timestamp: u64) -> presage::proto::DataMessage {
        presage::proto::DataMessage {
            body: Some(format!("{timestamp}")),
            timestamp: Some(timestamp),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn finds_a_message_by_its_latest_edit() -> Result<(), Box<dyn std::error::Error>> {
        use presage::libsignal_service::content::ContentBody;
        use presage::proto::EditMessage;
        use presage::store::ContentExt;

        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let sender = ServiceId::Aci(Uuid::from_u128(7).into());
        let other = ServiceId::Aci(Uuid::from_u128(8).into());
        let thread = Thread::Contact(sender);
        store
            .save_message(&thread, message(sender, 1_000, data(1_000)))
            .await?;
        // An edit takes its message's place, as presage stores it.
        let mut edit = message(sender, 1_000, data(1_000));
        edit.body = ContentBody::EditMessage(EditMessage {
            target_sent_timestamp: Some(1_000),
            data_message: Some(data(2_000)),
        });
        store.save_message(&thread, edit).await?;

        let (store, thread) = (&store, &thread);
        let found = |sender, timestamp| async move {
            let found = store.message_sent_or_edited_at(thread, sender, timestamp);
            found.await.map(|found| found.map(|c| c.edited_at()))
        };
        assert_eq!(found(&sender, 1_000).await?, Some(Some(2_000)));
        assert_eq!(found(&sender, 2_000).await?, Some(Some(2_000)));
        assert_eq!(found(&sender, 3_000).await?, None);
        // Only its sender's.
        assert_eq!(found(&other, 1_000).await?, None);
        assert_eq!(found(&other, 2_000).await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn stored_messages_survive_the_change_of_their_key()
    -> Result<(), Box<dyn std::error::Error>> {
        use sqlx::migrate::Migrator;
        use sqlx::sqlite::SqlitePoolOptions;

        // One connection: the database is in memory.
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        let all = sqlx::migrate!();
        let before = Migrator {
            migrations: all
                .migrations
                .iter()
                .filter(|migration| migration.version < 20261110120000)
                .cloned()
                .collect(),
            ..sqlx::migrate!()
        };
        before.run(&db).await?;

        let sender = ServiceId::Aci(Uuid::from_u128(7).into());
        let body = prost::Message::encode_to_vec(
            &presage::libsignal_service::content::ContentBody::from(data(1_000)).into_proto(),
        );
        sqlx::query("INSERT INTO threads (id, recipient_id) VALUES (1, ?)")
            .bind(sender.raw_uuid())
            .execute(&db)
            .await?;
        sqlx::query(
            "INSERT INTO thread_messages (ts, thread_id, sender_service_id, sender_device_id,
                destination_service_id, needs_receipt, unidentified_sender, content_body,
                was_plaintext)
            VALUES (1000, 1, ?, 1, ?, false, false, ?, false)",
        )
        .bind(sender.service_id_string())
        .bind(sender.service_id_string())
        .bind(body)
        .execute(&db)
        .await?;

        all.run(&db).await?;
        let store = SqliteStore {
            db: crate::db::Db::Pool(db),
            trust_new_identities: OnNewIdentity::Trust,
        };
        let thread = Thread::Contact(sender);
        let stored = store.message(&thread, &sender, 1_000).await?.unwrap();
        assert_eq!(stored.metadata.sender, sender);
        // Another sender's message at the same time is kept beside it now.
        let other = ServiceId::Aci(Uuid::from_u128(8).into());
        store
            .save_message(&thread, message(other, 1_000, data(1_000)))
            .await?;
        assert_eq!(store.messages(&thread, ..).await?.count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn keeps_two_senders_at_one_millisecond() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let (ann, bob) = (
            ServiceId::Aci(Uuid::from_u128(7).into()),
            ServiceId::Aci(Uuid::from_u128(8).into()),
        );
        let thread = Thread::Group([1; 32]);
        for (sender, ts) in [(ann, 1), (ann, 2), (bob, 2), (ann, 3)] {
            store
                .save_message(&thread, message(sender, ts, data(ts)))
                .await?;
        }
        let sender_at = |content: Option<Content>| content.map(|c| c.metadata.sender);
        assert_eq!(sender_at(store.message(&thread, &ann, 2).await?), Some(ann));
        assert_eq!(sender_at(store.message(&thread, &bob, 2).await?), Some(bob));
        assert_eq!(store.messages(&thread, ..).await?.count(), 4);

        assert!(store.delete_message(&thread, &bob, 2).await?);
        assert!(store.message(&thread, &bob, 2).await?.is_none());
        assert_eq!(sender_at(store.message(&thread, &ann, 2).await?), Some(ann));
        Ok(())
    }

    fn fetch_profile(profile_key: [u8; 32]) -> Job {
        Job::FetchProfile {
            aci: [1; 16],
            profile_key,
            expire_timer: 0,
            expire_timer_version: 1,
        }
    }

    #[tokio::test]
    async fn a_job_waits_until_finished() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let install = Job::InstallStickerPack {
            pack_id: vec![1; 16],
            pack_key: vec![2; 32],
        };
        let update = Job::UpdateGroup {
            master_key: [3; 32],
            revision: 4,
        };
        store.enqueue_job(&install).await?;
        store.enqueue_job(&update).await?;

        let jobs = store.jobs().await?;
        assert_eq!(
            jobs.iter().map(|queued| &queued.job).collect::<Vec<_>>(),
            [&install, &update]
        );

        store.retry_job(&jobs[0], 5_000).await?;
        let retried = &store.jobs().await?[0];
        assert_eq!((retried.attempts, retried.due_at), (1, 5_000));

        store.finish_job(&jobs[0]).await?;
        assert_eq!(store.jobs().await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_job_queued_again_takes_the_place_of_the_one_waiting()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        store.enqueue_job(&fetch_profile([2; 32])).await?;
        let running = store.jobs().await?.remove(0);
        store.retry_job(&running, 5_000).await?;

        store.enqueue_job(&fetch_profile([3; 32])).await?;
        let jobs = store.jobs().await?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].job, fetch_profile([3; 32]));
        assert_eq!((jobs[0].attempts, jobs[0].due_at), (0, 0));

        // The one that ran meanwhile doesn't take the new one with it.
        store.finish_job(&running).await?;
        assert_eq!(store.jobs().await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn the_same_job_queued_again_keeps_waiting() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        store.enqueue_job(&Job::SyncStorage).await?;
        let failed = store.jobs().await?.remove(0);
        store.retry_job(&failed, 5_000).await?;

        store.enqueue_job(&Job::SyncStorage).await?;
        let waiting = &store.jobs().await?[0];
        assert_eq!((waiting.attempts, waiting.due_at), (1, 5_000));
        Ok(())
    }

    #[tokio::test]
    async fn a_run_settles_only_the_job_it_began_with() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        store.enqueue_job(&fetch_profile([2; 32])).await?;
        let running = store.jobs().await?.remove(0);

        // Another took its place meanwhile, and one the same as it took that one's.
        store.enqueue_job(&fetch_profile([3; 32])).await?;
        store.enqueue_job(&fetch_profile([2; 32])).await?;
        store.retry_job(&running, 5_000).await?;
        store.finish_job(&running).await?;
        let waiting = store.jobs().await?.remove(0);
        assert_eq!(
            (waiting.id, waiting.attempts, waiting.due_at),
            (running.id, 0, 0)
        );

        store.finish_job(&waiting).await?;
        assert!(store.jobs().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_job_that_does_not_read_is_dropped() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        sqlx::query(r#"INSERT INTO jobs (key, job) VALUES ('later', '"OfALaterVersion"')"#)
            .execute(&store.db)
            .await?;
        store.enqueue_job(&Job::AnswerKeys).await?;

        let jobs = store.jobs().await?;
        assert_eq!(
            jobs.iter().map(|queued| &queued.job).collect::<Vec<_>>(),
            [&Job::AnswerKeys]
        );
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
            .fetch_one(&store.db)
            .await?;
        assert_eq!(kept, 1);
        Ok(())
    }

    #[tokio::test]
    async fn clearing_forgets_the_jobs_and_the_manifest_read()
    -> Result<(), Box<dyn std::error::Error>> {
        use presage::store::{StateStore, Store};

        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let manifest = Freshness {
            version: Some(3),
            fetched_at: 1_000,
        };
        for clear in 0..3 {
            store.enqueue_job(&Job::SyncStorage).await?;
            store
                .set_replica(&Replica::StorageManifest, manifest)
                .await?;
            match clear {
                0 => store.clear_contents().await?,
                1 => store.clear_registration().await?,
                _ => store.clear().await?,
            }
            assert!(store.jobs().await?.is_empty());
            assert_eq!(store.replica(&Replica::StorageManifest).await?, None);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_replica_is_as_fresh_as_last_noted() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        assert_eq!(store.replica(&Replica::StorageManifest).await?, None);

        let read = |version| Freshness {
            version: Some(version),
            fetched_at: 1_000,
        };
        store
            .set_replica(&Replica::StorageManifest, read(3))
            .await?;
        store
            .set_replica(&Replica::StorageManifest, read(4))
            .await?;
        assert_eq!(
            store.replica(&Replica::StorageManifest).await?,
            Some(read(4))
        );
        store.clear_groups().await?;
        assert_eq!(store.replica(&Replica::StorageManifest).await?, None);
        Ok(())
    }
}
