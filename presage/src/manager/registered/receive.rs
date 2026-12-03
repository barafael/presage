use std::collections::HashMap;
use std::pin::Pin;
use std::str::FromStr;

use std::collections::VecDeque;

use futures::channel::mpsc;
use futures::future::{self, Either};
use futures::{FutureExt, Stream, StreamExt};
use libsignal_service::{
    cipher::SealedSenderDecryptionError,
    content::{sync_message::request::Type as RequestType, Content, ContentBody},
    envelope::Envelope,
    groups_v2::GroupsManager,
    libsignal_account_keys::AccountEntropyPool,
    messagepipe::{AckHandle, Incoming, MessagePipe},
    prelude::ServiceError,
    proto::{
        receipt_message,
        sync_message::{
            self, sticker_pack_operation, Content as SyncContent, StickerPackOperation,
        },
        DataMessage, GroupContextV2, StoryMessage, SyncMessage,
    },
    protocol::{DeviceId, ProtocolAddress, PublicKey, ServiceId, ServiceIdKind},
    sender::ContactDetails,
    websocket::{self, SignalWebSocket},
    AccountManager,
};
use rand::rng;
use tracing::{debug, error, info, warn};

use super::groups::update_group;
use super::{
    blocked_sync_message, data_message_mut, delivery_receipt_timestamp, download_sticker_pack,
    is_blocked, register_pre_keys, save_message, set_account_attributes, sync_from_storage_service,
    MessageSender, Registered, RegistrationType, ServiceCipher, LONG_TEXT_CONTENT_TYPE,
};
use crate::manager::group_credentials::GroupCredentialsCache;
use crate::manager::Kept;
use crate::model::messages::Received;
use crate::store::Store;
use crate::{Error, Manager};

/// How [`Manager::receive_messages_with`] receives.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReceiveOptions {
    /// Send a delivery receipt for each sealed sender message that asks for one, as Signal's
    /// apps do: batched while the queued messages are drained, at once after. Turn it off to
    /// send them yourself (to leave out unanswered message requests, say).
    pub delivery_receipts: bool,
}

impl Default for ReceiveOptions {
    fn default() -> Self {
        Self {
            delivery_receipts: true,
        }
    }
}

impl ReceiveOptions {
    /// These options with [`Self::delivery_receipts`] set to `send`.
    pub fn delivery_receipts(mut self, send: bool) -> Self {
        self.delivery_receipts = send;
        self
    }
}

impl<S: Store> Manager<S, Registered> {
    /// Starts receiving and storing messages.
    ///
    /// As a client, it is heavily recommended to process incoming messages and wait for the `Received::QueueEmpty` messages
    /// until giving the ability for users to send messages. That way, all possible updates (sessions, profile keys, sender keys)
    /// are processed _before_ trying to encrypt and send messages, which might get rejected by recipients otherwise.
    ///
    /// Returns a [futures::Stream] of messages to consume. Messages will also be stored by the implementation of the [Store].
    pub async fn receive_messages(
        &mut self,
    ) -> Result<impl Stream<Item = Received>, Error<S::Error>> {
        self.receive_messages_with(ReceiveOptions::default()).await
    }

    /// [`Self::receive_messages`] with `options`.
    pub async fn receive_messages_with(
        &mut self,
        options: ReceiveOptions,
    ) -> Result<impl Stream<Item = Received>, Error<S::Error>> {
        // NB: here, we initialise a *fresh* Signal websocket, which means any other use of the previous one will go into nirvana
        let identified_websocket = self.identified_websocket(true).await?;

        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            identified_websocket.clone(),
            None,
        );

        let store_inner = self.store.clone();
        let registration_data_inner = self.registration_data().clone();
        let registration_type = self.registration_type();

        // We make a task to update the account attributes and refresh pre keys as needed that will
        // only yield a value if one of the two operations fail (stop signal).
        //
        // This is necessary because in this context, we can't do the classic tokio::spawn with a
        // oneshot::channel() or CancellationToken because of !Send constraints in the Store.
        let refresh_registration_task = async move {
            if let Err(error) = set_account_attributes(
                &mut account_manager,
                &store_inner,
                &registration_data_inner,
                registration_type,
            )
            .await
            {
                error!(%error, "failed to set account attributes, this is problematic and should never happen!");
            }

            if let Err(error) = register_pre_keys(&store_inner, &mut account_manager).await {
                error!(%error, "failed to register pre-keys, this is problematic and should never happen!");
            }

            // Never return, which keeps the messages stream alive.
            future::pending::<()>().await
        };

        let receiver = Receiver::new(self.clone(), identified_websocket, options).await?;

        debug!("starting to consume incoming message stream");

        // The next envelope is read only when the stream is polled.
        let incoming_messages_stream = futures::stream::unfold(receiver, |mut receiver| async {
            let received = receiver.next().await?;
            Some((received, receiver))
        });

        Ok(Box::pin(
            // We use the returning of the async closure in take_until as a stop signal
            // if the future resolves *anything* the stream will end.
            incoming_messages_stream.take_until(refresh_registration_task),
        ))
    }
}

/// Decrypts, handles and stores what the message pipe brings: the envelopes already there, up
/// to [`OPEN_BATCH`] of them, decrypted in one session step and one store transaction, then
/// handled one at a time.
struct Receiver<S: Store> {
    manager: Manager<S, Registered>,
    encrypted_messages: Pin<Box<dyn Stream<Item = Result<Incoming, ServiceError>> + Send>>,
    groups_manager: GroupsManager<GroupCredentialsCache>,
    message_sender: MessageSender<S::AciStore>,
    /// Delivery receipts batched while the queued messages are drained.
    ///
    /// NB: not persisted; receipts still pending when the stream is dropped are lost.
    pending_delivery_receipts: HashMap<ServiceId, Vec<u64>>,
    pending_delivery_receipts_count: usize,
    /// [`ReceiveOptions::delivery_receipts`].
    delivery_receipts: bool,
    queue_empty: bool,
    trust_roots: Vec<PublicKey>,
    aci_address: ProtocolAddress,
    pni_address: ProtocolAddress,
    /// Decrypted and kept before the receiver stopped, but not handled: handled first.
    decrypted: VecDeque<(u64, Content)>,
    /// Opened in the last batch, in the order the envelopes came, and not handled yet.
    opened: VecDeque<Opened>,
    /// What the pipe brought after the last batch: read, not taken into it (the queue drained,
    /// an error, the pipe's end).
    peeked: Option<Option<Result<Incoming, ServiceError>>>,
    /// Told before the next envelope is read.
    pending: VecDeque<Received>,
    /// The kept content `pending` came from: handled once the consumer, having taken all of
    /// it, asks for more. A consumer that stops before (a crash, a quit while catching up) gets
    /// it again at the next start, with whatever it hadn't done about it yet.
    owed: Option<u64>,
    /// Kept contents handled, to forget: with the next batch's transaction, or in one of their
    /// own before the receiver waits for the pipe. One a stop catches here is handled again at
    /// the next start, as one the consumer stopped in is.
    forget: Vec<u64>,
    /// The ids of sticker packs installed elsewhere, once stored in the background.
    stored_packs: mpsc::UnboundedReceiver<Vec<u8>>,
    stored_packs_sender: mpsc::UnboundedSender<Vec<u8>>,
}

/// What an envelope held.
enum Opened {
    /// Decrypted, and kept as `id` until handled.
    Content {
        id: u64,
        content: Box<Content>,
    },
    Failed(Received),
    Nothing,
}

// Same batch size as Signal-Android's `IncomingMessageObserver`.
const DELIVERY_RECEIPT_BATCH_SIZE: usize = 30;

/// Envelopes decrypted in one transaction at most, as Signal-Desktop's `MessageReceiver`
/// (`decryptAndCacheBatcher`). Only those already received are taken, so none waits for more.
const OPEN_BATCH: usize = 30;

/// How often a message decrypted before the receiver stopped is tried again, at a start each,
/// before it is given up: its handling may be what stopped the receiver.
const KEPT_TRIES: u32 = 5;

impl<S: Store> Receiver<S> {
    async fn new(
        manager: Manager<S, Registered>,
        identified_websocket: SignalWebSocket<websocket::Identified>,
        options: ReceiveOptions,
    ) -> Result<Self, Error<S::Error>> {
        let (stored_packs_sender, stored_packs) = mpsc::unbounded();
        let device_id = manager.state.device_id();
        let service_ids = &manager.state.data.service_ids;
        let decrypted = manager
            .store
            .decrypted()
            .await
            .unwrap_or_else(|error| {
                error!(%error, "failed to load the messages decrypted and not handled");
                Vec::new()
            })
            .into();
        Ok(Self {
            encrypted_messages: Box::pin(MessagePipe::from_socket(identified_websocket).stream()),
            groups_manager: Box::pin(manager.groups_manager()).await?,
            message_sender: manager.new_message_sender().await?,
            pending_delivery_receipts: HashMap::new(),
            pending_delivery_receipts_count: 0,
            delivery_receipts: options.delivery_receipts,
            queue_empty: false,
            trust_roots: manager
                .state
                .service_configuration()
                .unidentified_sender_trust_roots,
            aci_address: ProtocolAddress::new(service_ids.aci().service_id_string(), device_id),
            pni_address: ProtocolAddress::new(service_ids.pni().service_id_string(), device_id),
            decrypted,
            opened: VecDeque::new(),
            peeked: None,
            pending: VecDeque::new(),
            owed: None,
            forget: Vec::new(),
            stored_packs,
            stored_packs_sender,
            manager,
        })
    }

    /// The next thing to tell the client, `None` once the message pipe has ended.
    async fn next(&mut self) -> Option<Received> {
        loop {
            if let Some(received) = self.pending.pop_front() {
                return Some(received);
            }
            if let Some(id) = self.owed.take() {
                self.forget.push(id);
            }
            if let Some((id, content)) = self.decrypted.pop_front() {
                // Tried again at each start until it is handled: a receiver may stop again
                // before it is done, as presage-cli does after each command, and a message
                // forgotten before then is lost. One whose handling stops the receiver itself
                // is given up after a few tries, or it would stop it at every start.
                match self.manager.store.tried(id).await {
                    Ok(tries) if tries > KEPT_TRIES => {
                        warn!(
                            id,
                            tries, "giving up on a message decrypted before the receiver stopped"
                        );
                        self.forget.push(id);
                        continue;
                    }
                    Ok(tries) => debug!(
                        id,
                        tries, "handling a message decrypted before the receiver stopped"
                    ),
                    Err(error) => {
                        error!(%error, "failed to count a try at a kept message; handling it")
                    }
                }
                let received = self.handle_content(content).await;
                self.pending.extend(received);
                // Forgotten once the consumer asks for the next, as one just decrypted.
                self.owed = Some(id);
                continue;
            }
            if let Some(opened) = self.opened.pop_front() {
                match opened {
                    Opened::Content { id, content } => {
                        let received = self.handle_content(*content).await;
                        self.pending.extend(received);
                        self.owed = Some(id);
                    }
                    Opened::Failed(received) => self.pending.push_back(received),
                    Opened::Nothing => {}
                }
                continue;
            }
            let incoming = match self.peeked.take() {
                Some(incoming) => incoming,
                None => match self.encrypted_messages.next().now_or_never() {
                    Some(incoming) => incoming,
                    None => {
                        // Nothing to do until the pipe brings something: what was handled
                        // needn't wait for the next batch to be forgotten.
                        self.forget_handled().await;
                        match future::select(
                            self.stored_packs.next(),
                            self.encrypted_messages.next(),
                        )
                        .await
                        {
                            Either::Left((Some(pack_id), _)) => {
                                return Some(Received::StickerPackInstalled { pack_id })
                            }
                            Either::Left((None, incoming)) => incoming.await,
                            Either::Right((incoming, _)) => incoming,
                        }
                    }
                },
            };
            match incoming {
                Some(Ok(Incoming::Envelope { envelope, ack })) => {
                    let mut batch = vec![(envelope, ack)];
                    while batch.len() < OPEN_BATCH {
                        match self.encrypted_messages.next().now_or_never() {
                            Some(Some(Ok(Incoming::Envelope { envelope, ack }))) => {
                                batch.push((envelope, ack))
                            }
                            Some(other) => {
                                self.peeked = Some(other);
                                break;
                            }
                            None => break,
                        }
                    }
                    self.open(batch).await;
                }
                Some(Ok(Incoming::QueueEmpty)) => {
                    self.forget_handled().await;
                    return Some(self.handle_queue_empty().await);
                }
                Some(Err(error)) => {
                    error!(%error, "unexpected error in message receiving loop")
                }
                None => return None,
            }
        }
    }

    /// Decrypts `batch` in one session step and one store transaction, which also keeps what
    /// each envelope held and forgets what was handled since the last, and acknowledges the
    /// envelopes once committed: what they held goes to `opened`, in order. A receiver stopping
    /// before, or a store that fails, leaves them unacknowledged and the sessions as they were,
    /// to decrypt them again when they come again.
    async fn open(&mut self, batch: Vec<(Envelope, AckHandle)>) {
        let count = batch.len();
        let session_lock = self.manager.state.session_lock.clone();
        let step = session_lock.step().await;
        let mut transaction = match self.manager.store.transaction().await {
            Ok(transaction) => transaction,
            Err(error) => {
                error!(%error, count, "failed to begin a transaction; the envelopes come again");
                return;
            }
        };
        for &id in &self.forget {
            if let Err(error) = transaction.handled(id).await {
                error!(%error, count, "failed to forget a handled message; the envelopes come again");
                return;
            }
        }
        let mut opened = Vec::with_capacity(count);
        let mut acks = Vec::with_capacity(count);
        for (envelope, ack) in batch {
            let source = envelope.parse_source_service_id();
            let source_device = envelope.source_device_id();
            let timestamp = envelope.client_timestamp();
            let destination = envelope.parse_destination_service_id();
            match destination {
                None => {
                    warn!("Message has no destination service ID, dropping.");
                    acks.push(ack);
                    continue;
                }
                Some(ServiceId::Pni(pni))
                    if pni == self.manager.state.data.service_ids.pni() && source.is_none() =>
                {
                    warn!("Got a sealed sender message to our PNI? Invalid message, ignoring.");
                    acks.push(ack);
                    continue;
                }
                Some(_) => {}
            }
            // These ciphers take no lock of their own: this step holds the shared one. Each
            // envelope sees the sessions as the ones before it in the batch left them.
            let decrypted = match destination {
                Some(ServiceId::Pni(_)) => {
                    ServiceCipher::new(
                        transaction.pni_protocol_store(),
                        self.trust_roots.clone(),
                        self.pni_address.clone(),
                    )
                    .open_envelope(envelope, &mut rng())
                    .await
                }
                _ => {
                    ServiceCipher::new(
                        transaction.aci_protocol_store(),
                        self.trust_roots.clone(),
                        self.aci_address.clone(),
                    )
                    .open_envelope(envelope, &mut rng())
                    .await
                }
            };
            match decrypted {
                Ok(Some(content)) => match transaction.keep_decrypted(&content).await {
                    Ok(id) => opened.push(Opened::Content {
                        id,
                        content: Box::new(content),
                    }),
                    Err(error) => {
                        error!(%error, count, "failed to keep a decrypted message; the envelopes come again");
                        return;
                    }
                },
                Ok(None) => {
                    debug!("empty envelope, message will be skipped!");
                    opened.push(Opened::Nothing);
                }
                Err(error) => {
                    error!(%error, "error opening envelope, message will be skipped!");
                    opened.push(
                        decryption_error(error, source, source_device, timestamp)
                            .map_or(Opened::Nothing, Opened::Failed),
                    );
                }
            }
            acks.push(ack);
        }
        if let Err(error) = transaction.commit().await {
            error!(%error, count, "failed to commit decrypted messages; the envelopes come again");
            return;
        }
        drop(step);
        self.forget.clear();
        for ack in acks {
            ack.ack();
        }
        self.opened.extend(opened);
    }

    /// Forgets the kept contents handled since the last batch, in one transaction.
    async fn forget_handled(&mut self) {
        if self.forget.is_empty() {
            return;
        }
        let forgotten = async {
            let mut transaction = self.manager.store.transaction().await?;
            for &id in &self.forget {
                transaction.handled(id).await?;
            }
            transaction.commit().await
        };
        match forgotten.await {
            Ok(()) => self.forget.clear(),
            Err(error) => {
                error!(%error, "failed to forget handled messages; they are handled again at the next start")
            }
        }
    }

    /// Someone who wrote to our PNI gets our PNI signature with what we send, until their
    /// delivery receipt says they took a message from our ACI, as Signal-Desktop does.
    fn note_pni_signature(&self, content: &Content) {
        let sender = content.metadata.sender;
        if sender.kind() != ServiceIdKind::Aci {
            return;
        }
        let to_our_pni = content.metadata.destination.kind() == ServiceIdKind::Pni;
        let delivered = matches!(
            &content.body,
            ContentBody::ReceiptMessage(receipt)
                if receipt.r#type() == receipt_message::Type::Delivery
        );
        let mut to = self
            .manager
            .state
            .pni_signature_to
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if to_our_pni && !delivered {
            to.insert(sender);
        } else if delivered {
            to.remove(&sender);
        }
    }

    async fn handle_content(&mut self, mut content: Content) -> Option<Received> {
        match is_blocked(&self.manager.store, &content).await {
            Ok(true) => {
                debug!(sender = %content.metadata.sender.service_id_string(), "dropping message from blocked contact or group");
                return None;
            }
            Ok(false) => {}
            Err(error) => {
                warn!(%error, "failed to check blocked state")
            }
        }

        self.note_pni_signature(&content);

        if let ContentBody::DecryptionErrorMessage(message) = content.body {
            warn!(
                sender = %content.metadata.sender.service_id_string(),
                device = %content.metadata.sender_device,
                timestamp = message.timestamp,
                "a device of theirs failed to decrypt a message of ours"
            );
            return Some(Received::RetryReceipt {
                sender: content.metadata.sender,
                sender_device: content.metadata.sender_device,
                message,
            });
        }

        if let ContentBody::SynchronizeMessage(sync) = &content.body {
            self.handle_sync(sync).await;
        }

        self.handle_group_context(&content).await;

        if let Some(data_message) = data_message_mut(&mut content.body) {
            if let Some(pointer) = data_message
                .attachments
                .iter()
                .find(|a| a.content_type() == LONG_TEXT_CONTENT_TYPE)
            {
                match self.manager.get_attachment(pointer).await {
                    Ok(bytes) => {
                        debug!("downloaded long-text attachment");
                        data_message.body = Some(String::from_utf8_lossy(&bytes).into_owned());
                    }
                    Err(error) => {
                        warn!(%error, "failed to download long-text attachment, keeping truncated body")
                    }
                }
            }
        }

        if let Some(timestamp) = delivery_receipt_timestamp(&content) {
            self.queue_delivery_receipt(content.metadata.sender, timestamp);
        }

        let kept = match self.manager.identified_websocket(false).await {
            Ok(mut websocket) => {
                save_message(&mut self.manager.store, &mut websocket, &content, None).await
            }
            Err(error) => Err(error),
        }
        .unwrap_or_else(|error| {
            error!(%error, "error saving message to store");
            Kept::NotStored
        });

        Some(Received::Content {
            content: Box::new(content),
            kept,
        })
    }

    async fn handle_sync(&mut self, sync: &SyncMessage) {
        if let Some(SyncContent::Request(request)) = &sync.content {
            // Only the primary answers, as with Signal's apps: the answer reaches every device.
            if self.manager.registration_type() == RegistrationType::Primary {
                self.handle_sync_request(request).await;
            } else {
                debug!(type = ?request.r#type(), "a linked device leaves sync requests to the primary");
            }
        }

        for operation in &sync.sticker_pack_operation {
            self.handle_sticker_pack_operation(operation).await;
        }

        match &sync.content {
            // key synchronization sent from the primary device
            Some(SyncContent::Keys(keys)) => self.handle_keys(keys).await,
            Some(SyncContent::Configuration(configuration)) => {
                self.handle_configuration(configuration).await
            }
            // The primary device told us to fetch stuff again from the storage service.
            Some(SyncContent::FetchLatest(fetch_latest)) => {
                self.handle_fetch_latest(fetch_latest).await
            }
            _ => {}
        }
    }

    async fn handle_sync_request(&mut self, request: &sync_message::Request) {
        match request.r#type() {
            RequestType::Contacts => {
                let contacts = self
                    .manager
                    .store
                    .contacts()
                    .await
                    .map(|i| i.collect::<Result<Vec<_>, _>>().unwrap_or_default())
                    .unwrap_or_default();

                let mut message_sender = self.message_sender.clone();
                let aci = self.manager.state.data.service_ids.aci();
                tokio::task::spawn_local(async move {
                    let result = message_sender
                        .send_contact_details(
                            &ServiceId::Aci(aci),
                            None,
                            contacts.into_iter().map(|c| ContactDetails {
                                number: c.phone_number.map(|p| p.to_string()),
                                aci: Some(c.uuid.to_string()),
                                aci_binary: Some(c.uuid.into_bytes().into()),
                                name: Some(c.name),
                                // send_contact_details doesn't write avatar data yet.
                                avatar: None,
                                expire_timer: Some(c.expire_timer),
                                expire_timer_version: Some(c.expire_timer_version),
                                inbox_position: None,
                            }),
                            false,
                            true,
                        )
                        .await;

                    if let Err(error) = result {
                        warn!(%error, "Error sending contact details to other devices");
                    }
                });
            }
            RequestType::Keys => {
                let mut message_sender = self.message_sender.clone();
                let account_entropy_pool = match self.manager.account_entropy_pool().await {
                    Ok(aep) => aep.map(|aep| aep.to_string()),
                    Err(error) => {
                        warn!(%error, "failed to load account entropy pool");
                        None
                    }
                };
                tokio::task::spawn_local(async move {
                    let result = message_sender
                        .send_sync_message(SyncMessage {
                            content: Some(SyncContent::Keys(sync_message::Keys {
                                account_entropy_pool,
                                media_root_backup_key: None,
                            })),
                            ..SyncMessage::with_padding(&mut rand::rng())
                        })
                        .await;

                    if let Err(error) = result {
                        warn!(%error, "Error sending keys to other devices");
                    }
                });
            }
            RequestType::Blocked => {
                let blocked = match self.manager.store.blocked().await {
                    Ok(blocked) => blocked,
                    Err(error) => {
                        warn!(%error, "failed to load blocked contacts and groups");
                        Vec::new()
                    }
                };
                let mut message_sender = self.message_sender.clone();
                tokio::task::spawn_local(async move {
                    let result = message_sender
                        .send_sync_message(SyncMessage {
                            content: Some(SyncContent::Blocked(blocked_sync_message(&blocked))),
                            ..SyncMessage::with_padding(&mut rand::rng())
                        })
                        .await;

                    if let Err(error) = result {
                        warn!(%error, "Error sending blocked contacts to other devices");
                    }
                });
            }
            t => {
                info!(type = ?t, "Got sync request of currently unhandled type")
            }
        }
    }

    async fn handle_sticker_pack_operation(&mut self, operation: &StickerPackOperation) {
        match operation.r#type() {
            sticker_pack_operation::Type::Install => {
                // the primary resends every installed pack on a configuration request
                match self
                    .manager
                    .store
                    .has_sticker_pack(operation.pack_id())
                    .await
                {
                    Ok(true) => {
                        debug!("sticker pack already installed");
                        return;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        warn!(%error, "failed to look up sticker pack, downloading it")
                    }
                }
                let store = self.manager.store.clone();
                let unidentified_websocket = match self.manager.unidentified_websocket().await {
                    Ok(ws) => ws,
                    Err(error) => {
                        warn!(%error, "failed to open unidentified websocket, skipping sticker pack");
                        return;
                    }
                };
                let operation = operation.clone();
                let stored = self.stored_packs_sender.clone();

                // download stickers in the background
                tokio::spawn(async move {
                    match download_sticker_pack(store, unidentified_websocket, &operation).await {
                        Ok(sticker_pack) => {
                            debug!(
                                "downloaded sticker pack: {} made by {}",
                                sticker_pack.manifest.title, sticker_pack.manifest.author
                            );
                            // Fails only once the stream is gone.
                            let _ = stored.unbounded_send(operation.pack_id().to_vec());
                        }
                        Err(error) => error!(
                            %error,
                            "failed to download sticker pack"
                        ),
                    }
                });
            }
            sticker_pack_operation::Type::Remove => {
                match self
                    .manager
                    .store
                    .remove_sticker_pack(operation.pack_id())
                    .await
                {
                    Ok(was_present) => {
                        debug!(was_present, "removed stick pack")
                    }
                    Err(error) => {
                        error!(
                            %error,
                            "failed to remove sticker pack"
                        )
                    }
                }
            }
        }
    }

    async fn handle_keys(&mut self, keys: &sync_message::Keys) {
        debug!("received key sync message");
        if self.manager.registration_type() == RegistrationType::Primary {
            warn!("received a key sync message as a primary device; ignoring");
            return;
        }
        match keys
            .account_entropy_pool
            .as_ref()
            .map(|s| AccountEntropyPool::from_str(s))
        {
            Some(Ok(aep)) => {
                if let Err(error) = self
                    .manager
                    .store
                    .store_account_entropy_pool(Some(&aep))
                    .await
                {
                    error!(%error, "failed to store account entropy pool");
                }
            }
            Some(Err(error)) => {
                warn!(%error, "cannot convert account entropy pool from string")
            }
            None => {}
        }
    }

    async fn handle_configuration(&mut self, configuration: &sync_message::Configuration) {
        debug!(?configuration, "received configuration sync message");
        if self.manager.registration_type() == RegistrationType::Primary {
            warn!("received a configuration sync message as a primary device; ignoring")
        } else if let Err(error) = super::super::settings::update_settings(
            &mut self.manager.store,
            &self.manager.state.settings,
            |s| s.apply(configuration),
        )
        .await
        {
            error!(%error, "failed to store settings");
        }
    }

    async fn handle_fetch_latest(&mut self, fetch_latest: &sync_message::FetchLatest) {
        if fetch_latest.r#type() != sync_message::fetch_latest::Type::StorageManifest {
            return;
        }
        let stories = self.manager.settings().stories;
        if let Err(error) = sync_from_storage_service(
            &mut self.manager.store,
            self.manager.state.identified_push_service(),
            &mut self.groups_manager,
            &self.manager.state.settings,
        )
        .await
        {
            warn!(%error, "failed to sync from the storage service");
        }

        // The stories header is only read on connect; the server kicks the old socket.
        if stories != self.manager.settings().stories {
            debug!("stories setting changed, reconnecting identified websocket");
            if let Err(error) = self.reconnect_identified_websocket().await {
                error!(%error, "failed to reconnect identified websocket");
            }
        }
    }

    /// Brings the group a message was sent in up to the revision the message shows.
    async fn handle_group_context(&mut self, content: &Content) {
        if let ContentBody::DataMessage(DataMessage {
            group_v2:
                Some(GroupContextV2 {
                    master_key: Some(master_key_bytes),
                    revision: Some(revision),
                    group_change,
                }),
            ..
        })
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    message:
                        Some(DataMessage {
                            group_v2:
                                Some(GroupContextV2 {
                                    master_key: Some(master_key_bytes),
                                    revision: Some(revision),
                                    group_change,
                                }),
                            ..
                        }),
                    ..
                })),
            ..
        })
        | ContentBody::StoryMessage(StoryMessage {
            group:
                Some(GroupContextV2 {
                    master_key: Some(master_key_bytes),
                    revision: Some(revision),
                    group_change,
                }),
            ..
        }) = &content.body
        {
            match update_group(
                &self.manager.store,
                &mut self.groups_manager,
                master_key_bytes,
                *revision,
                group_change.as_deref(),
            )
            .await
            {
                Ok(read) => {
                    // The message tells of its own change.
                    let missed: Vec<_> = read
                        .into_iter()
                        .filter(|changes| {
                            group_change.is_none() || changes.changes.version != *revision
                        })
                        .collect();
                    if let (false, Ok(master_key)) = (
                        missed.is_empty(),
                        <[u8; 32]>::try_from(master_key_bytes.as_slice()),
                    ) {
                        self.pending.push_back(Received::MissedGroupChanges {
                            master_key,
                            changes: missed,
                        });
                    }
                }
                Err(error) => warn!(%error, "failed to update the group"),
            }
        }
    }

    async fn handle_queue_empty(&mut self) -> Received {
        debug!("got empty queue");
        self.queue_empty = true;
        self.flush_delivery_receipts();
        if matches!(self.manager.account_entropy_pool().await, Ok(None)) {
            debug!("device does not have the needed keys; requesting from primary device");

            let mut message_sender = self.message_sender.clone();
            tokio::task::spawn_local(async move {
                let result = message_sender
                    .send_sync_message(SyncMessage {
                        content: Some(SyncContent::Request(sync_message::Request {
                            r#type: Some(sync_message::request::Type::Keys.into()),
                        })),
                        ..SyncMessage::with_padding(&mut rand::rng())
                    })
                    .await;

                if let Err(error) = result {
                    warn!(%error, "Error sending blocked contacts to other devices");
                }
            });
        }
        Received::QueueEmpty
    }

    fn queue_delivery_receipt(&mut self, sender: ServiceId, timestamp: u64) {
        if !self.delivery_receipts {
            return;
        }
        self.pending_delivery_receipts
            .entry(sender)
            .or_default()
            .push(timestamp);
        self.pending_delivery_receipts_count += 1;
        if self.queue_empty || self.pending_delivery_receipts_count >= DELIVERY_RECEIPT_BATCH_SIZE {
            self.flush_delivery_receipts();
        }
    }

    fn flush_delivery_receipts(&mut self) {
        self.pending_delivery_receipts_count = 0;
        for (recipient, timestamps) in self.pending_delivery_receipts.drain() {
            let manager = self.manager.clone();
            let mut message_sender = self.message_sender.clone();
            tokio::task::spawn_local(async move {
                if let Err(error) = manager
                    .send_receipt(
                        &mut message_sender,
                        recipient,
                        receipt_message::Type::Delivery,
                        timestamps,
                    )
                    .await
                {
                    warn!(%error, "failed to send delivery receipt");
                }
            });
        }
    }

    async fn reconnect_identified_websocket(&mut self) -> Result<(), Error<S::Error>> {
        let ws = self.manager.identified_websocket(true).await?;
        self.message_sender = self.manager.new_message_sender().await?;
        self.encrypted_messages = Box::pin(MessagePipe::from_socket(ws).stream());
        // The new socket drains its own queue first.
        self.queue_empty = false;
        debug!("reconnected identified websocket");
        Ok(())
    }
}

/// Who failed to decrypt with which error, if that is known: a sealed sender once their
/// certificate checked out, an unsealed one from the envelope.
fn decryption_error(
    error: ServiceError,
    source: Option<ServiceId>,
    source_device: u32,
    timestamp: u64,
) -> Option<Received> {
    let (sender, sender_device, error) = match error {
        ServiceError::SealedSenderDecryptionError(SealedSenderDecryptionError {
            sender: Some(sender),
            inner,
        }) => (
            ServiceId::parse_from_service_id_string(sender.name())?,
            sender.device_id(),
            inner,
        ),
        ServiceError::SignalProtocolError(error) => {
            (source?, DeviceId::try_from(source_device).ok()?, error)
        }
        _ => return None,
    };
    Some(Received::DecryptionError {
        sender,
        sender_device,
        timestamp,
        error,
    })
}
