use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{TimeDelta, TimeZone, Utc};
use futures::{future, AsyncReadExt};
use libsignal_service::libsignal_account_keys::AccountEntropyPool;
use libsignal_service::prelude::SessionStoreExt;
use libsignal_service::protocol::{ProtocolAddress, SessionStore};
use libsignal_service::provisioning::ProvisioningSecrets;
use libsignal_service::{
    attachment_cipher::decrypt_in_place,
    cipher,
    configuration::{Endpoint, ServiceConfiguration, SignalServers},
    content::{Content, ContentBody, Metadata},
    encrypt_device_name,
    groups_v2::{decrypt_group, AccessRequired, GroupInviteLink, GroupJoinInfo, GroupsManager},
    messagepipe::ServiceCredentials,
    prelude::{phonenumber::PhoneNumber, MessageSenderError, ProtobufMessage, Uuid},
    profile_cipher::ProfileCipher,
    proto::{
        receipt_message,
        sync_message::{
            self, sticker_pack_operation, Content as SyncContent, StickerPackOperation,
        },
        AttachmentPointer, ContactRecord, DataMessage, EditMessage, GroupContextV2, NullMessage,
        ReceiptMessage, StoryMessage, SyncMessage, Verified,
    },
    protocol::{
        Aci, DeviceId, IdentityKey, IdentityKeyStore, SenderCertificate, ServiceId, ServiceIdKind,
        Username,
    },
    provisioning::ProvisioningError,
    push_service::{
        HttpAuthOverride, PushService, ServiceIds, DEFAULT_DEVICE_ID, HIGHEST_KNOWN_CHANGE_EPOCH,
    },
    sender::{AttachmentSpec, AttachmentUploadError, SendMessageResult},
    sticker_cipher::derive_key,
    unidentified_access::UnidentifiedAccess,
    utils::TryIntoE164,
    websocket::{
        self,
        account::{AccountAttributes, DeviceCapabilities, DeviceInfo, WhoAmIResponse},
        calling::TurnServer,
        SignalWebSocket,
    },
    zkgroup::{
        groups::{GroupMasterKey, GroupSecretParams},
        profiles::ProfileKey,
        GroupMasterKeyBytes,
    },
    AccountManager, Profile, ServiceIdExt,
};
use libsignal_service::{pre_keys::PreKeysStore, session_lock::SessionLock};
use rand::rng;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tokio::sync::Mutex;
use tracing::{debug, error, info, trace, warn};
use url::Url;

use super::account_keys::AccountKeys;
use super::group_credentials::{GroupCredentialsCache, SharedGroupCredentials};
use super::keep::{keep, keep_profile_key};
use crate::model::contacts::Contact;
use crate::model::previews;
use crate::model::replicas::{Freshness, Replica};
use crate::model::settings::Settings;
use crate::model::stories::Story;
use crate::serde::serde_profile_key;
use crate::store::{ContentsStore, Sticker, StickerPack, StickerPackManifest, Store, Thread};
use crate::{
    manager::Kept,
    model::groups::{Group, GroupSenderKey, SharedDevice},
    model::messages::MissedGroupChange,
    AvatarBytes, Error, Manager,
};
use libsignal_service::proto::{manifest_record, storage_record};
use libsignal_service::StorageService;

mod jobs;
mod receive;

pub use self::receive::ReceiveOptions;

// Signal-Android refetches profiles that are older than a day.
const PROFILE_MAX_AGE: TimeDelta = TimeDelta::days(1);

type ServiceCipher<S> = cipher::ServiceCipher<S>;
type MessageSender<S> = libsignal_service::prelude::MessageSender<S>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationType {
    Primary,
    Secondary,
}

/// Manager state when the client is registered and can send and receive messages from Signal
#[derive(Clone)]
pub struct Registered {
    pub(crate) identified_push_service: OnceLock<PushService>,
    pub(crate) unidentified_push_service: OnceLock<PushService>,
    pub(crate) identified_websocket: Arc<Mutex<Option<SignalWebSocket<websocket::Identified>>>>,
    pub(crate) unidentified_websocket: Arc<Mutex<Option<SignalWebSocket<websocket::Unidentified>>>>,
    pub(crate) unidentified_sender_certificate: Arc<Mutex<Option<SenderCertificate>>>,
    pub(crate) link_preview_client: OnceLock<reqwest::Client>,
    pub(crate) settings: Arc<RwLock<Settings>>,
    /// Wakes the runner of the queued jobs.
    pub(crate) jobs_wake: Arc<tokio::sync::Notify>,
    /// The lock this manager and its clones take each session step under: a client that
    /// changes a session in the store itself (archiving one, say) takes a step too, so that
    /// it doesn't run into a decryption or a send.
    pub(crate) session_lock: SessionLock,

    /// The account's group credentials, which every groups manager made shares.
    pub(crate) group_credentials: SharedGroupCredentials,

    pub(crate) data: Arc<RegistrationData>,
    /// Our profile key, which the primary may change after linking; `data`'s is the one it was
    /// linked with.
    pub(crate) profile_key: Arc<std::sync::RwLock<ProfileKey>>,
    /// Whom our messages carry a PNI signature to: those who wrote to our PNI, until their
    /// delivery receipt shows they took a message from our ACI.
    pub(crate) pni_signature_to: Arc<std::sync::Mutex<std::collections::HashSet<ServiceId>>>,
}

impl fmt::Debug for Registered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registered").finish_non_exhaustive()
    }
}

impl Registered {
    pub(crate) fn with_data(data: RegistrationData) -> Self {
        Self {
            identified_push_service: Default::default(),
            unidentified_push_service: Default::default(),
            identified_websocket: Default::default(),
            unidentified_websocket: Default::default(),
            unidentified_sender_certificate: Default::default(),
            link_preview_client: Default::default(),
            settings: Default::default(),
            jobs_wake: Default::default(),
            session_lock: Default::default(),
            group_credentials: Default::default(),
            profile_key: Arc::new(std::sync::RwLock::new(data.profile_key)),
            data: Arc::new(data),
            pni_signature_to: Default::default(),
        }
    }

    fn servers(&self) -> SignalServers {
        self.data.signal_servers.clone()
    }

    fn service_configuration(&self) -> ServiceConfiguration {
        self.servers().into()
    }

    pub fn device_id(&self) -> DeviceId {
        self.data
            .device_id
            .and_then(|d| d.try_into().ok())
            .unwrap_or(*DEFAULT_DEVICE_ID)
    }

    pub(crate) fn profile_key(&self) -> ProfileKey {
        *self
            .profile_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn identified_push_service(&self) -> PushService {
        self.identified_push_service
            .get_or_init(|| crate::client::push_service(self.servers(), Some(self.credentials())))
            .clone()
    }

    pub(crate) fn credentials(&self) -> ServiceCredentials {
        ServiceCredentials {
            aci: Some(self.data.service_ids.aci),
            pni: Some(self.data.service_ids.pni),
            phonenumber: (&self.data.phone_number)
                .try_into_e164()
                .expect("valid phone number"),
            password: Some(self.data.password.clone()),
            device_id: self.data.device_id.and_then(|d| d.try_into().ok()),
        }
    }
}

/// See [`Manager::services`].
pub struct Services {
    /// The cached push service presage uses itself, with the account's credentials.
    pub identified_push_service: PushService,
    /// `None` on a linked device until the primary has sent the account's keys.
    pub account_keys: Option<AccountKeys>,
}

impl Services {
    /// Connects to the storage service. `None` as for [`Self::account_keys`].
    pub async fn storage_service(
        &self,
    ) -> Result<Option<StorageService>, libsignal_service::prelude::ServiceError> {
        let Some(keys) = &self.account_keys else {
            return Ok(None);
        };
        let service =
            StorageService::new(self.identified_push_service.clone(), keys.storage_key()).await?;
        Ok(Some(service))
    }
}

/// Registration data like device name, and credentials to connect to Signal
#[derive(Serialize, Deserialize, Clone)]
pub struct RegistrationData {
    pub signal_servers: SignalServers,
    pub device_name: Option<String>,
    pub phone_number: PhoneNumber,
    #[serde(flatten)]
    pub service_ids: ServiceIds,
    pub(crate) password: String,
    pub device_id: Option<u32>,
    pub registration_id: u32,
    #[serde(default)]
    pub pni_registration_id: Option<u32>,
    #[serde(with = "serde_profile_key")]
    pub(crate) profile_key: ProfileKey,
    /// Decrypts the link-time message history archive. Single-use, so not persisted.
    #[serde(skip)]
    pub(crate) ephemeral_backup_key: Option<[u8; 32]>,
}

impl RegistrationData {
    /// Our own profile key
    pub fn profile_key(&self) -> ProfileKey {
        self.profile_key
    }

    /// The name of the device (if linked as secondary)
    pub fn device_name(&self) -> Option<&str> {
        self.device_name.as_deref()
    }

    /// Set right after [`Manager::link_secondary_device`][crate::Manager::link_secondary_device]
    /// if the primary device offered to transfer message history.
    pub fn ephemeral_backup_key(&self) -> Option<[u8; 32]> {
        self.ephemeral_backup_key
    }
}

impl<S: Store> Manager<S, Registered> {
    /// Loads a previously registered account from the implemented [Store].
    ///
    /// Returns a instance of [Manager] you can use to send & receive messages.
    pub async fn load_registered(store: S) -> Result<Self, Error<S::Error>> {
        let registration_data = store
            .load_registration_data()
            .await?
            .ok_or(Error::NotYetRegisteredError)?;

        let registered = Registered::with_data(registration_data);

        if let Some(sender_certificate) = store.sender_certificate().await? {
            registered
                .unidentified_sender_certificate
                .lock()
                .await
                .replace(sender_certificate);
        }

        if let Some(settings) = store.load_settings().await? {
            *registered.settings.write().expect("settings lock poisoned") = settings;
        }

        Ok(Self {
            store,
            state: registered,
        })
    }

    /// Returns a handle to the [Store] implementation.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns a handle on the [RegistrationData].
    pub fn registration_data(&self) -> &RegistrationData {
        &self.state.data
    }

    /// The lock this manager and its clones take each session step under: a client that
    /// changes a session in the store itself (archiving one, say) takes a step too, so that
    /// it doesn't run into a decryption or a send.
    pub fn session_lock(&self) -> &SessionLock {
        &self.state.session_lock
    }

    /// Returns a clone of a cached push service (with credentials).
    ///
    /// If no service is yet cached, it will create and cache one. Public for requests presage
    /// doesn't make itself, such as asking for a sticker pack's upload forms.
    pub fn identified_push_service(&self) -> PushService {
        self.state.identified_push_service()
    }

    /// What this manager connects to Signal with, for requests presage doesn't make itself:
    /// authenticated requests, and reading or writing the storage service.
    pub async fn services(&self) -> Result<Services, Error<S::Error>> {
        // A primary makes its pool when first asked.
        self.account_entropy_pool().await?;
        Ok(Services {
            identified_push_service: self.identified_push_service(),
            account_keys: AccountKeys::load(&self.store).await?,
        })
    }

    /// Returns a clone of a cached push service (without credentials).
    ///
    /// If no service is yet cached, it will create and cache one.
    fn unidentified_push_service(&self) -> PushService {
        self.state
            .unidentified_push_service
            .get_or_init(|| crate::client::push_service(self.state.servers(), None))
            .clone()
    }

    /// Returns the current identified websocket, or creates a new one
    ///
    /// A new one is created if the current websocket is closed, or if there is none yet.
    async fn identified_websocket(
        &self,
        require_unused: bool,
    ) -> Result<SignalWebSocket<websocket::Identified>, Error<S::Error>> {
        let mut identified_ws = self.state.identified_websocket.lock().await;
        match identified_ws
            .as_ref()
            .filter(|ws| !ws.is_closed())
            .filter(|ws| !(require_unused && ws.is_used()))
        {
            Some(ws) => Ok(ws.clone()),
            None => {
                let receive_stories = if self.settings().stories {
                    "true"
                } else {
                    "false"
                };
                let headers = &[("X-Signal-Receive-Stories", receive_stories)];
                let ws = self
                    .identified_push_service()
                    .ws(
                        "/v1/websocket/",
                        "/v1/keepalive",
                        headers,
                        Some(self.credentials()),
                    )
                    .await?;
                identified_ws.replace(ws.clone());
                debug!("initialized identified websocket");

                Ok(ws)
            }
        }
    }

    /// What the server warned of when the current connection was made (`X-Signal-Alert`):
    /// `idle-primary-device`, say, when the primary hasn't been seen for a while and the server
    /// may remove the account's linked devices. Empty without a connection.
    pub async fn server_alerts(&self) -> Vec<String> {
        self.state
            .identified_websocket
            .lock()
            .await
            .as_ref()
            .map(|ws| ws.alerts())
            .unwrap_or_default()
    }
    /// Returns the current unidentified websocket, or creates a new one
    ///
    /// A new one is created if the current websocket is closed, or if there is none yet.
    async fn unidentified_websocket(
        &self,
    ) -> Result<SignalWebSocket<websocket::Unidentified>, Error<S::Error>> {
        let mut unidentified_ws = self.state.unidentified_websocket.lock().await;
        match unidentified_ws.as_ref().filter(|ws| !ws.is_closed()) {
            Some(ws) => Ok(ws.clone()),
            None => {
                let ws = self
                    .unidentified_push_service()
                    .ws("/v1/websocket/", "/v1/keepalive", &[], None)
                    .await?;
                unidentified_ws.replace(ws.clone());
                debug!("initialized unidentified websocket");

                Ok(ws)
            }
        }
    }

    async fn sender_certificate(&self) -> Result<SenderCertificate, Error<S::Error>> {
        let needs_renewal = |sender_certificate: Option<&SenderCertificate>| -> bool {
            if sender_certificate.is_none() {
                return true;
            }

            let seconds_since_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs();

            if let Some(expiration) = sender_certificate.and_then(|s| s.expiration().ok()) {
                expiration.epoch_millis() / 1000 <= seconds_since_epoch + 600
            } else {
                true
            }
        };

        let mut unidentified_sender_certificate =
            self.state.unidentified_sender_certificate.lock().await;
        if needs_renewal(unidentified_sender_certificate.as_ref()) {
            let sender_certificate = self
                .identified_websocket(false)
                .await?
                .get_uuid_only_sender_certificate()
                .await?;
            self.store
                .save_sender_certificate(&sender_certificate)
                .await?;
            unidentified_sender_certificate.replace(sender_certificate);
        }

        Ok(unidentified_sender_certificate
            .clone()
            .expect("logic error"))
    }

    async fn unidentified_access(
        &self,
        recipient: &ServiceId,
        certificate: &SenderCertificate,
    ) -> Result<Option<UnidentifiedAccess>, Error<S::Error>> {
        Ok(self
            .store
            .profile_key(recipient)
            .await?
            .map(|profile_key| UnidentifiedAccess {
                key: profile_key.derive_access_key().to_vec(),
                certificate: certificate.clone(),
            }))
    }

    async fn send_receipt(
        &self,
        message_sender: &mut MessageSender<S::AciStore>,
        recipient: ServiceId,
        receipt_type: receipt_message::Type,
        message_timestamps: Vec<u64>,
    ) -> Result<(), Error<S::Error>> {
        let certificate = self.sender_certificate().await?;
        let unidentified_access = self.unidentified_access(&recipient, &certificate).await?;
        let receipt = ReceiptMessage {
            r#type: Some(receipt_type.into()),
            timestamp: message_timestamps,
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;
        let _step = self.state.session_lock.step().await;
        message_sender
            .send_message(
                &recipient,
                unidentified_access.as_ref(),
                receipt,
                timestamp,
                false,
                false,
            )
            .await?;
        Ok(())
    }

    async fn account_entropy_pool(&self) -> Result<Option<AccountEntropyPool>, Error<S::Error>> {
        let from_store = self.store().fetch_account_entropy_pool().await?;

        if let Some(key) = from_store {
            Ok(Some(key))
        } else if self.registration_type() == RegistrationType::Primary {
            let key = AccountEntropyPool::generate(&mut rand::rng());
            self.store().store_account_entropy_pool(Some(&key)).await?;
            Ok(Some(key))
        } else {
            Ok(None)
        }
    }

    pub async fn submit_recaptcha_challenge(
        &self,
        token: &str,
        captcha: &str,
    ) -> Result<(), Error<S::Error>> {
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            None,
        );
        account_manager
            .submit_recaptcha_challenge(token, captcha)
            .await?;
        Ok(())
    }

    /// Fetches basic information on the registered device.
    pub async fn whoami(&self) -> Result<WhoAmIResponse, Error<S::Error>> {
        Ok(self.identified_websocket(false).await?.whoami().await?)
    }

    pub fn device_id(&self) -> DeviceId {
        self.state.device_id()
    }

    /// Our profile key, as it is now; [`Self::registration_data`]'s is the one this device was
    /// registered or linked with.
    pub fn profile_key(&self) -> ProfileKey {
        self.state.profile_key()
    }

    /// Takes a new profile key of ours, as the primary makes one and tells its other devices.
    /// It goes into what is sent from now on, and is saved. Whether it was new.
    pub async fn set_profile_key(&mut self, key: ProfileKey) -> Result<bool, Error<S::Error>> {
        if self.state.profile_key().get_bytes() == key.get_bytes() {
            return Ok(false);
        }
        let mut data = (*self.state.data).clone();
        data.profile_key = key;
        self.store.save_registration_data(&data).await?;
        *self
            .state
            .profile_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
        Ok(true)
    }

    /// Fetches the profile (name, about, status emoji) of the registered user.
    pub async fn retrieve_profile(&mut self) -> Result<Profile, Error<S::Error>> {
        self.retrieve_profile_by_uuid(self.state.data.service_ids.aci, self.state.profile_key())
            .await
    }

    /// Returns the profile of the provided user, fetching it again once the stored copy is stale.
    pub async fn retrieve_profile_by_uuid(
        &mut self,
        aci: impl Into<Aci>,
        profile_key: ProfileKey,
    ) -> Result<Profile, Error<S::Error>> {
        let aci = aci.into();

        let stored = self
            .store
            .profile(aci.into(), profile_key)
            .await
            .ok()
            .flatten();
        let fetched_at = self
            .store
            .profile_fetched_at(aci.into(), profile_key)
            .await
            .ok()
            .flatten();
        if let (Some(profile), Some(fetched_at)) = (&stored, fetched_at) {
            if Utc::now() - fetched_at < PROFILE_MAX_AGE {
                return Ok(profile.clone());
            }
        }

        match self.fetch_profile(aci, profile_key).await {
            Ok(profile) => Ok(profile),
            Err(error) => match stored {
                Some(profile) => {
                    warn!(%error, "failed to refresh profile, using the stored one");
                    Ok(profile)
                }
                None => Err(error),
            },
        }
    }

    /// Fetches the profile of `aci` from the server even when a current one is stored, and
    /// stores it.
    pub async fn refresh_profile(
        &mut self,
        aci: impl Into<Aci>,
        profile_key: ProfileKey,
    ) -> Result<Profile, Error<S::Error>> {
        self.fetch_profile(aci.into(), profile_key).await
    }

    async fn fetch_profile(
        &mut self,
        aci: Aci,
        profile_key: ProfileKey,
    ) -> Result<Profile, Error<S::Error>> {
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(profile_key),
        );

        let profile = account_manager.retrieve_profile(aci).await?;

        let _ = self
            .store
            .save_profile(aci.into(), profile_key, profile.clone(), Utc::now())
            .await;
        Ok(profile)
    }

    /// Updates the user's profile information.
    pub async fn update_profile(
        &mut self,
        name: libsignal_service::profile_name::ProfileName<String>,
        about: Option<String>,
        emoji: Option<String>,
    ) -> Result<(), Error<S::Error>> {
        let aci = self.state.data.service_ids.aci();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );

        account_manager
            .upload_versioned_profile_without_avatar::<_, String>(
                aci,
                name,
                about,
                emoji,
                true, // retain_avatar
                &mut rand::rng(),
            )
            .await?;

        // Retrieve and save locally so we have the updated version
        let profile = account_manager.retrieve_profile(aci).await?;
        let _ = self
            .store
            .save_profile(aci.into(), self.state.profile_key(), profile, Utc::now())
            .await;

        Ok(())
    }

    pub async fn retrieve_group_avatar(
        &mut self,
        context: GroupContextV2,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        let master_key_bytes = context
            .master_key()
            .try_into()
            .expect("Master key bytes to be of size 32.");

        // The avatar path changes with the avatar, so a copy cached from another path is outdated.
        let stored_group = self.store.group(master_key_bytes).await.ok().flatten();
        if let Some(group) = stored_group.filter(|group| group.revision >= context.revision()) {
            if group.avatar.is_empty() {
                return Ok(None);
            }
            if let Some(avatar) = self
                .store
                .group_avatar(master_key_bytes, &group.avatar)
                .await
                .ok()
                .flatten()
            {
                return Ok(Some(avatar));
            }
        }

        let mut gm = Box::pin(self.groups_manager()).await?;
        let Some(group) = upsert_group(
            &self.store,
            &self.state.jobs_wake,
            &mut gm,
            context.master_key(),
            &context.revision(),
        )
        .await?
        else {
            return Ok(None);
        };

        // Empty path means no avatar was set.
        if group.avatar.is_empty() {
            return Ok(None);
        }

        let avatar = gm
            .retrieve_avatar(
                &group.avatar,
                GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key_bytes)),
            )
            .await?;
        if let Some(avatar) = &avatar {
            let _ = self
                .store
                .save_group_avatar(master_key_bytes, &group.avatar, avatar)
                .await;
        }
        Ok(avatar)
    }

    pub async fn retrieve_profile_avatar_by_uuid(
        &mut self,
        uuid: Uuid,
        profile_key: ProfileKey,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        let profile = self.retrieve_profile_by_uuid(uuid, profile_key).await?;

        let Some(path) = profile.avatar.as_ref() else {
            return Ok(None);
        };

        if let Some(avatar) = self
            .store
            .profile_avatar(uuid, profile_key, path)
            .await
            .ok()
            .flatten()
        {
            return Ok(Some(avatar));
        }

        let mut websocket = self.unidentified_websocket().await?;

        let mut avatar_stream = websocket.retrieve_profile_avatar(path).await?;
        // 10MB is what Signal Android allocates
        let mut contents = Vec::with_capacity(10 * 1024 * 1024);
        let len = avatar_stream.read_to_end(&mut contents).await?;
        contents.truncate(len);

        let cipher = ProfileCipher::new(profile_key);

        let avatar = cipher.decrypt_avatar(&contents)?;
        let _ = self
            .store
            .save_profile_avatar(uuid, profile_key, path, &avatar)
            .await;
        Ok(Some(avatar))
    }

    async fn groups_manager(
        &self,
    ) -> Result<GroupsManager<GroupCredentialsCache>, Error<S::Error>> {
        let service_configuration = self.state.service_configuration();
        let server_public_params = service_configuration.zkgroup_server_public_params;

        let groups_credentials_cache = self.state.group_credentials.cache();
        let groups_manager = GroupsManager::new(
            self.state.data.service_ids.clone(),
            self.identified_push_service(),
            self.unidentified_websocket().await?,
            groups_credentials_cache,
            server_public_params,
        );

        Ok(groups_manager)
    }

    /// For editing records without decoding them. `None` until the primary device has sent the
    /// account entropy pool.
    pub async fn storage_access(
        &self,
    ) -> Result<
        Option<(
            libsignal_service::push_service::PushService,
            libsignal_service::master_key::StorageServiceKey,
        )>,
        Error<S::Error>,
    > {
        use libsignal_service::master_key::{MasterKey, StorageServiceKey};
        let Some(pool) = self.account_entropy_pool().await? else {
            return Ok(None);
        };
        let master_key =
            MasterKey::from_slice(&pool.derive_svr_key()).expect("master keys have 32 bytes");
        Ok(Some((
            self.identified_push_service(),
            StorageServiceKey::from_master_key(&master_key),
        )))
    }

    /// `None` until the primary device has sent the account entropy pool.
    pub async fn storage_service(
        &self,
    ) -> Result<Option<libsignal_service::StorageService>, Error<S::Error>> {
        let Some(pool) = self.account_entropy_pool().await? else {
            return Ok(None);
        };
        use libsignal_service::master_key::{MasterKey, StorageServiceKey};
        // The SVR key is the account's master key.
        let master_key =
            MasterKey::from_slice(&pool.derive_svr_key()).expect("master keys have 32 bytes");
        let key = StorageServiceKey::from_master_key(&master_key);
        let service =
            libsignal_service::StorageService::new(self.identified_push_service(), key).await?;
        Ok(Some(service))
    }

    /// Syncs the account settings, contacts and groups from the storage service.
    ///
    /// Also runs after linking, and whenever another device reports a storage service change.
    pub async fn sync_from_storage_service(&self) -> Result<(), Error<S::Error>> {
        self.sync_storage().await.map(drop)
    }

    /// See [`sync_from_storage_service`].
    pub(super) async fn sync_storage(&self) -> Result<Option<u64>, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        sync_from_storage_service(
            &mut self.store.clone(),
            self.identified_push_service(),
            &mut groups_manager,
            &self.state.settings,
        )
        .await
    }

    /// Uses Signal's SGX contact discovery service to resolve a phone number to its matching account identity
    #[cfg(feature = "cdsi")]
    pub async fn discover_contacts_by_phone_number<P: TryIntoE164>(
        &mut self,
        phone_numbers: impl IntoIterator<Item = P>,
    ) -> Result<Vec<(PhoneNumber, Option<ServiceId>)>, Error<S::Error>> {
        use libsignal_service::websocket::directory::LookupRequest;

        let mut ws = self.identified_websocket(false).await?;

        let lookup_request = LookupRequest {
            new_e164s: phone_numbers
                .into_iter()
                .filter_map(|p| p.try_into_e164().ok())
                .collect(),
            ..Default::default()
        };

        Ok(ws
            .discover_contacts(lookup_request)
            .await?
            .into_iter()
            .map(|(e164, service_id)| {
                use libsignal_service::utils::phonenumber_from_signal;
                (phonenumber_from_signal(&e164), service_id)
            })
            .collect())
    }

    /// Resolves a username (which has a text part and an additional random number) to its account identity
    /// for sending messages.
    pub async fn lookup_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Aci>, Error<S::Error>> {
        let username = Username::new(username)?;
        let mut ws = self.unidentified_websocket().await?;
        let resolved_username = ws.look_up_username(&username).await?;
        Ok(resolved_username)
    }

    /// Sends a messages to the provided [ServiceId].
    /// The timestamp should be set to now and is used by Signal mobile apps
    /// to order messages later, and apply reactions.
    ///
    /// This method will automatically update the [DataMessage::expire_timer] if it is set to
    /// [None] such that the chat will keep the current expire timer. If the expire timer is set,
    /// it will be used as is, and the expire timer version will be incremented. It will also
    /// potentially attach link previews. The actually sent message is returned.
    pub async fn send_message(
        &mut self,
        recipient: impl Into<ServiceId>,
        message: impl Into<ContentBody>,
        timestamp: u64,
    ) -> Result<Content, Error<S::Error>> {
        let recipient = recipient.into();

        // Someone who wrote to our PNI knows only our number: the signature ties our ACI to it,
        // so that our answer joins their chat with our number (Signal-Desktop
        // `shareMyPhoneNumber`).
        let include_pni_signature = self
            .state
            .pni_signature_to
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&recipient);
        let thread = Thread::Contact(recipient);
        let mut content_body: ContentBody = message.into();
        // As Signal-Desktop: a queued typing indicator means nothing by the time it arrives.
        let online_only = matches!(content_body, ContentBody::TypingMessage(_));

        self.restore_thread_timer(&thread, &mut content_body).await;
        self.fetch_link_previews(&mut content_body).await;

        let sender_certificate = self.sender_certificate().await?;
        let unidentified_access = self
            .unidentified_access(&recipient, &sender_certificate)
            .await?
            .or_else(|| story_access(&content_body, &sender_certificate));

        // we need to put our profile key in DataMessage
        if let ContentBody::DataMessage(message) = &mut content_body {
            message
                .profile_key
                .get_or_insert(self.state.profile_key().get_bytes().to_vec());
            message.required_protocol_version = Some(0);
        }

        let full_body = self
            .attach_long_text(&mut self.new_message_sender().await?, &mut content_body)
            .await?;
        ensure_data_message_timestamp(&mut content_body, timestamp);

        let lock = self.state.session_lock.clone();
        let step = lock.step().await;
        let mut sent = self
            .new_message_sender()
            .await?
            .send_message(
                &recipient,
                unidentified_access.as_ref(),
                content_body.clone(),
                timestamp,
                include_pni_signature,
                online_only,
            )
            .await;
        if sent.as_ref().is_err_and(websocket_closed) {
            warn!("websocket closed while sending; retrying on a new connection");
            sent = self
                .new_message_sender()
                .await?
                .send_message(
                    &recipient,
                    unidentified_access.as_ref(),
                    content_body.clone(),
                    timestamp,
                    include_pni_signature,
                    online_only,
                )
                .await;
        }
        drop(step);
        sent?;

        // save the message
        if let (Some(body), Some(data_message)) = (full_body, data_message_mut(&mut content_body)) {
            data_message.body = Some(body);
        }

        let content = Content {
            metadata: Metadata {
                sender: self.state.data.service_ids.aci().into(),
                sender_device: self.state.device_id(),
                destination: recipient,
                server_guid: None,
                client_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                // Note: Currently no way to get the timestamp the server received the message; just use our timestamp as a fallback.
                server_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: content_body,
        };

        save_message(
            &mut self.store,
            &self.state.jobs_wake,
            content.clone(),
            Some(thread),
        )
        .await?;

        Ok(content)
    }

    /// Fetches a preview (title, description, image) for the first link in `body`, and
    /// uploads its image as an attachment, ready to be set as the `preview` of the
    /// `DataMessage` sending `body`.
    ///
    /// Returns `None` if `body` has no link to preview.
    ///
    /// This fetches the linked page, which reveals the user's IP address to its server.
    pub async fn link_preview(
        &self,
        body: &str,
    ) -> Result<Option<libsignal_service::proto::Preview>, Error<S::Error>> {
        let client = match self.state.link_preview_client.get() {
            Some(client) => client,
            None => {
                let client = previews::client_builder()
                    .build()
                    .map_err(previews::Error::from)?;
                self.state.link_preview_client.get_or_init(|| client)
            }
        };
        let Some(content) = previews::generate_preview_from_message(body, client).await? else {
            return Ok(None);
        };

        // the preview is still useful without its image
        let image = match previews::build_preview_image(&content) {
            Some((spec, bytes)) => match self.upload_attachment(spec, bytes).await {
                Ok(Ok(pointer)) => Some(pointer),
                Ok(Err(error)) => {
                    warn!(%error, "failed to upload link preview image");
                    None
                }
                Err(error) => {
                    warn!(%error, "failed to upload link preview image");
                    None
                }
            },
            None => None,
        };

        Ok(Some(libsignal_service::proto::Preview {
            url: content.url,
            title: content.title,
            image,
            description: content.description,
            date: content.date,
        }))
    }

    /// Sets a preview of the first link of a data message that has no preview yet.
    async fn fetch_link_previews(&self, content_body: &mut ContentBody) {
        if !self.settings().link_previews {
            return;
        }
        let ContentBody::DataMessage(message) = content_body else {
            return;
        };
        if !message.preview.is_empty() {
            return;
        }
        let Some(body) = message.body.as_deref() else {
            return;
        };
        match self.link_preview(body).await {
            Ok(preview) => message.preview.extend(preview),
            Err(error) => warn!(%error, "failed to build link preview, sending without"),
        }
    }

    /// Uploads one attachment prior to linking them in a message.
    pub async fn upload_attachment(
        &self,
        spec: AttachmentSpec,
        contents: Vec<u8>,
    ) -> Result<Result<AttachmentPointer, AttachmentUploadError>, Error<S::Error>> {
        Ok(self
            .new_message_sender()
            .await?
            .upload_attachment(spec, contents, &mut rng())
            .await)
    }

    /// Uploads attachments prior to linking them in a message.
    pub async fn upload_attachments(
        &self,
        attachments: Vec<(AttachmentSpec, Vec<u8>)>,
    ) -> Result<Vec<Result<AttachmentPointer, AttachmentUploadError>>, Error<S::Error>> {
        if attachments.is_empty() {
            return Ok(Vec::new());
        }
        let sender = self.new_message_sender().await?;
        let upload = future::join_all(attachments.into_iter().map(move |(spec, contents)| {
            let mut sender = sender.clone();
            async move { sender.upload_attachment(spec, contents, &mut rng()).await }
        }));
        Ok(upload.await)
    }

    /// Members without a known profile key are invited. Returns the master key and the
    /// timestamp of the message telling the members.
    pub async fn create_group(
        &mut self,
        title: &str,
        members: &[Aci],
    ) -> Result<([u8; 32], u64), Error<S::Error>> {
        use libsignal_service::groups_v2::{
            AccessControl, AccessRequired, GroupMemberCandidate, GroupOperations,
        };
        use libsignal_service::zkgroup::groups::{GroupMasterKey, GroupSecretParams};

        let master_key: [u8; 32] = rand::random();
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(master_key),
        ));
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let server_public_params = groups_manager.server_public_params().clone();
        let own = self.state.data.service_ids.aci();
        let own_credential = self
            .profile_key_credential(own, self.state.profile_key(), &server_public_params)
            .await?;
        let mut candidates = Vec::new();
        for member in members.iter().filter(|m| **m != own) {
            let credential = match self.store.profile_key(&(*member).into()).await? {
                Some(key) => self
                    .profile_key_credential(*member, key, &server_public_params)
                    .await
                    .inspect_err(|error| warn!(%error, "no profile key credential; inviting"))
                    .ok(),
                None => None,
            };
            candidates.push(GroupMemberCandidate {
                service_id: (*member).into(),
                credential,
            });
        }
        // Signal's defaults for new groups.
        let access = AccessControl {
            attributes: AccessRequired::Member,
            members: AccessRequired::Member,
            add_from_invite_link: AccessRequired::Unsatisfiable,
            member_label: AccessRequired::Member,
        };
        let group = operations
            .encrypt_group_with_credentials(
                title,
                None,
                None,
                Some(&access),
                &own_credential,
                &candidates,
                &server_public_params,
                String::new(),
                &mut rng(),
            )
            .map_err(|e| Error::ServiceError(e.into()))?;
        groups_manager
            .create_group(&mut rng(), &master_key, group)
            .await?;
        upsert_group(
            &self.store,
            &self.state.jobs_wake,
            &mut groups_manager,
            &master_key,
            &0,
        )
        .await?;
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        };
        let recipients: Vec<ServiceId> = members
            .iter()
            .copied()
            .filter(|m| *m != own)
            .map(ServiceId::Aci)
            .collect();
        let timestamp = Self::now();
        self.send_to_members(&master_key, &recipients, message, timestamp)
            .await?;
        Ok((master_key, timestamp))
    }

    /// Returns the timestamp of the message telling the members. Retried on a 409 conflict,
    /// as Signal's apps do.
    pub async fn change_group(
        &mut self,
        master_key: &[u8; 32],
        change: GroupEdit,
    ) -> Result<u64, Error<S::Error>> {
        use libsignal_service::groups_v2::GroupOperations;
        use libsignal_service::zkgroup::groups::{GroupMasterKey, GroupSecretParams};
        const ATTEMPTS: usize = 3;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(*master_key),
        ));
        let own = self.state.data.service_ids.aci();
        let pni = self.state.data.service_ids.pni();
        let leaving = matches!(change, GroupEdit::Leave | GroupEdit::DeclineInvitation);
        // Uploaded once, whatever the attempts below.
        let avatar_key = match &change {
            GroupEdit::Avatar(avatar) if avatar.is_empty() => Some(String::new()),
            GroupEdit::Avatar(avatar) => Some(
                groups_manager
                    .upload_avatar(&mut rng(), master_key, avatar)
                    .await?,
            ),
            _ => None,
        };
        let mut attempt = 0;
        let (group, revision, mut told, signed) = loop {
            attempt += 1;
            // The change must build on the latest revision.
            let Some(group) = upsert_group(
                &self.store,
                &self.state.jobs_wake,
                &mut groups_manager,
                master_key,
                &u32::MAX,
            )
            .await?
            else {
                return Err(Error::UnknownGroup);
            };
            let (actions, told) = self
                .group_change_actions(
                    &groups_manager,
                    &operations,
                    &group,
                    change.clone(),
                    avatar_key.clone(),
                )
                .await?;
            let revision = actions.version;
            match groups_manager
                .modify_group(&mut rng(), master_key, actions)
                .await
            {
                Ok(signed) => break (group, revision, told, signed),
                Err(error) if is_conflict(&error) && attempt < ATTEMPTS => {
                    debug!(
                        attempt,
                        "the group changed meanwhile; building the change again"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        };
        // After leaving, the server no longer shows us the group: update our copy here.
        if leaving {
            let mut left = group;
            left.members.retain(|m| m.aci != own);
            left.pending_members
                .retain(|m| m.uuid != Uuid::from(own) && m.uuid != Uuid::from(pni));
            left.revision = revision;
            self.store.save_group(*master_key, left).await?;
        } else {
            upsert_group(
                &self.store,
                &self.state.jobs_wake,
                &mut groups_manager,
                master_key,
                &revision,
            )
            .await?;
        }
        if let (GroupEdit::Avatar(avatar), Some(path)) = (&change, &avatar_key) {
            if !path.is_empty() {
                self.store
                    .save_group_avatar(*master_key, path, avatar)
                    .await?;
            }
        }
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(revision),
                group_change: Some(libsignal_service::prelude::ProtobufMessage::encode_to_vec(
                    &signed,
                )),
            }),
            ..Default::default()
        };
        told.retain(|member| *member != ServiceId::Aci(own));
        told.sort();
        told.dedup();
        let timestamp = Self::now();
        self.send_to_members(master_key, &told, message, timestamp)
            .await?;
        Ok(timestamp)
    }

    /// The actions, and who is told: members and invitees before the change, plus those added.
    async fn group_change_actions(
        &self,
        groups_manager: &GroupsManager<GroupCredentialsCache>,
        operations: &libsignal_service::groups_v2::GroupOperations,
        group: &Group,
        change: GroupEdit,
        avatar_key: Option<String>,
    ) -> Result<
        (
            libsignal_service::proto::group_change::Actions,
            Vec<ServiceId>,
        ),
        Error<S::Error>,
    > {
        use libsignal_service::groups_v2::{GroupInviteLink, Role};
        use libsignal_service::proto::group_change::Actions;
        let decoding =
            |e| Error::ServiceError(libsignal_service::push_service::ServiceError::from(e));
        let own = self.state.data.service_ids.aci();
        let pni = self.state.data.service_ids.pni();
        let invited_as = invited_as(group, own, pni);
        let mut actions = Actions {
            version: group.revision + 1,
            ..Default::default()
        };
        let mut told = told_of_changes(group, own, pni);
        match change {
            GroupEdit::Title(title) => {
                actions.modify_title =
                    Some(operations.build_modify_title_action(&title, &mut rng()));
            }
            GroupEdit::Description(description) => {
                actions.modify_description =
                    Some(operations.build_modify_description_action(&description, &mut rng()));
            }
            GroupEdit::Avatar(_) => {
                actions.modify_avatar =
                    Some(operations.build_modify_avatar_action(avatar_key.unwrap_or_default()));
            }
            GroupEdit::Timer(seconds) => {
                actions.modify_disappearing_message_timer = Some(
                    operations.build_modify_disappearing_messages_timer_action(seconds, &mut rng()),
                );
            }
            GroupEdit::AddMembers(members) => {
                let server_public_params = groups_manager.server_public_params().clone();
                for member in members {
                    // Only an ACI with a profile key we have can be added outright.
                    let credential = match member {
                        ServiceId::Aci(aci) => match self.store.profile_key(&member).await? {
                            Some(key) => self
                                .profile_key_credential(aci, key, &server_public_params)
                                .await
                                .ok(),
                            None => None,
                        },
                        ServiceId::Pni(_) => None,
                    };
                    match credential {
                        Some(credential) => actions.add_members.push(
                            operations.build_add_member_action_with_credential(
                                &credential,
                                Role::Default,
                                &server_public_params,
                            ),
                        ),
                        None => actions.add_members_pending_profile_key.push(
                            operations
                                .build_add_pending_member_action(member, own, Role::Default)
                                .map_err(decoding)?,
                        ),
                    }
                    told.push(member);
                }
            }
            GroupEdit::RemoveMember(member) => {
                actions.delete_members.push(
                    operations
                        .build_remove_member_action(member)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::SetAdmin(member, admin) => {
                let role = if admin {
                    Role::Administrator
                } else {
                    Role::Default
                };
                actions.modify_member_roles.push(
                    operations
                        .build_modify_member_role_action(member, role)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::Leave => {
                actions.delete_members.push(
                    operations
                        .build_remove_member_action(own)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::AcceptInvitation => {
                use libsignal_service::proto::group_change::actions::{
                    PromoteMemberPendingPniAciProfileKeyAction,
                    PromoteMemberPendingProfileKeyAction,
                };
                let invited_as = invited_as.ok_or(Error::NotInvited)?;
                // The server takes who we are and our profile key from the presentation.
                let server_public_params = groups_manager.server_public_params().clone();
                let credential = self
                    .profile_key_credential(own, self.state.profile_key(), &server_public_params)
                    .await?;
                let presentation =
                    operations.create_member_presentation(&server_public_params, &credential);
                match invited_as {
                    ServiceId::Aci(_) => actions.promote_members_pending_profile_key.push(
                        PromoteMemberPendingProfileKeyAction {
                            presentation,
                            ..Default::default()
                        },
                    ),
                    // Invited by phone number: joining tells them our ACI too.
                    ServiceId::Pni(_) => actions.promote_members_pending_pni_aci_profile_key.push(
                        PromoteMemberPendingPniAciProfileKeyAction {
                            presentation,
                            ..Default::default()
                        },
                    ),
                }
            }
            GroupEdit::DeclineInvitation => {
                let invited_as = invited_as.ok_or(Error::NotInvited)?;
                actions.delete_members_pending_profile_key.push(
                    operations
                        .build_remove_pending_member_action(invited_as)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::InviteLinkAccess(access) => {
                actions.modify_add_from_invite_link_access =
                    Some(operations.build_modify_invite_link_access_action(access));
                if access != AccessRequired::Unsatisfiable && group.invite_link_password.is_empty()
                {
                    actions.modify_invite_link_password =
                        Some(operations.build_modify_invite_link_password_action(
                            GroupInviteLink::new_password(&mut rng()),
                        ));
                }
            }
            GroupEdit::ResetInviteLink => {
                actions.modify_invite_link_password =
                    Some(operations.build_modify_invite_link_password_action(
                        GroupInviteLink::new_password(&mut rng()),
                    ));
            }
            GroupEdit::ApproveRequest(aci) => {
                actions.promote_members_pending_admin_approval.push(
                    operations
                        .build_promote_requesting_member_action(aci, Role::Default)
                        .map_err(decoding)?,
                );
                told.push(ServiceId::Aci(aci));
            }
            GroupEdit::DenyRequest(aci) => {
                actions.delete_members_pending_admin_approval.push(
                    operations
                        .build_remove_requesting_member_action(aci)
                        .map_err(decoding)?,
                );
            }
        }
        Ok((actions, told))
    }

    /// What a group shows to whoever has its invite link, and whether we asked to join
    /// already.
    pub async fn group_join_info(
        &mut self,
        link: &GroupInviteLink,
    ) -> Result<GroupJoinInfo, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        Ok(groups_manager.group_join_info(&mut rng(), link).await?)
    }

    /// Joins a group through its invite link, or asks to where administrators approve
    /// members. Retried on a 409 conflict, as Signal's apps do.
    pub async fn join_group(
        &mut self,
        link: &GroupInviteLink,
    ) -> Result<GroupJoin, Error<S::Error>> {
        use libsignal_service::groups_v2::GroupOperations;
        use libsignal_service::proto::group_change::Actions;
        const ATTEMPTS: usize = 3;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let server_public_params = groups_manager.server_public_params().clone();
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(link.master_key),
        ));
        let own = self.state.data.service_ids.aci();
        let credential = self
            .profile_key_credential(own, self.state.profile_key(), &server_public_params)
            .await?;
        let mut attempt = 0;
        let (info, change) = loop {
            attempt += 1;
            let info = groups_manager.group_join_info(&mut rng(), link).await?;
            if info.pending_admin_approval {
                break (info, None);
            }
            let mut actions = Actions {
                version: info.version + 1,
                ..Default::default()
            };
            let member = match info.add_from_invite_link {
                AccessRequired::Any => {
                    actions.add_members.push(
                        operations
                            .build_join_from_invite_link_action(&credential, &server_public_params),
                    );
                    true
                }
                AccessRequired::Administrator => {
                    actions.add_members_pending_admin_approval.push(
                        operations.build_request_to_join_action(&credential, &server_public_params),
                    );
                    false
                }
                _ => return Err(Error::InviteLinkClosed),
            };
            let revision = actions.version;
            match groups_manager
                .modify_group_from_invite_link(&mut rng(), link, actions)
                .await
            {
                Ok(signed) => break (info, Some((signed, revision, member))),
                Err(error) if is_conflict(&error) && attempt < ATTEMPTS => {
                    debug!(attempt, "the group changed meanwhile; joining again");
                }
                Err(error) => return Err(error.into()),
            }
        };
        let Some((signed, revision, true)) = change else {
            // Not a member: the server shows us nothing more until we are let in. The members of
            // a group we were in stay as we have them, to tell them we asked.
            let known = self.store.group(link.master_key).await?;
            let (members, pending_members) = known
                .map(|known| (known.members, known.pending_members))
                .unwrap_or_default();
            let group = Group {
                title: info.title,
                avatar: info.avatar.clone(),
                disappearing_messages_timer: None,
                access_control: Some(crate::model::groups::AccessControl {
                    attributes: AccessRequired::Member,
                    members: AccessRequired::Member,
                    add_from_invite_link: info.add_from_invite_link,
                    member_label: AccessRequired::Member,
                }),
                revision: info.version,
                members,
                pending_members,
                requesting_members: vec![crate::model::groups::RequestingMember {
                    aci: own,
                    profile_key: self.state.profile_key(),
                    timestamp: Self::now(),
                }],
                invite_link_password: link.password.clone(),
                description: info.description_text,
                announcements_only: false,
                terminated: false,
            };
            let mut group = group;
            let avatar = if info.avatar.is_empty() {
                None
            } else {
                match groups_manager
                    .retrieve_avatar(&info.avatar, operations.group_secret_params)
                    .await
                {
                    Ok(Some(avatar)) => Some(avatar),
                    // Not cached: leave the path out, so the next fetch of the group gets it.
                    Ok(None) => {
                        group.avatar = String::new();
                        None
                    }
                    Err(error) => {
                        warn!(%error, "failed to fetch the group's avatar");
                        group.avatar = String::new();
                        None
                    }
                }
            };
            let told = told_of_changes(&group, own, self.state.data.service_ids.pni());
            self.store.save_group(link.master_key, group).await?;
            // After the group: its picture refers to it.
            if let Some(avatar) = avatar {
                self.store
                    .save_group_avatar(link.master_key, &info.avatar, &avatar)
                    .await?;
            }
            if let Some((signed, revision, _)) = change {
                self.tell_of_change(&link.master_key, &told, revision, &signed)
                    .await?;
            }
            return Ok(GroupJoin::Requested);
        };
        let Some(group) = upsert_group(
            &self.store,
            &self.state.jobs_wake,
            &mut groups_manager,
            &link.master_key,
            &u32::MAX,
        )
        .await?
        else {
            return Err(Error::UnknownGroup);
        };
        let told: Vec<ServiceId> = group
            .members
            .iter()
            .map(|m| ServiceId::Aci(m.aci))
            .filter(|m| *m != ServiceId::Aci(own))
            .collect();
        let timestamp = self
            .tell_of_change(&link.master_key, &told, revision, &signed)
            .await?;
        Ok(GroupJoin::Joined { timestamp })
    }

    /// Sends a signed change of a group to `told`; returns the message's timestamp.
    async fn tell_of_change(
        &mut self,
        master_key: &[u8; 32],
        told: &[ServiceId],
        revision: u32,
        signed: &libsignal_service::proto::GroupChange,
    ) -> Result<u64, Error<S::Error>> {
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(revision),
                group_change: Some(libsignal_service::prelude::ProtobufMessage::encode_to_vec(
                    signed,
                )),
            }),
            ..Default::default()
        };
        let timestamp = Self::now();
        self.send_to_members(master_key, told, message, timestamp)
            .await?;
        Ok(timestamp)
    }

    /// Withdraws the request made with [`Self::join_group`].
    pub async fn cancel_join_request(
        &mut self,
        master_key: &[u8; 32],
    ) -> Result<(), Error<S::Error>> {
        use libsignal_service::groups_v2::GroupOperations;
        use libsignal_service::proto::group_change::Actions;

        let Some(group) = self.store.group(*master_key).await? else {
            return Err(Error::UnknownGroup);
        };
        let link = GroupInviteLink {
            master_key: *master_key,
            password: group.invite_link_password,
        };
        let own = self.state.data.service_ids.aci();
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let info = groups_manager.group_join_info(&mut rng(), &link).await?;
        let mut cancelled = None;
        if info.pending_admin_approval {
            let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
                GroupMasterKey::new(*master_key),
            ));
            let mut actions = Actions {
                version: info.version + 1,
                ..Default::default()
            };
            actions.delete_members_pending_admin_approval.push(
                operations
                    .build_remove_requesting_member_action(own)
                    .map_err(|e| Error::ServiceError(e.into()))?,
            );
            let revision = actions.version;
            let signed = groups_manager
                .modify_group_from_invite_link(&mut rng(), &link, actions)
                .await?;
            cancelled = Some((signed, revision));
        }
        // Read again: receiving may have replaced the group meanwhile.
        let Some(mut group) = self.store.group(*master_key).await? else {
            return Err(Error::UnknownGroup);
        };
        group.requesting_members.retain(|m| m.aci != own);
        let told = told_of_changes(&group, own, self.state.data.service_ids.pni());
        self.store.save_group(*master_key, group).await?;
        if let Some((signed, revision)) = cancelled {
            self.tell_of_change(master_key, &told, revision, &signed)
                .await?;
        }
        Ok(())
    }

    /// Fetches the group from the server whatever revision is stored, and stores it; an
    /// error (403) if we are not in it.
    pub async fn fetch_group(&mut self, master_key: &[u8; 32]) -> Result<Group, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        fetch_group(&self.store, &mut groups_manager, *master_key).await?;
        self.store
            .group(*master_key)
            .await?
            .ok_or(Error::UnknownGroup)
    }

    /// Brings the stored group up to date from the server's log of its changes, as Signal's
    /// apps do when its chat opens: what changed since the stored revision, if anything (a
    /// request to join, say, which nobody tells the admins of). Returns those changes, oldest
    /// first; fetches the group whole if none is stored or the log can't be read.
    pub async fn update_group(
        &mut self,
        master_key: &[u8; 32],
    ) -> Result<Vec<MissedGroupChange>, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        update_group(&self.store, &mut groups_manager, master_key, u32::MAX, None).await
    }

    /// [`Self::send_message_to_group`]'s sends with our sender key, as Signal's apps send to a
    /// group: the key to whichever of the members' devices lack it, then the message, encrypted
    /// once, in one request. None if it can't go so (a member without an access key, fewer than
    /// two members, a refusal): then it goes to each member in turn.
    ///
    /// The key is made anew when someone it was shared with is no longer a member, and after
    /// [`SENDER_KEY_MAX_AGE`].
    pub(super) async fn send_with_sender_key(
        &mut self,
        sender: &mut MessageSender<S::AciStore>,
        master_key: [u8; 32],
        group_id: Option<&[u8]>,
        recipients: &[(ServiceId, Option<UnidentifiedAccess>, bool)],
        content_body: &ContentBody,
        timestamp: u64,
    ) -> Option<Vec<SendMessageResult>> {
        const ATTEMPTS: usize = 3;

        let recipients: Vec<(ServiceId, UnidentifiedAccess)> = recipients
            .iter()
            .map(|(recipient, access, _)| Some((*recipient, access.clone()?)))
            .collect::<Option<_>>()?;
        if recipients.len() < 2 {
            return None;
        }
        let members: std::collections::HashSet<ServiceId> =
            recipients.iter().map(|(recipient, _)| *recipient).collect();
        let now = Self::now();
        let key = match self.current_sender_key(master_key, &members, now).await {
            Ok(key) => key,
            Err(error) => {
                warn!(%error, "no sender key for the group; to each member instead");
                return None;
            }
        };
        let distribution_id = key.distribution_id;
        let distribution = match sender
            .sender_key_distribution_message(distribution_id)
            .await
        {
            Ok(distribution) => distribution,
            Err(error) => {
                warn!(%error, "no sender key distribution; to each member instead");
                return None;
            }
        };
        for _ in 0..ATTEMPTS {
            let shared = self.store.sender_key_shared(distribution_id).await.ok()?;
            for (recipient, access) in &recipients {
                let has_it = |devices: &[(DeviceId, u32)]| {
                    devices.iter().all(|(device, registration_id)| {
                        shared.contains(&SharedDevice {
                            service_id: *recipient,
                            device_id: (*device).into(),
                            registration_id: *registration_id,
                        })
                    })
                };
                let devices = sender.sender_key_devices(*recipient).await.ok()?;
                if has_it(&devices) {
                    continue;
                }
                match sender
                    .send_sender_key_distribution(
                        *recipient,
                        Some(access),
                        &distribution,
                        now,
                        content_body.urgent(),
                    )
                    .await
                {
                    Ok(_) => {}
                    // Not registered: the send says so too.
                    Err(MessageSenderError::NotFound { .. }) => continue,
                    Err(error) => {
                        warn!(%error, "failed to send our sender key; to each member instead");
                        return None;
                    }
                }
                // Its devices as the send left them: it mends what the server says changed.
                let devices: Vec<SharedDevice> = sender
                    .sender_key_devices(*recipient)
                    .await
                    .ok()?
                    .into_iter()
                    .map(|(device, registration_id)| SharedDevice {
                        service_id: *recipient,
                        device_id: device.into(),
                        registration_id,
                    })
                    .collect();
                self.store
                    .share_sender_key(distribution_id, &devices)
                    .await
                    .ok()?;
            }
            match sender
                .send_with_sender_key(
                    distribution_id,
                    group_id,
                    &recipients,
                    content_body,
                    timestamp,
                    matches!(content_body, ContentBody::TypingMessage(_)),
                    content_body.urgent(),
                )
                .await
            {
                Ok(results) => return Some(results),
                Err(MessageSenderError::SenderKeyDevicesChanged) => {
                    debug!("a member's devices changed; sending again");
                }
                Err(error) => {
                    warn!(%error, "failed to send with our sender key; to each member instead");
                    return None;
                }
            }
        }
        None
    }

    /// Sends `story` to `recipients` as a story to the story list `list` (My Story, all zeros,
    /// or one of the account's own; its 16-byte id), as Signal's apps do: encrypted once with
    /// our sender key for the list and sealed for every device in one request
    /// (`PUT /v1/messages/multi_recipient?story=true`), without a group id; to each recipient
    /// on their own where that can't be done (fewer than two, or the sender key fails).
    ///
    /// The list's sender key is kept and renewed as a group's is: anew once someone it was
    /// shared with is no longer among `recipients`, so they can't read what follows. It is
    /// stored under the list's id padded to a group key's length with `STORY_LIST_KEY`, which
    /// no group's master key is.
    ///
    /// Our other devices aren't told: the caller sends them a sync naming the list. Returns a
    /// result per recipient, in their order.
    pub async fn send_story_to_list(
        &mut self,
        list: [u8; 16],
        recipients: &[ServiceId],
        story: StoryMessage,
        timestamp: u64,
    ) -> Result<Vec<SendMessageResult>, Error<S::Error>> {
        const STORY_LIST_KEY: &[u8; 16] = b"story list key\0\0";
        let content_body = ContentBody::StoryMessage(story);
        let sender_certificate = self.sender_certificate().await?;
        let mut sealed = Vec::new();
        for recipient in recipients {
            // A story needs no access key (the server checks none), but one of theirs does no
            // harm where it is known.
            let access = self
                .store
                .profile_key(recipient)
                .await?
                .map(|profile_key| UnidentifiedAccess {
                    key: profile_key.derive_access_key().to_vec(),
                    certificate: sender_certificate.clone(),
                })
                .or_else(|| story_access(&content_body, &sender_certificate));
            sealed.push((*recipient, access, false));
        }
        let mut key = [0; 32];
        key[..16].copy_from_slice(&list);
        key[16..].copy_from_slice(STORY_LIST_KEY);
        let mut sender = self.new_message_sender().await?;
        if let Some(results) = self
            .send_with_sender_key(&mut sender, key, None, &sealed, &content_body, timestamp)
            .await
        {
            info!(
                recipients = sealed.len(),
                "sent a story to a story list in one request, with its sender key"
            );
            return Ok(results);
        }
        info!(
            recipients = sealed.len(),
            "sending a story to a story list to each recipient"
        );
        Ok(sender
            .send_message_to_group(&sealed, content_body, timestamp, false)
            .await)
    }

    /// Makes the group's sender key anew: the next message to the group hands it to every
    /// member's devices again. For when one of them couldn't decrypt a message sent with it (a
    /// retry receipt without a ratchet key), lacking the key.
    pub async fn renew_sender_key(&self, master_key: &[u8; 32]) -> Result<(), Error<S::Error>> {
        let key = GroupSenderKey {
            distribution_id: random_uuid(),
            created_at: Self::now(),
        };
        self.store.save_group_sender_key(*master_key, key).await?;
        Ok(())
    }

    /// The group's sender key, made anew if there is none, if it is older than
    /// [`SENDER_KEY_MAX_AGE`], or if someone it was shared with is no longer among `members`.
    async fn current_sender_key(
        &mut self,
        master_key: [u8; 32],
        members: &std::collections::HashSet<ServiceId>,
        now: u64,
    ) -> Result<GroupSenderKey, S::Error> {
        if let Some(key) = self.store.group_sender_key(master_key).await? {
            let young = now.saturating_sub(key.created_at) < SENDER_KEY_MAX_AGE;
            let shared = self.store.sender_key_shared(key.distribution_id).await?;
            let gone = shared
                .iter()
                .any(|device| !members.contains(&device.service_id));
            if young && !gone {
                return Ok(key);
            }
            debug!(young, gone, "making the group's sender key anew");
        }
        let key = GroupSenderKey {
            distribution_id: random_uuid(),
            created_at: now,
        };
        self.store.save_group_sender_key(master_key, key).await?;
        Ok(key)
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_millis() as u64
    }

    async fn profile_key_credential(
        &self,
        aci: Aci,
        profile_key: ProfileKey,
        server_public_params: &libsignal_service::zkgroup::ServerPublicParams,
    ) -> Result<libsignal_service::zkgroup::profiles::ExpiringProfileKeyCredential, Error<S::Error>>
    {
        let mut websocket = self.identified_websocket(false).await?;
        Ok(websocket
            .retrieve_expiring_profile_key_credential(
                &mut rng(),
                aci,
                profile_key,
                server_public_params,
            )
            .await?)
    }

    /// For group changes, whose audience isn't the group as it is now. Failures are only
    /// logged: the change is already made.
    async fn send_to_members(
        &mut self,
        master_key: &[u8; 32],
        members: &[ServiceId],
        message: DataMessage,
        timestamp: u64,
    ) -> Result<(), Error<S::Error>> {
        let mut content_body: ContentBody = message.into();
        ensure_data_message_timestamp(&mut content_body, timestamp);
        let mut sender = self.new_message_sender().await?;
        let sender_certificate = self.sender_certificate().await?;
        let mut recipients = Vec::new();
        for member in members {
            let unidentified_access =
                self.store
                    .profile_key(member)
                    .await?
                    .map(|profile_key| UnidentifiedAccess {
                        key: profile_key.derive_access_key().to_vec(),
                        certificate: sender_certificate.clone(),
                    });
            recipients.push((*member, unidentified_access, false));
        }
        let results = sender
            .send_message_to_group(recipients, content_body.clone(), timestamp, false)
            .await;
        for result in results {
            match result {
                Ok(_) | Err(MessageSenderError::NotFound { .. }) => {}
                Err(error) => warn!(%error, "failed to tell a member of a group change"),
            }
        }
        let own = self.state.data.service_ids.aci();
        let at = chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap();
        let content = Content {
            metadata: Metadata {
                sender: own.into(),
                destination: own.into(),
                sender_device: self.state.device_id(),
                server_guid: None,
                client_timestamp: at,
                server_timestamp: at,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: content_body,
        };
        self.store
            .save_message(&Thread::Group(*master_key), content)
            .await?;
        Ok(())
    }

    /// Sends one message in a group (v2). The `master_key_bytes` is required to have 32 elements.
    ///
    /// This method will automatically update the [DataMessage::expire_timer] if it is set to
    /// [None] such that the chat will keep the current expire timer, as well as potentially attach
    /// link previews. The actually sent message is returned.
    pub async fn send_message_to_group(
        &mut self,
        master_key_bytes: &[u8],
        message: impl Into<ContentBody>,
        timestamp: u64,
    ) -> Result<Content, Error<S::Error>> {
        let mut content_body = message.into();
        let master_key_bytes = master_key_bytes
            .try_into()
            .expect("Master key bytes to be of size 32.");
        let thread = Thread::Group(master_key_bytes);

        self.restore_thread_timer(&thread, &mut content_body).await;
        self.fetch_link_previews(&mut content_body).await;
        ensure_data_message_timestamp(&mut content_body, timestamp);

        let full_body = self
            .attach_long_text(&mut self.new_message_sender().await?, &mut content_body)
            .await?;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let Some(group) = upsert_group(
            &self.store,
            &self.state.jobs_wake,
            &mut groups_manager,
            &master_key_bytes,
            &0,
        )
        .await?
        else {
            return Err(Error::UnknownGroup);
        };

        if let ContentBody::DataMessage(message) = &mut content_body {
            message.group_v2 = Some(GroupContextV2 {
                master_key: Some(master_key_bytes.to_vec()),
                revision: Some(group.revision),
                group_change: None,
            });
        }

        let sender_certificate = self.sender_certificate().await?;
        let mut recipients = Vec::new();
        for member in group
            .members
            .into_iter()
            .filter(|m| m.aci != self.state.data.service_ids.aci())
        {
            let unidentified_access = self
                .unidentified_access(&member.aci.into(), &sender_certificate)
                .await?
                .or_else(|| story_access(&content_body, &sender_certificate));
            let include_pni_signature = false;
            recipients.push((
                member.aci.into(),
                unidentified_access,
                include_pni_signature,
            ));
        }

        let online_only = matches!(content_body, ContentBody::TypingMessage(_));
        let mut sender = self.new_message_sender().await?;
        let group_id =
            GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key_bytes))
                .get_group_identifier();
        let lock = self.state.session_lock.clone();
        let step = lock.step().await;
        let mut results = match self
            .send_with_sender_key(
                &mut sender,
                master_key_bytes,
                Some(&group_id),
                &recipients,
                &content_body,
                timestamp,
            )
            .await
        {
            Some(results) => {
                sender
                    .sync_group_send(&content_body, timestamp, &results, false)
                    .await;
                results
            }
            None => {
                sender
                    .send_message_to_group(
                        recipients.clone(),
                        content_body.clone(),
                        timestamp,
                        online_only,
                    )
                    .await
            }
        };
        drop(step);

        let again: Vec<_> = recipients
            .iter()
            .zip(&results)
            .filter(|(_, result)| result.as_ref().is_err_and(websocket_closed))
            .map(|(recipient, _)| recipient.clone())
            .collect();
        if !again.is_empty() {
            warn!(
                recipients = again.len(),
                "websocket closed while sending to the group; retrying on a new connection"
            );
            let mut retried = self
                .new_message_sender()
                .await?
                .send_message_to_group(&again, content_body.clone(), timestamp, online_only)
                .await
                .into_iter();
            for result in results
                .iter_mut()
                .filter(|result| result.as_ref().is_err_and(websocket_closed))
            {
                *result = retried.next().expect("one result per retried recipient");
            }
        }

        // TODO: Handle the NotFound error in the future by removing all sessions to this UUID and marking it as unregistered, not sending any messages to this contact anymore.
        results
            .into_iter()
            .find(|res| match res {
                Ok(_) => false,
                // Ignore any NotFound errors, those mean that e.g. some contact in a group deleted his account.
                Err(MessageSenderError::NotFound { service_id }) => {
                    debug!(service_id = %service_id.service_id_string(), "recipient not found, skipping sent message result");
                    false
                }
                // return first error if any
                Err(_) => true,
            })
            .transpose()?;

        if let (Some(body), Some(data_message)) = (full_body, data_message_mut(&mut content_body)) {
            data_message.body = Some(body);
        }

        let content = Content {
            metadata: Metadata {
                sender: self.state.data.service_ids.aci().into(),
                destination: self.state.data.service_ids.aci().into(),
                sender_device: self.state.device_id(),
                server_guid: None,
                client_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                // Note: Currently no way to get the timestamp the server received the message; just use our timestamp as a fallback.
                server_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                needs_receipt: false, // TODO: this is just wrong
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: content_body,
        };

        save_message(
            &mut self.store,
            &self.state.jobs_wake,
            content.clone(),
            Some(thread),
        )
        .await?;

        Ok(content)
    }

    async fn attach_long_text(
        &self,
        sender: &mut MessageSender<S::AciStore>,
        content_body: &mut ContentBody,
    ) -> Result<Option<String>, Error<S::Error>> {
        let data_message = match content_body {
            ContentBody::DataMessage(m) => m,
            ContentBody::EditMessage(EditMessage {
                data_message: Some(m),
                ..
            }) => {
                // NB: An edit carries only its own long-text attachment
                strip_long_text_attachments(m);
                m
            }
            _ => return Ok(None),
        };

        let Some(body) = data_message.body.clone() else {
            return Ok(None);
        };

        if body.len() <= MAX_INLINE_BODY_SIZE_BYTES {
            return Ok(None);
        }

        let split = body.floor_char_boundary(MAX_INLINE_BODY_SIZE_BYTES);
        data_message.body = Some(body[..split].to_owned());

        let attachment = sender
            .upload_attachment(
                AttachmentSpec {
                    content_type: LONG_TEXT_CONTENT_TYPE.to_owned(),
                    length: body.len(),
                    file_name: None,
                    preview: None,
                    voice_note: None,
                    borderless: None,
                    width: None,
                    height: None,
                    caption: None,
                    blur_hash: None,
                },
                body.as_bytes().to_vec(),
                &mut rng(),
            )
            .await?;

        strip_long_text_attachments(data_message);
        data_message.attachments.insert(0, attachment);
        debug!("uploaded long body as long-text attachment");

        Ok(Some(body))
    }

    async fn restore_thread_timer(&mut self, thread: &Thread, content_body: &mut ContentBody) {
        let store_expire_timer = self.store.expire_timer(thread).await.unwrap_or_default();

        if let ContentBody::DataMessage(DataMessage {
            expire_timer: ref mut timer,
            expire_timer_version: ref mut version,
            ..
        }) = content_body
        {
            if timer.is_none() {
                *timer = store_expire_timer.and_then(|(t, _)| if t == 0 { None } else { Some(t) });
                *version = Some(store_expire_timer.map(|(_, v)| v).unwrap_or_default());
            } else {
                *version = Some(store_expire_timer.map(|(_, v)| v).unwrap_or_default() + 1);
            }
        }
    }

    /// Clears all sessions established with [recipient](ServiceId).
    pub async fn clear_sessions(&self, recipient: &ServiceId) -> Result<(), Error<S::Error>> {
        use libsignal_service::session_store::SessionStoreExt;
        self.store
            .aci_protocol_store()
            .delete_all_sessions(recipient)
            .await?;
        self.store
            .pni_protocol_store()
            .delete_all_sessions(recipient)
            .await?;
        Ok(())
    }

    /// Downloads and decrypts a single attachment.
    pub async fn get_attachment(
        &self,
        attachment_pointer: &AttachmentPointer,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let expected_digest = attachment_pointer
            .digest
            .as_ref()
            .ok_or_else(|| Error::UnexpectedAttachmentChecksum)?;

        let mut service = self.identified_push_service();
        let mut attachment_stream = service.get_attachment(attachment_pointer).await?;

        let plaintext_len = attachment_pointer.size.and_then(|len| len.try_into().ok());

        // We need the whole file for the crypto to check out
        let mut ciphertext = Vec::with_capacity(plaintext_len.unwrap_or(0));
        let size_bytes = attachment_stream
            .stream
            .read_to_end(&mut ciphertext)
            .await?;
        trace!(size_bytes, "downloaded encrypted attachment");

        let digest = sha2::Sha256::digest(&ciphertext);
        if &digest[..] != expected_digest {
            return Err(Error::UnexpectedAttachmentChecksum);
        }

        let key: [u8; 64] = attachment_pointer.key().try_into()?;

        // Offload decryption of large attachments to another thread.
        // Chose arbitrary threshold here.
        const DECRYPT_IN_THREAD_THRESHOLD: usize = 100 * 1024;
        if ciphertext.len() > DECRYPT_IN_THREAD_THRESHOLD {
            ciphertext = tokio::task::spawn_blocking(move || {
                decrypt_in_place(key, &mut ciphertext).map(|_| ciphertext)
            })
            .await
            .expect("decryption in another thread")?;
        } else {
            decrypt_in_place(key, &mut ciphertext)?;
        };

        if let Some(len) = plaintext_len {
            if len < ciphertext.len() {
                // remove padding
                ciphertext.truncate(len);
            }
        }

        Ok(ciphertext)
    }

    /// Gets the metadata of a sticker
    pub async fn sticker_metadata(
        &mut self,
        pack_id: &[u8],
        sticker_id: u32,
    ) -> Result<Option<Sticker>, Error<S::Error>> {
        Ok(self.store.sticker_pack(pack_id).await?.and_then(|pack| {
            pack.manifest
                .stickers
                .iter()
                .find(|&x| x.id == sticker_id)
                .cloned()
        }))
    }

    /// Downloads and decrypts one sticker of a pack, without installing the pack.
    ///
    /// A sticker message's attachment expires on the attachment CDN; the pack's copy doesn't.
    pub async fn download_sticker(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
        sticker_id: u32,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let mut unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker::<S>(&mut unidentified_websocket, pack_id, pack_key, sticker_id).await
    }

    /// Downloads and decrypts a sticker pack's manifest, without installing the pack.
    ///
    /// The stickers come without their bytes; fetch them with [`Self::download_sticker`].
    pub async fn sticker_pack_manifest(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<StickerPackManifest, Error<S::Error>> {
        let mut unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker_pack_manifest::<S>(&mut unidentified_websocket, pack_id, pack_key).await
    }

    /// Installs a sticker pack and notifies other registered devices
    pub async fn install_sticker_pack(
        &mut self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<(), Error<S::Error>> {
        let sticker_pack_operation = StickerPackOperation {
            pack_id: Some(pack_id.to_vec()),
            pack_key: Some(pack_key.to_vec()),
            r#type: Some(sticker_pack_operation::Type::Install as i32),
        };

        let unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker_pack(
            self.store.clone(),
            unidentified_websocket,
            &sticker_pack_operation,
        )
        .await?;

        // Sync the change with the other devices
        let sync_message = SyncMessage {
            sticker_pack_operation: vec![sticker_pack_operation],
            ..Default::default()
        };

        let timestamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        self.send_message(self.state.data.service_ids.aci(), sync_message, timestamp)
            .await?;

        Ok(())
    }

    /// Removes an installed sticker pack
    pub async fn remove_sticker_pack(
        &mut self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<(), Error<S::Error>> {
        // Sync the change with the other clients
        let sync_message = SyncMessage {
            sticker_pack_operation: vec![StickerPackOperation {
                pack_id: Some(pack_id.to_vec()),
                pack_key: Some(pack_key.to_vec()), // The pack key might not be neccesary in the message
                r#type: Some(sticker_pack_operation::Type::Remove as i32),
            }],
            ..Default::default()
        };

        let timestamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        self.send_message(self.state.data.service_ids.aci(), sync_message, timestamp)
            .await?;

        self.store.remove_sticker_pack(pack_id).await?;

        Ok(())
    }

    pub async fn send_session_reset(
        &mut self,
        recipient: &ServiceId,
        timestamp: u64,
    ) -> Result<(), Error<S::Error>> {
        trace!(recipient = %recipient.service_id_string(), "resetting session for address");

        let mut store = self.store.aci_protocol_store();

        // Archive all sessions with all receiver devices.
        // Note that the "get_sub_device_sessions" does not include the main device, therefore add it.
        // Note that deleting the session is not equivalent to archiving:
        // If we deleted the session, we would also delete the information on the list of devices the peer has, failing message sending.
        for device in store
            .get_sub_device_sessions(recipient)
            .await?
            .into_iter()
            .chain(vec![*DEFAULT_DEVICE_ID])
        {
            let address = recipient
                .aci()
                .expect("Recipient to be given as ACI")
                .to_protocol_address(device)
                .expect("Could not construct protocol address from recipient");
            if let Some(mut session) = store.load_session(&address).await? {
                session.archive_current_state()?;
                store.store_session(&address, &session).await?;
            }
        }

        // TODO: Signal Android also deletes entries in some sender_key_shared table; we don't have such a table yet.
        // Does not seem necessary though.

        // Send a null message.
        let message = NullMessage::generate(&mut rand::rng());
        self.send_message(*recipient, message, timestamp).await?;

        Ok(())
    }

    /// Stories that haven't expired, oldest first.
    pub async fn stories(&mut self) -> Result<Vec<Story>, Error<S::Error>> {
        self.store
            .delete_stories_before(now_millis() - STORY_LIFESPAN_MILLIS)
            .await?;
        Ok(self.store.stories().await?)
    }

    /// The story from `sender` sent at `timestamp`, unless it has expired.
    pub async fn story(
        &mut self,
        sender: &Aci,
        timestamp: u64,
    ) -> Result<Option<Story>, Error<S::Error>> {
        self.store
            .delete_stories_before(now_millis() - STORY_LIFESPAN_MILLIS)
            .await?;
        Ok(self.store.story(sender, timestamp).await?)
    }

    /// Marks a story as viewed on all our devices, and tells its author if
    /// [story view receipts](Settings::story_view_receipts) are enabled.
    ///
    /// Returns whether the story was stored, unexpired and not viewed before.
    pub async fn mark_story_viewed(
        &mut self,
        sender: Aci,
        timestamp: u64,
    ) -> Result<bool, Error<S::Error>> {
        if self
            .story(&sender, timestamp)
            .await?
            .is_none_or(|story| story.viewed)
        {
            return Ok(false);
        }
        let mut message_sender = self.new_message_sender().await?;
        let step = self.state.session_lock.step().await;
        message_sender
            .send_sync_message(SyncMessage {
                viewed: vec![sync_message::Viewed {
                    sender_aci: Some(sender.service_id_string()),
                    sender_aci_binary: Some(sender.service_id_binary()),
                    timestamp: Some(timestamp),
                }],
                ..SyncMessage::with_padding(&mut rand::rng())
            })
            .await?;
        drop(step);
        if self.settings().story_view_receipts() {
            self.send_receipt(
                &mut message_sender,
                sender.into(),
                receipt_message::Type::Viewed,
                vec![timestamp],
            )
            .await?;
        }
        self.store.mark_story_viewed(&sender, timestamp).await?;
        Ok(true)
    }

    /// Records a finished call in the thread with the peer of `event` and tells our other
    /// devices about it, so their call logs agree. Returns the stored content.
    pub async fn send_call_event(
        &mut self,
        event: sync_message::CallEvent,
    ) -> Result<Content, Error<S::Error>> {
        let sync_message = SyncMessage {
            content: Some(SyncContent::CallEvent(event.clone())),
            ..SyncMessage::with_padding(&mut rand::rng())
        };
        let mut sender = self.new_message_sender().await?;
        let step = self.state.session_lock.step().await;
        sender.send_sync_message(sync_message.clone()).await?;
        drop(step);

        let aci = self.state.data.service_ids.aci();
        // Filed under the start of the call.
        let timestamp = event
            .timestamp
            .and_then(|ts| chrono::Utc.timestamp_millis_opt(ts as i64).single())
            .unwrap_or_else(chrono::Utc::now);
        let content = Content {
            metadata: Metadata {
                sender: aci.into(),
                sender_device: self.state.device_id(),
                destination: aci.into(),
                server_guid: None,
                client_timestamp: timestamp,
                server_timestamp: timestamp,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: ContentBody::SynchronizeMessage(sync_message),
        };

        save_message(
            &mut self.store,
            &self.state.jobs_wake,
            content.clone(),
            None,
        )
        .await?;
        Ok(content)
    }

    /// Fetches short-lived TURN credentials for 1:1 calls.
    pub async fn calling_relays(&self) -> Result<Vec<TurnServer>, Error<S::Error>> {
        Ok(self
            .identified_websocket(false)
            .await?
            .get_calling_relays()
            .await?)
    }

    fn credentials(&self) -> ServiceCredentials {
        self.state.credentials()
    }

    /// Creates a new message sender.
    async fn new_message_sender(&self) -> Result<MessageSender<S::AciStore>, Error<S::Error>> {
        let identified_websocket = self.identified_websocket(false).await?;
        let unidentified_websocket = self.unidentified_websocket().await?;

        let aci_protocol_store = self.store.aci_protocol_store();
        let aci_identity_keypair = aci_protocol_store.get_identity_key_pair().await?;
        let pni_identity_keypair = self
            .store
            .pni_protocol_store()
            .get_identity_key_pair()
            .await?;

        Ok(MessageSender::new(
            identified_websocket,
            unidentified_websocket,
            self.identified_push_service(),
            self.new_service_cipher_aci(),
            aci_protocol_store,
            self.state.data.service_ids.aci,
            self.state.data.service_ids.pni,
            aci_identity_keypair,
            Some(pni_identity_keypair),
            self.state.device_id(),
        ))
    }

    fn new_service_cipher_aci(&self) -> ServiceCipher<S::AciStore> {
        ServiceCipher::new(
            self.store.aci_protocol_store(),
            self.state
                .service_configuration()
                .unidentified_sender_trust_roots,
            ProtocolAddress::new(
                self.state.data.service_ids.aci().service_id_string(),
                self.state.device_id(),
            ),
        )
    }

    /// Returns the title of a thread (contact or group).
    pub async fn thread_title(&self, thread: &Thread) -> Result<String, Error<S::Error>> {
        match thread {
            Thread::Contact(service_id) => {
                let contact = match self.store.contact_by_id(service_id).await {
                    Ok(contact) => contact,
                    Err(error) => {
                        info!(%error, service_id =% service_id.service_id_string(), "error getting contact by id");
                        None
                    }
                };
                Ok(match contact {
                    Some(contact) => contact.name,
                    None => service_id.service_id_string(),
                })
            }
            Thread::Group(id) => match self.store.group(*id).await? {
                Some(group) => Ok(group.title),
                None => Ok("".to_string()),
            },
        }
    }

    /// Returns how this client was registered, either as a primary or secondary device.
    pub fn registration_type(&self) -> RegistrationType {
        // The primary is device 1; a linked device may have no name stored.
        if self.device_id() == *DEFAULT_DEVICE_ID {
            RegistrationType::Primary
        } else {
            RegistrationType::Secondary
        }
    }

    /// As a primary device, link a secondary device.
    pub async fn link_secondary(&mut self, secondary: Url) -> Result<(), Error<S::Error>> {
        // XXX: What happens if secondary device? Possible to use static typing to make this method call impossible in that case?
        if self.registration_type() != RegistrationType::Primary {
            return Err(Error::NotPrimaryDevice);
        }

        let credentials = self.credentials();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );

        account_manager
            .link_device(
                &mut rand::rng(),
                secondary,
                &self.store.aci_protocol_store(),
                &self.store.pni_protocol_store(),
                ProvisioningSecrets {
                    credentials,
                    account_entropy_pool: self
                        .account_entropy_pool()
                        .await?
                        .ok_or(Error::MissingKeyError("account_entropy_pool".into()))?,
                    ephemeral_backup_key: None,
                    media_root_backup_key: None,
                    read_receipts: None,
                },
            )
            .await?;
        Ok(())
    }

    /// As a primary device, unlink a secondary device.
    pub async fn unlink_secondary(
        &self,
        device_id: impl TryInto<DeviceId>,
    ) -> Result<(), Error<S::Error>> {
        // secondary devices can only unlink themselves, see `unlink_self`
        if self.registration_type() != RegistrationType::Primary {
            return Err(Error::NotPrimaryDevice);
        }
        self.identified_websocket(false)
            .await?
            .unlink_device(device_id.try_into().map_err(|_| Error::InvalidDeviceId)?)
            .await?;
        Ok(())
    }

    /// As a primary device, list all the devices (including the current device).
    pub async fn devices(&self) -> Result<Vec<DeviceInfo>, Error<S::Error>> {
        let aci_protocol_store = self.store.aci_protocol_store();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );

        Ok(account_manager.linked_devices(&aci_protocol_store).await?)
    }

    /// Removes this linked device from the account, e.g. before linking again.
    pub async fn unlink_self(&self) -> Result<(), Error<S::Error>> {
        if self.registration_type() == RegistrationType::Primary {
            return Err(Error::NotSecondaryDevice);
        }
        self.identified_websocket(false)
            .await?
            .unlink_device(self.device_id())
            .await?;
        Ok(())
    }

    /// Update the name of this device.
    pub async fn update_device_name(&mut self, name: &str) -> Result<(), Error<S::Error>> {
        let aci = self.state.data.service_ids.aci;
        let aci_protocol_store = self.store.aci_protocol_store();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );
        account_manager
            .update_device_name(
                self.device_id(),
                name,
                aci.into(),
                &aci_protocol_store,
                &mut rng(),
            )
            .await?;
        Ok(())
    }

    /// Waits up to `timeout` for the primary device to upload the history archive; `Ok(None)`
    /// if it hasn't yet. Keep `timeout` well below the HTTP client's 65 seconds.
    pub async fn transfer_archive(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<TransferArchive>, Error<S::Error>> {
        let response = self
            .identified_push_service()
            .request(
                reqwest::Method::GET,
                Endpoint::service(format!(
                    "/v1/devices/transfer_archive?timeout={}",
                    timeout.as_secs().max(1)
                )),
                HttpAuthOverride::NoOverride,
            )?
            .send()
            .await
            .map_err(libsignal_service::prelude::ServiceError::from)?;
        match response.status() {
            reqwest::StatusCode::NO_CONTENT => Ok(None),
            reqwest::StatusCode::OK => {
                let body = response
                    .bytes()
                    .await
                    .map_err(libsignal_service::prelude::ServiceError::from)?;
                let archive: TransferArchiveResponse = serde_json::from_slice(&body)?;
                Ok(Some(archive.into()))
            }
            status => Err(
                libsignal_service::prelude::ServiceError::UnhandledResponseCode {
                    status,
                    body: response.text().await.unwrap_or_default(),
                }
                .into(),
            ),
        }
    }
}

/// See [`Manager::transfer_archive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferArchive {
    /// Download from `attachments/{key}` on CDN `cdn`.
    Uploaded { cdn: u32, key: String },
    /// The user asked to try linking again.
    RelinkRequested,
    /// The upload failed and the user chose to continue without history.
    ContinueWithoutUpload,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TransferArchiveResponse {
    Uploaded { cdn: u32, key: String },
    Error { error: TransferArchiveError },
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum TransferArchiveError {
    RelinkRequested,
    ContinueWithoutUpload,
}

impl From<TransferArchiveResponse> for TransferArchive {
    fn from(response: TransferArchiveResponse) -> Self {
        match response {
            TransferArchiveResponse::Uploaded { cdn, key } => Self::Uploaded { cdn, key },
            TransferArchiveResponse::Error {
                error: TransferArchiveError::RelinkRequested,
            } => Self::RelinkRequested,
            TransferArchiveResponse::Error {
                error: TransferArchiveError::ContinueWithoutUpload,
            } => Self::ContinueWithoutUpload,
        }
    }
}

// Signal-Android and Signal-iOS drop messages whose body exceeds this.
const MAX_INLINE_BODY_SIZE_BYTES: usize = 2048;

pub const LONG_TEXT_CONTENT_TYPE: &str = "text/x-signal-plain";

fn data_message_mut(body: &mut ContentBody) -> Option<&mut DataMessage> {
    match body {
        ContentBody::DataMessage(m) => Some(m),
        ContentBody::EditMessage(EditMessage { data_message, .. }) => data_message.as_mut(),
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) => match (&mut sent.message, &mut sent.edit_message) {
            (Some(m), _) => Some(m),
            (None, Some(edit)) => edit.data_message.as_mut(),
            (None, None) => None,
        },
        _ => None,
    }
}

fn strip_long_text_attachments(data_message: &mut DataMessage) {
    data_message
        .attachments
        .retain(|a| a.content_type() != LONG_TEXT_CONTENT_TYPE);
}

/// The websocket's task ended before the request went out; a new connection can carry it.
fn websocket_closed(error: &MessageSenderError) -> bool {
    matches!(
        error,
        MessageSenderError::ServiceError(
            libsignal_service::push_service::ServiceError::WsClosing { .. }
        )
    )
}

/// Set the timestamp in any DataMessage so it matches its envelope's
fn ensure_data_message_timestamp(content_body: &mut ContentBody, timestamp: u64) {
    if let Some(data_message) = data_message_mut(content_body) {
        data_message.timestamp = Some(timestamp);
    }
}

/// Returns the version of the manifest read, `None` if it hadn't changed since it was last read
/// in full.
async fn sync_from_storage_service<S: Store>(
    store: &mut S,
    push_service: PushService,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    settings: &RwLock<Settings>,
) -> Result<Option<u64>, Error<S::Error>> {
    const READ_CHUNK: usize = 100;

    let keys = AccountKeys::load(store)
        .await?
        .ok_or(Error::MissingKeyError("master_key".into()))?;
    let storage = StorageService::new(push_service, keys.storage_key()).await?;

    let read = store
        .replica(&Replica::StorageManifest)
        .await?
        .and_then(|read| read.version);
    let manifest = match read {
        Some(version) => match storage.manifest_if_changed(version).await? {
            Some(manifest) => manifest,
            None => {
                debug!(version, "the storage manifest is unchanged");
                return Ok(None);
            }
        },
        None => storage.manifest().await?,
    };

    use manifest_record::identifier::Type;
    let ids: Vec<Vec<u8>> = manifest
        .identifiers
        .iter()
        .filter(|id| matches!(id.r#type(), Type::Account | Type::Contact | Type::Groupv2))
        .map(|id| id.raw.clone())
        .collect();
    debug!(count = ids.len(), "records listed in the storage service");

    let (mut contacts, mut groups) = (0, 0);
    let mut failed = None;
    for chunk in ids.chunks(READ_CHUNK) {
        let records = match storage
            .read_items(chunk.to_vec(), Some(&manifest.record_ikm))
            .await
        {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "failed to read records from the storage service");
                failed = Some(error.into());
                continue;
            }
        };
        for record in records {
            match record.record {
                Some(storage_record::Record::Account(record)) => {
                    if let Err(error) = super::settings::update_settings(store, settings, |s| {
                        s.apply_account_record(&record);
                        debug!(settings = ?s, "applying settings from the storage service account record");
                    })
                    .await
                    {
                        error!(%error, "failed to store settings");
                    }
                }
                Some(storage_record::Record::Contact(record)) => {
                    match save_contact_record(store, &record).await {
                        Ok(true) => contacts += 1,
                        Ok(false) => {}
                        Err(error) => warn!(%error, "failed to save contact from the storage service"),
                    }
                }
                Some(storage_record::Record::GroupV2(record)) => {
                    if let Ok(master_key) = GroupMasterKeyBytes::try_from(record.master_key.as_slice()) {
                        if let Err(error) = store
                            .set_blocked(&Thread::Group(master_key), record.blocked)
                            .await
                        {
                            warn!(%error, "failed to store blocked state of group");
                        }
                        if let Err(error) = store
                            .set_stories_hidden(&Thread::Group(master_key), record.hide_story)
                            .await
                        {
                            warn!(%error, "failed to store hidden stories state of group");
                        }
                    }
                    match save_unknown_group(store, groups_manager, &record.master_key).await {
                        Ok(_) => groups += 1,
                        Err(error) => {
                            warn!(%error, "failed to fetch group listed in the storage service");
                            failed = Some(error);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    debug!(contacts, groups, "synced from the storage service");
    // Read again in full unless all of it was read: the failure puts the job off.
    if let Some(error) = failed {
        return Err(error);
    }
    store
        .set_replica(
            &Replica::StorageManifest,
            Freshness::now(Some(manifest.version)),
        )
        .await?;
    Ok(Some(manifest.version))
}

/// Returns whether the record was saved, i.e. it has an ACI.
async fn save_contact_record<S: Store>(
    store: &mut S,
    record: &ContactRecord,
) -> Result<bool, Error<S::Error>> {
    let Some(aci) = crate::model::contacts::contact_record_aci(record) else {
        return Ok(false);
    };
    let existing = store.contact_by_id(&Aci::from(aci).into()).await?;
    let Some(contact) = Contact::from_contact_record(record, existing) else {
        return Ok(false);
    };
    store.save_contact(&contact).await?;
    store
        .set_blocked(&Thread::Contact(Aci::from(aci).into()), record.blocked)
        .await?;
    store
        .set_stories_hidden(&Thread::Contact(Aci::from(aci).into()), record.hide_story)
        .await?;
    if let Ok(bytes) = <[u8; 32]>::try_from(record.profile_key.as_slice()) {
        store
            .upsert_profile_key(&contact.uuid, ProfileKey::create(bytes))
            .await?;
    }
    if !record.identity_key.is_empty() {
        match IdentityKey::decode(&record.identity_key) {
            Ok(identity_key) => {
                let address =
                    ProtocolAddress::new(Aci::from(aci).service_id_string(), *DEFAULT_DEVICE_ID);
                let mut protocol_store = store.aci_protocol_store();
                let known = protocol_store.get_identity(&address).await?;
                if known.as_ref() != Some(&identity_key) {
                    if known.is_some() {
                        warn!(%aci, "identity key changed by the storage service");
                    }
                    protocol_store
                        .save_identity(&address, &identity_key)
                        .await?;
                }
            }
            Err(error) => warn!(%error, %aci, "invalid identity key in contact record"),
        }
    }
    Ok(true)
}

/// Incoming messages keep known groups current, so only unknown ones are fetched.
async fn save_unknown_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key_bytes: &[u8],
) -> Result<(), Error<S::Error>> {
    let master_key: GroupMasterKeyBytes = master_key_bytes.try_into()?;
    if store.group(master_key).await?.is_some() || store.is_group_left(master_key).await? {
        return Ok(());
    }
    match groups_manager
        .fetch_encrypted_group(&mut rand::rng(), master_key_bytes)
        .await
    {
        Ok(encrypted_group) => {
            let group = decrypt_group(master_key_bytes, encrypted_group)?;
            store.save_group(master_key, group).await?;
        }
        // The group server refuses groups the account has left or was only invited to.
        Err(libsignal_service::prelude::ServiceError::Unauthorized) => {
            debug!("not a member of a group listed in the storage service");
            store.mark_group_left(master_key).await?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Brings the stored group up to `revision`, as Signal's apps do: by `change`, the change a
/// message carries, if the server signed it and it is the next revision; else by the server's
/// log of the changes since the stored revision; else, or with nothing stored, by fetching the
/// group whole. Returns the changes read from the log, oldest first.
async fn update_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key_bytes: &[u8],
    revision: u32,
    change: Option<&[u8]>,
) -> Result<Vec<MissedGroupChange>, Error<S::Error>> {
    let master_key: [u8; 32] = master_key_bytes.try_into()?;
    let stored = match store.group(master_key).await {
        Ok(stored) => stored,
        Err(error) => {
            warn!(%error, "failed to retrieve group from local db");
            None
        }
    };
    let Some(mut group) = stored else {
        fetch_group_whole(store, groups_manager, master_key).await;
        return Ok(Vec::new());
    };
    debug!(group_name =% group.title, "loaded group from local db");
    if group.revision >= revision {
        return Ok(Vec::new());
    }
    let signed = change.and_then(|change| {
        let context = GroupContextV2 {
            master_key: Some(master_key.to_vec()),
            revision: Some(revision),
            group_change: Some(change.to_vec()),
        };
        match groups_manager.decrypt_group_context(context) {
            Ok(changes) => changes,
            Err(error) => {
                debug!(%error, "a group change that isn't the server's; not applied");
                None
            }
        }
    });
    if let Some(changes) = signed {
        if changes.change_epoch <= HIGHEST_KNOWN_CHANGE_EPOCH && group.apply(&changes) {
            debug!(revision = group.revision, "applied the group's change");
            if let Err(error) = store.save_group(master_key, group).await {
                error!(%error, "failed to save group");
            }
            return Ok(Vec::new());
        }
    }
    let read = groups_manager
        .fetch_group_changes(&mut rand::rng(), &master_key, group.revision + 1, false)
        .await;
    match read {
        Ok(entries) => {
            debug!(
                changes = entries.len(),
                "read the group's changes from its log"
            );
            let latest = entries.iter().rev().find_map(|entry| entry.group.clone());
            if let Some(latest) = latest {
                if let Err(error) = store.save_group(master_key, latest).await {
                    error!(%error, "failed to save group");
                }
            }
            Ok(entries
                .into_iter()
                .filter_map(|entry| {
                    Some(MissedGroupChange {
                        changes: entry.change?,
                        signed: entry.signed_change?,
                    })
                })
                .collect())
        }
        Err(error) => {
            warn!(error = %jobs::Causes(&error), "failed to read the group's changes; fetching it whole");
            fetch_group_whole(store, groups_manager, master_key).await;
            Ok(Vec::new())
        }
    }
}

/// [`fetch_group`], once more if the connection failed: nothing fetches the group again until
/// its next message, and until then it stays as it was (a member who left, still listed). Not
/// if the server answered: a refusal (we aren't a member) would be the same again.
async fn fetch_group_whole<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key: [u8; 32],
) {
    debug!("fetching and saving group");
    let mut fetched = fetch_group(store, groups_manager, master_key).await;
    if fetched
        .as_ref()
        .is_err_and(|error| matches!(error, Error::ServiceError(error) if transient(error)))
    {
        if let Err(error) = &fetched {
            warn!(error = %jobs::Causes(error), "failed to fetch encrypted group, fetching it again");
        }
        fetched = fetch_group(store, groups_manager, master_key).await;
    }
    if let Err(error) = fetched {
        warn!(error = %jobs::Causes(&error), "failed to fetch encrypted group");
    }
}

/// Whether `error` is the connection's, not the server's answer: worth sending again.
fn transient(error: &libsignal_service::prelude::ServiceError) -> bool {
    matches!(
        error,
        libsignal_service::prelude::ServiceError::Http(_)
            | libsignal_service::prelude::ServiceError::Timeout { .. }
            | libsignal_service::prelude::ServiceError::IO(_)
    )
}

/// A random (version 4) UUID, as Signal's apps make a distribution id.
fn random_uuid() -> Uuid {
    const VERSION: u128 = 0xf << 76;
    const VARIANT: u128 = 0x3 << 62;
    Uuid::from_u128((rand::random::<u128>() & !VERSION & !VARIANT) | (0x4 << 76) | (0x2 << 62))
}

/// How long the sender key a group's messages go with is kept. Signal-Desktop takes its age from
/// remote config (`desktop.senderKeyMaxAge`) and keeps one 90 days at most.
const SENDER_KEY_MAX_AGE: u64 = 30 * 24 * 60 * 60 * 1000;

/// Fetches and saves the group unless it is stored at `revision` already. Fails if fetching does.
async fn fetch_group_at_revision<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key_bytes: &[u8],
    revision: &u32,
) -> Result<Option<Group>, Error<S::Error>> {
    let upsert_group = match store.group(master_key_bytes.try_into()?).await {
        Ok(Some(group)) => {
            debug!(group_name =% group.title, "loaded group from local db");
            group.revision < *revision
        }
        Ok(None) => true,
        Err(error) => {
            warn!(%error, "failed to retrieve group from local db");
            true
        }
    };

    if upsert_group {
        debug!("fetching and saving group");
        let encrypted_group = groups_manager
            .fetch_encrypted_group(&mut rand::rng(), master_key_bytes)
            .await?;
        let group = decrypt_group(master_key_bytes, encrypted_group)?;
        if let Err(error) = store.save_group(master_key_bytes.try_into()?, group).await {
            error!(%error, "failed to save group");
        }
    }

    Ok(store.group(master_key_bytes.try_into()?).await?)
}

/// As [`fetch_group_at_revision`]; a fetch the connection failed is owed as a [`Job`](crate::model::jobs::Job), which fetches the
/// group while receiving: until then it stays as it was (a member who left, still listed). Not
/// if the server answered: a refusal (we aren't a member) would be the same again.
async fn update_group_or_owe<S: Store>(
    store: &S,
    jobs_wake: &tokio::sync::Notify,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key_bytes: &[u8],
    revision: &u32,
) -> Result<Option<Group>, Error<S::Error>> {
    let updated = fetch_group_at_revision(store, groups_manager, master_key_bytes, revision).await;
    if let Err(error) = &updated {
        warn!(error = %jobs::Causes(error), "failed to fetch encrypted group");
        if let (true, Ok(master_key)) = (
            jobs::connection_failed(error),
            <[u8; 32]>::try_from(master_key_bytes),
        ) {
            let job = crate::model::jobs::Job::UpdateGroup {
                master_key,
                revision: *revision,
            };
            jobs::enqueue(&mut store.clone(), jobs_wake, job).await;
        }
    }
    updated
}

/// As [`update_group_or_owe`], with the stored group if fetching fails.
async fn upsert_group<S: Store>(
    store: &S,
    jobs_wake: &tokio::sync::Notify,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key_bytes: &[u8],
    revision: &u32,
) -> Result<Option<Group>, Error<S::Error>> {
    match update_group_or_owe(store, jobs_wake, groups_manager, master_key_bytes, revision).await {
        Err(Error::ServiceError(_)) => Ok(store.group(master_key_bytes.try_into()?).await?),
        group => group,
    }
}

async fn fetch_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentialsCache>,
    master_key: [u8; 32],
) -> Result<(), Error<S::Error>> {
    let encrypted_group = groups_manager
        .fetch_encrypted_group(&mut rand::rng(), &master_key)
        .await?;
    let group = decrypt_group(&master_key, encrypted_group)?;
    if let Err(error) = store.save_group(master_key, group).await {
        error!(%error, "failed to save group");
    }
    Ok(())
}

/// Download and decrypt a sticker manifest
async fn download_sticker_pack<C: ContentsStore>(
    mut store: C,
    mut unidentified_websocket: SignalWebSocket<websocket::Unidentified>,
    operation: &StickerPackOperation,
) -> Result<StickerPack, Error<C::ContentsStoreError>> {
    debug!("downloading sticker pack");
    let pack_key = operation.pack_key();
    let pack_id = operation.pack_id();

    let mut sticker_pack_manifest =
        download_sticker_pack_manifest::<C>(&mut unidentified_websocket, pack_id, pack_key).await?;

    // a pack is stored whole or not at all, so that an installed pack is never downloaded again
    for sticker in &mut sticker_pack_manifest.stickers {
        let decrypted_sticker_bytes =
            download_sticker::<C>(&mut unidentified_websocket, pack_id, pack_key, sticker.id)
                .await
                .inspect_err(|error| error!(sticker.id, %error, "failed to download sticker"))?;
        debug!(id = sticker.id, "downloaded sticker");
        sticker.bytes = Some(decrypted_sticker_bytes);
    }

    let sticker_pack = StickerPack {
        id: pack_id.to_vec(),
        key: pack_key.to_vec(),
        manifest: sticker_pack_manifest,
    };

    // save everything in store
    store.add_sticker_pack(&sticker_pack).await?;

    Ok(sticker_pack)
}

/// Downloads and decrypts a sticker pack manifest
async fn download_sticker_pack_manifest<C: ContentsStore>(
    unidentified_websocket: &mut SignalWebSocket<websocket::Unidentified>,
    pack_id: &[u8],
    pack_key: &[u8],
) -> Result<StickerPackManifest, Error<C::ContentsStoreError>> {
    let key = derive_key(pack_key)?;

    let mut ciphertext = Vec::new();

    let size_bytes = unidentified_websocket
        .get_sticker_pack_manifest(&hex::encode(pack_id))
        .await?
        .read_to_end(&mut ciphertext)
        .await?;

    trace!(size_bytes, "downloaded encrypted sticker pack manifest");

    decrypt_in_place(key, &mut ciphertext)?;

    Ok(
        libsignal_service::proto::Pack::decode(ciphertext.as_slice())
            .map_err(ProvisioningError::from)?
            .into(),
    )
}

/// Downloads and decrypts a single sticker
async fn download_sticker<C: ContentsStore>(
    unidentified_websocket: &mut SignalWebSocket<websocket::Unidentified>,
    pack_id: &[u8],
    pack_key: &[u8],
    sticker_id: u32,
) -> Result<Vec<u8>, Error<C::ContentsStoreError>> {
    let key = derive_key(pack_key)?;

    let mut sticker_stream = unidentified_websocket
        .get_sticker(&hex::encode(pack_id), sticker_id)
        .await?;

    let mut ciphertext = Vec::new();
    let size_bytes = sticker_stream.read_to_end(&mut ciphertext).await?;

    trace!(size_bytes, "downloaded encrypted sticker");

    decrypt_in_place(key, &mut ciphertext)?;

    Ok(ciphertext)
}

fn delivery_receipt_timestamp(content: &Content) -> Option<u64> {
    // Signal-Android only acknowledges sealed sender messages.
    if !content.metadata.needs_receipt {
        return None;
    }
    match &content.body {
        ContentBody::DataMessage(DataMessage { timestamp, .. })
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(DataMessage { timestamp, .. }),
            ..
        }) => *timestamp,
        _ => None,
    }
}

// Same rules as Signal-Android's `MessageContentProcessor.shouldIgnore`.
async fn is_blocked<S: Store>(store: &S, content: &Content) -> Result<bool, S::Error> {
    if matches!(
        content.body,
        ContentBody::SynchronizeMessage(_) | ContentBody::ReceiptMessage(_)
    ) {
        return Ok(false);
    }
    if store
        .is_blocked(&Thread::Contact(content.metadata.sender))
        .await?
    {
        return Ok(true);
    }
    let group = match &content.body {
        ContentBody::DataMessage(message)
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(message),
            ..
        }) => message.group_v2.as_ref(),
        ContentBody::StoryMessage(story) => story.group.as_ref(),
        _ => None,
    };
    match group
        .and_then(|group| group.master_key.as_deref())
        .and_then(|key| GroupMasterKeyBytes::try_from(key).ok())
    {
        Some(master_key) => store.is_blocked(&Thread::Group(master_key)).await,
        None => Ok(false),
    }
}

fn blocked_sync_message(blocked: &[Thread]) -> sync_message::Blocked {
    let mut message = sync_message::Blocked::default();
    for thread in blocked {
        match thread {
            Thread::Contact(service_id) => {
                message.acis.push(service_id.service_id_string());
                message
                    .acis_binary
                    .push(service_id.raw_uuid().into_bytes().to_vec());
            }
            Thread::Group(master_key) => {
                let params =
                    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key));
                message
                    .group_ids
                    .push(params.get_group_identifier().to_vec());
            }
        }
    }
    message
}

/// Save a message into the store, its sender's profile key first.
/// Note that `override_thread` can be used to specify the thread the message will be stored in.
/// This is required when storing outgoing messages, as in this case the appropriate storage place cannot be derived from the message itself.
async fn save_message<S: Store>(
    store: &mut S,
    jobs_wake: &tokio::sync::Notify,
    message: Content,
    override_thread: Option<Thread>,
) -> Result<Kept, Error<S::Error>> {
    // derive the thread from the message type
    let received = override_thread.is_none();
    let thread = override_thread.unwrap_or(Thread::try_from(&message)?);

    if let Some(job) = keep_profile_key(store, &message).await? {
        jobs::enqueue(store, jobs_wake, job).await;
    }

    // A received message names no thread: keep tells it so from that.
    keep(store, &message, (!received).then_some(thread)).await
}

const STORY_LIFESPAN_MILLIS: u64 = 24 * 60 * 60 * 1000;

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_millis() as u64
}

pub(super) async fn save_story<S: Store>(
    store: &mut S,
    metadata: &Metadata,
    message: StoryMessage,
) -> Result<(), Error<S::Error>> {
    let ServiceId::Aci(sender) = metadata.sender else {
        return Ok(());
    };
    // The receive-stories header only takes effect on reconnect, so queued stories still arrive.
    if !store.load_settings().await?.unwrap_or_default().stories {
        debug!("skipping story, stories are disabled");
        return Ok(());
    }
    let expired_before = now_millis() - STORY_LIFESPAN_MILLIS;
    store.delete_stories_before(expired_before).await?;

    let story = Story {
        sender,
        timestamp: metadata.client_timestamp.timestamp_millis() as u64,
        message,
        viewed: false,
    };
    if story.timestamp < expired_before {
        debug!(sender = %sender.service_id_string(), story.timestamp, "skipping expired story");
        return Ok(());
    }
    // Same rules as Signal-Android's `StoryMessageProcessor`, with known contacts standing in for profile sharing.
    let thread = match story.group_master_key() {
        Some(master_key) => {
            let is_member = !store.is_group_left(master_key).await?
                && store
                    .group(master_key)
                    .await?
                    .is_some_and(|group| group.members.iter().any(|m| m.aci == sender));
            if !is_member {
                debug!(sender = %sender.service_id_string(), "skipping group story from non-member");
                return Ok(());
            }
            Thread::Group(master_key)
        }
        None => {
            if store.contact_by_id(&sender.into()).await?.is_none() {
                debug!(sender = %sender.service_id_string(), "skipping story from unknown contact");
                return Ok(());
            }
            Thread::Contact(sender.into())
        }
    };
    if store.are_stories_hidden(&thread).await? {
        debug!(%thread, "skipping hidden story");
        return Ok(());
    }
    store.save_story(&story).await?;
    Ok(())
}

/// Saves `aci` as a contact by the name of their `profile`.
async fn save_contact_from_profile<S: Store>(
    store: &mut S,
    aci: Aci,
    profile_key: ProfileKey,
    profile: Profile,
    expire_timer: u32,
    expire_timer_version: u32,
) -> Result<(), Error<<S as Store>::Error>> {
    let sender_uuid: Uuid = aci.into();
    let contact = Contact {
        uuid: sender_uuid,
        phone_number: None,
        name: profile
            .name
            // FIXME: this assumes [firstname] [lastname]
            .map(|pn| {
                if let Some(family_name) = pn.family_name {
                    format!("{} {}", pn.given_name, family_name)
                } else {
                    pn.given_name
                }
            })
            .unwrap_or_default(),
        profile_key: profile_key.bytes.to_vec(),
        expire_timer,
        expire_timer_version,
        inbox_position: 0,
        avatar: None,
        verified: Verified::default(),
    };

    info!(%sender_uuid, "saved contact on first sight");
    store.save_contact(&contact).await?;
    Ok(())
}

/// The capabilities presage has, on any device.
fn capabilities() -> DeviceCapabilities {
    DeviceCapabilities {
        storage: true,
        transfer: false,
        attachment_backfill: false,
        spqr: true,
        profiles_v2: false,
        username_change_sync_message: true,
    }
}

async fn set_account_attributes<S: Store>(
    account_manager: &mut AccountManager,
    store: &S,
    data: &RegistrationData,
    registration_type: RegistrationType,
) -> Result<(), Error<S::Error>> {
    // The attributes also set the account's registration lock, discoverability and access
    // key, which are the primary's to set; Signal-Desktop, linked, sends only its capabilities.
    if registration_type == RegistrationType::Secondary {
        trace!("setting device capabilities");
        account_manager
            .set_device_capabilities(&capabilities())
            .await?;
        return Ok(());
    }

    trace!("setting account attributes");

    let pni_registration_id = data.pni_registration_id.ok_or(Error::RelinkNecessary)?;

    let name = if let Some(device_name) = data.device_name() {
        let aci_key_pair = store.aci_protocol_store().get_identity_key_pair().await?;
        let mut rng = rng();
        Some(encrypt_device_name(
            &mut rng,
            device_name,
            aci_key_pair.identity_key(),
        )?)
    } else {
        None
    };

    account_manager
        .set_account_attributes(AccountAttributes {
            fetches_messages: true,
            registration_id: data.registration_id,
            pni_registration_id,
            name,
            registration_lock: None,
            unidentified_access_key: Some(data.profile_key.derive_access_key().to_vec()),
            unrestricted_unidentified_access: false,
            capabilities: Some(capabilities()),
            discoverable_by_phone_number: true,
            recovery_password: None,
            video: false,
            voice: false,
        })
        .await?;

    trace!("done setting account attributes");
    Ok(())
}

async fn register_pre_keys<S: Store>(
    store: &S,
    account_manager: &mut AccountManager,
) -> Result<(), Error<S::Error>> {
    trace!("registering pre keys");

    register_pre_keys_kind(
        account_manager,
        &mut store.aci_protocol_store(),
        ServiceIdKind::Aci,
    )
    .await
    .map_err(Error::ServiceError)?;
    register_pre_keys_kind(
        account_manager,
        &mut store.pni_protocol_store(),
        ServiceIdKind::Pni,
    )
    .await
    .map_err(Error::ServiceError)?;

    trace!("registered pre keys");
    Ok(())
}

async fn register_pre_keys_kind<S: PreKeysStore>(
    account_manager: &mut AccountManager,
    store: &mut S,
    kind: ServiceIdKind,
) -> Result<(), libsignal_service::push_service::ServiceError> {
    // Nothing to ask when the schedule rotates them anyway.
    // let due = store.signed_pre_keys_due_for_rotation().await?;

    // TODO: The following code does not seem to work.
    // After rotation, the check pre keys still fails.
    // if !due && !account_manager.check_pre_keys(store, kind).await? {
    //     tracing::warn!(?kind, "active pre-keys do not match the server, rotating");
    //     account_manager.rotate_signed_pre_keys(store, kind).await?;

    //     if !account_manager.check_pre_keys(store, kind).await? {
    //         tracing::error!(?kind, "active pre-keys do not match the server even after rotation, which should not happen");
    //     }
    // }

    account_manager.update_pre_key_bundle(store, kind).await?;

    trace!("registered pre keys");
    Ok(())
}

#[cfg(test)]
mod transfer_archive_tests {
    use super::{TransferArchive, TransferArchiveResponse};

    fn parse(json: &str) -> TransferArchive {
        serde_json::from_str::<TransferArchiveResponse>(json)
            .unwrap()
            .into()
    }

    #[test]
    fn parses_all_server_responses() {
        assert_eq!(
            parse(r#"{"cdn":3,"key":"abc-_123"}"#),
            TransferArchive::Uploaded {
                cdn: 3,
                key: "abc-_123".into()
            }
        );
        assert_eq!(
            parse(r#"{"error":"RELINK_REQUESTED"}"#),
            TransferArchive::RelinkRequested
        );
        assert_eq!(
            parse(r#"{"error":"CONTINUE_WITHOUT_UPLOAD"}"#),
            TransferArchive::ContinueWithoutUpload
        );
    }
}

/// Whether a group change was refused because someone else changed the group meanwhile.
fn is_conflict(error: &libsignal_service::push_service::ServiceError) -> bool {
    matches!(
        error,
        libsignal_service::push_service::ServiceError::UnhandledResponseCode { status, .. }
            if status.as_u16() == 409
    )
}

/// Who is told of a change to `group`: its members and invitees as stored, without us. Signal's
/// apps tell the same, also when we only ask to join a group we were in.
fn told_of_changes(
    group: &crate::model::groups::Group,
    aci: Aci,
    pni: libsignal_service::protocol::Pni,
) -> Vec<ServiceId> {
    use crate::model::ServiceIdType;
    let mut told: Vec<ServiceId> = group.members.iter().map(|m| m.aci.into()).collect();
    told.extend(
        group
            .pending_members
            .iter()
            .map(|m| match m.service_id_type {
                ServiceIdType::AccountIdentity => ServiceId::Aci(m.uuid.into()),
                ServiceIdType::PhoneNumberIdentity => ServiceId::Pni(m.uuid.into()),
            }),
    );
    told.retain(|m| *m != ServiceId::Aci(aci) && *m != ServiceId::Pni(pni));
    told.sort();
    told.dedup();
    told
}

/// Which of our identities `group` has an invitation for.
fn invited_as(
    group: &crate::model::groups::Group,
    aci: Aci,
    pni: libsignal_service::protocol::Pni,
) -> Option<ServiceId> {
    use crate::model::ServiceIdType;
    group
        .pending_members
        .iter()
        .find_map(|m| match m.service_id_type {
            ServiceIdType::AccountIdentity if m.uuid == Uuid::from(aci) => {
                Some(ServiceId::Aci(aci))
            }
            ServiceIdType::PhoneNumberIdentity if m.uuid == Uuid::from(pni) => {
                Some(ServiceId::Pni(pni))
            }
            _ => None,
        })
}

/// See [`Manager::change_group`].
#[derive(Debug, Clone)]
pub enum GroupEdit {
    Title(String),
    /// Empty clears it.
    Description(String),
    /// The picture's bytes (JPEG or PNG, as Signal's clients send); empty clears it.
    Avatar(Vec<u8>),
    /// Seconds; 0 turns disappearing messages off.
    Timer(u32),
    /// Adds members we have a profile key for; invites the others, including PNIs.
    AddMembers(Vec<ServiceId>),
    RemoveMember(Aci),
    /// Makes a member an administrator, or takes that back.
    SetAdmin(Aci, bool),
    Leave,
    /// Joins a group we were invited to, by ACI or PNI.
    AcceptInvitation,
    /// Turns an invitation down.
    DeclineInvitation,
    /// Who the invite link lets in: `Unsatisfiable` turns it off, `Any` lets anyone join,
    /// `Administrator` makes them ask. Turning it on makes a password if there is none.
    InviteLinkAccess(AccessRequired),
    /// A new password: the links given out so far stop working.
    ResetInviteLink,
    /// Lets someone in who asked to join.
    ApproveRequest(Aci),
    /// Turns their request down.
    DenyRequest(Aci),
}

/// How [`Manager::join_group`] went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupJoin {
    /// We are in; the members were told at this timestamp.
    Joined { timestamp: u64 },
    /// An administrator has to let us in. Meanwhile the group is stored with what the link
    /// shows of it, and us among its requesting members.
    Requested,
}

#[cfg(test)]
mod invitation_tests {
    use super::*;
    use crate::model::{
        groups::{Group, PendingMember},
        ServiceIdType,
    };

    fn pending(uuid: Uuid, service_id_type: ServiceIdType) -> PendingMember {
        PendingMember {
            uuid,
            service_id_type,
            role: libsignal_service::groups_v2::Role::Default,
            added_by_aci: Aci::from(Uuid::from_u128(9)),
            timestamp: 0,
        }
    }

    #[test]
    fn a_change_is_told_to_members_and_invitees_but_not_us() {
        let aci = Aci::from(Uuid::from_u128(1));
        let pni = libsignal_service::protocol::Pni::from(Uuid::from_u128(2));
        let member = |n| crate::model::groups::Member {
            aci: Aci::from(Uuid::from_u128(n)),
            role: libsignal_service::groups_v2::Role::Default,
            profile_key: ProfileKey::create([0; 32]),
            joined_at_revision: 0,
            label: None,
            label_emoji: None,
        };
        let group = Group {
            title: String::new(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 0,
            members: vec![member(1), member(3)],
            pending_members: vec![
                pending(Uuid::from_u128(2), ServiceIdType::PhoneNumberIdentity),
                pending(Uuid::from_u128(4), ServiceIdType::PhoneNumberIdentity),
                pending(Uuid::from_u128(3), ServiceIdType::AccountIdentity),
            ],
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
            announcements_only: false,
            terminated: false,
        };
        assert_eq!(
            told_of_changes(&group, aci, pni),
            vec![
                ServiceId::Aci(Aci::from(Uuid::from_u128(3))),
                ServiceId::Pni(libsignal_service::protocol::Pni::from(Uuid::from_u128(4))),
            ]
        );
    }

    #[test]
    fn finds_our_invitation_by_either_identity() {
        let aci = Aci::from(Uuid::from_u128(1));
        let pni = libsignal_service::protocol::Pni::from(Uuid::from_u128(2));
        let group = |pending_members| Group {
            title: String::new(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 0,
            members: vec![],
            pending_members,
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
            announcements_only: false,
            terminated: false,
        };
        assert_eq!(invited_as(&group(vec![]), aci, pni), None);
        let by_aci = group(vec![pending(
            Uuid::from_u128(1),
            ServiceIdType::AccountIdentity,
        )]);
        assert_eq!(invited_as(&by_aci, aci, pni), Some(ServiceId::Aci(aci)));
        let by_pni = group(vec![pending(
            Uuid::from_u128(2),
            ServiceIdType::PhoneNumberIdentity,
        )]);
        assert_eq!(invited_as(&by_pni, aci, pni), Some(ServiceId::Pni(pni)));
        // Our ACI's UUID as someone's PNI (or the other way round) isn't us.
        let mixed = group(vec![
            pending(Uuid::from_u128(1), ServiceIdType::PhoneNumberIdentity),
            pending(Uuid::from_u128(3), ServiceIdType::AccountIdentity),
        ]);
        assert_eq!(invited_as(&mixed, aci, pni), None);
    }
}

/// Someone who wrote to our PNI gets our PNI signature with what we send, until their delivery
/// receipt says they took a message from our ACI, as Signal-Desktop does.
pub(super) fn note_pni_signature(
    to: &std::sync::Mutex<std::collections::HashSet<ServiceId>>,
    content: &Content,
) {
    use libsignal_service::protocol::ServiceIdKind;
    let sender = content.metadata.sender;
    if sender.kind() != ServiceIdKind::Aci {
        return;
    }
    let to_our_pni = content.metadata.destination.kind() == ServiceIdKind::Pni;
    let delivered = matches!(
        &content.body,
        ContentBody::ReceiptMessage(receipt)
            if receipt.r#type() == libsignal_service::proto::receipt_message::Type::Delivery
    );
    let mut to = to.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if to_our_pni && !delivered {
        to.insert(sender);
    } else if delivered {
        to.remove(&sender);
    }
}

/// Stories are stored without their sender, and the server checks no access key for them.
fn story_access(
    content_body: &ContentBody,
    sender_certificate: &SenderCertificate,
) -> Option<UnidentifiedAccess> {
    matches!(content_body, ContentBody::StoryMessage(_)).then(|| UnidentifiedAccess {
        key: vec![0; 16],
        certificate: sender_certificate.clone(),
    })
}
