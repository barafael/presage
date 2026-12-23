use crate::manager::Kept;
use libsignal_service::{
    prelude::Content,
    proto::DecryptionErrorMessage,
    protocol::{DeviceId, ServiceId, SignalProtocolError},
};

#[derive(Debug)]
pub enum Received {
    /// when the receive loop is empty, happens when opening the websocket for the first time
    /// once you're done synchronizing all pending messages for this registered client.
    QueueEmpty,

    /// Failed to decrypt a message; `sender_device` and `timestamp` name it as a retry receipt
    /// does. A session reset may fix it, unless the error is [`SignalProtocolError::DuplicatedMessage`].
    DecryptionError {
        sender: ServiceId,
        sender_device: DeviceId,
        timestamp: u64,
        error: SignalProtocolError,
    },

    /// One of the sender's devices failed to decrypt a message of ours: a retry receipt, which
    /// names the message by its timestamp. Signal's clients resend it to that device.
    RetryReceipt {
        sender: ServiceId,
        sender_device: DeviceId,
        message: DecryptionErrorMessage,
    },

    /// Incoming decrypted message with metadata and content, and what was kept of it.
    Content { content: Box<Content>, kept: Kept },

    /// A sticker pack installed on another device (announced in a sync message, which comes as
    /// [`Received::Content`] first) has been downloaded and stored: it can be listed now.
    StickerPackInstalled {
        pack_id: Vec<u8>,
    },

    /// Changes to a group that no message told of, oldest first.
    MissedGroupChanges {
        master_key: [u8; 32],
        changes: Vec<MissedGroupChange>,
    },
}

/// A group change no message told of.
#[derive(Debug, Clone)]
pub struct MissedGroupChange {
    pub changes: libsignal_service::groups_v2::GroupChanges,
    pub signed: libsignal_service::proto::GroupChange,
}
