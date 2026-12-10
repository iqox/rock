pub mod auth;
pub mod batch;
pub mod catalog;
pub mod cipher;
pub mod inventory;
pub mod item;
pub mod multiplayer;
pub mod nbt;
pub mod packet;
pub mod session;

use bytes::BytesMut;
use thiserror::Error;

use crate::wire::{Reader, WireError, write_var_u32};

pub const PROTOCOL_VERSION: i32 = 2259;
pub const BEDROCK_VERSION: &str = "1.26.70";

pub mod packet_id {
    pub const LOGIN: u16 = 1;
    pub const PLAY_STATUS: u16 = 2;
    pub const SERVER_TO_CLIENT_HANDSHAKE: u16 = 3;
    pub const CLIENT_TO_SERVER_HANDSHAKE: u16 = 4;
    pub const DISCONNECT: u16 = 5;
    pub const RESOURCE_PACKS_INFO: u16 = 6;
    pub const RESOURCE_PACK_STACK: u16 = 7;
    pub const RESOURCE_PACK_CLIENT_RESPONSE: u16 = 8;
    pub const TEXT: u16 = 9;
    pub const START_GAME: u16 = 11;
    pub const ADD_PLAYER: u16 = 12;
    pub const REMOVE_ACTOR: u16 = 14;
    pub const MOB_EQUIPMENT: u16 = 31;
    pub const MOB_ARMOUR_EQUIPMENT: u16 = 32;
    pub const INTERACT: u16 = 33;
    pub const MOVE_PLAYER: u16 = 19;
    pub const UPDATE_BLOCK: u16 = 21;
    pub const LEVEL_EVENT: u16 = 25;
    pub const UPDATE_ATTRIBUTES: u16 = 29;
    pub const CONTAINER_OPEN: u16 = 46;
    pub const CONTAINER_CLOSE: u16 = 47;
    pub const INVENTORY_CONTENT: u16 = 49;
    pub const INVENTORY_TRANSACTION: u16 = 30;
    pub const SET_ACTOR_DATA: u16 = 39;
    pub const ANIMATE: u16 = 44;
    pub const LEVEL_CHUNK: u16 = 58;
    pub const PLAYER_LIST: u16 = 63;
    pub const REQUEST_CHUNK_RADIUS: u16 = 69;
    pub const CHUNK_RADIUS_UPDATED: u16 = 70;
    pub const SET_LOCAL_PLAYER_AS_INITIALISED: u16 = 113;
    pub const NETWORK_CHUNK_PUBLISHER_UPDATE: u16 = 121;
    pub const BIOME_DEFINITION_LIST: u16 = 122;
    pub const LEVEL_SOUND_EVENT: u16 = 123;
    pub const NETWORK_SETTINGS: u16 = 143;
    pub const PLAYER_AUTH_INPUT: u16 = 144;
    pub const ITEM_STACK_REQUEST: u16 = 147;
    pub const ITEM_STACK_RESPONSE: u16 = 148;
    pub const CREATIVE_CONTENT: u16 = 145;
    pub const ITEM_REGISTRY: u16 = 162;
    pub const UPDATE_ABILITIES: u16 = 187;
    pub const REQUEST_NETWORK_SETTINGS: u16 = 193;
    pub const JIGSAW_STRUCTURE_DATA: u16 = 313;
    pub const VOXEL_SHAPES: u16 = 337;
}

#[derive(Debug, Error)]
pub enum BedrockError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("batch exceeded size or packet count limit")]
    BatchLimitExceeded,
    #[error("batch decompression failed")]
    DecompressFailed,
    #[error("encrypted batch too short")]
    CiphertextTooShort,
    #[error("encrypted batch checksum mismatch")]
    TamperedCiphertext,
    #[error("invalid login payload: {0}")]
    InvalidLogin(String),
    #[error("nbt nesting depth exceeded 512")]
    NbtDepthExceeded,
    #[error("malformed bedrock packet: {0}")]
    MalformedPacket(&'static str),
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BatchFraming {
    pub prefix_0xfe: bool,
    pub compressed: bool,
}

/// 14-bit Bedrock packet header (`id | sender_sub << 10 | target_sub << 12`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PacketHeader {
    pub id: u16,
    pub sender_sub: u8,
    pub target_sub: u8,
}

impl PacketHeader {
    #[must_use]
    pub const fn new(id: u16) -> Self {
        Self {
            id: id & 0x3FF,
            sender_sub: 0,
            target_sub: 0,
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let raw = r.read_var_u32()?;
        Ok(Self {
            id: (raw & 0x3FF) as u16,
            sender_sub: ((raw >> 10) & 0x03) as u8,
            target_sub: ((raw >> 12) & 0x03) as u8,
        })
    }

    pub fn encode(self, dst: &mut BytesMut) {
        let raw = u32::from(self.id & 0x3FF)
            | (u32::from(self.sender_sub & 0x03) << 10)
            | (u32::from(self.target_sub & 0x03) << 12);
        write_var_u32(dst, raw);
    }
}
