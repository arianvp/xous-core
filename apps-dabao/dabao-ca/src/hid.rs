//! The part of CTAPHID (CTAP 2.1, 11.2.9) that the CA needs: INIT, PING, and CBOR messages.

const PACKET_LENGTH: usize = 64;
const INIT_DATA: usize = PACKET_LENGTH - 7;
const CONTINUATION_DATA: usize = PACKET_LENGTH - 5;
pub const MAX_MESSAGE_LENGTH: usize = INIT_DATA + 128 * CONTINUATION_DATA;

const BROADCAST: [u8; 4] = [0xFF; 4];
const PING: u8 = 0x01;
const INIT: u8 = 0x06;
pub const CBOR: u8 = 0x10;
const CANCEL: u8 = 0x11;
const ERROR: u8 = 0x3F;

const ERR_INVALID_CMD: u8 = 0x01;
const ERR_INVALID_LEN: u8 = 0x03;
const ERR_INVALID_SEQ: u8 = 0x04;
const ERR_CHANNEL_BUSY: u8 = 0x06;
const ERR_INVALID_CHANNEL: u8 = 0x0B;

const CAPABILITY_CBOR: u8 = 0x04;
const CAPABILITY_NMSG: u8 = 0x08;

pub type Packet = [u8; PACKET_LENGTH];

pub struct Message {
    pub cid: [u8; 4],
    pub command: u8,
    pub payload: Vec<u8>,
}

struct Partial {
    message: Message,
    length: usize,
    sequence: u8,
}

#[derive(Default)]
pub struct Channels {
    allocated: u32,
    partial: Option<Partial>,
}

impl Channels {
    /// Takes a packet, and returns a complete CBOR message, or the packets to answer with.
    pub fn receive(&mut self, packet: &Packet) -> Result<Option<Message>, Vec<Packet>> {
        let cid: [u8; 4] = packet[..4].try_into().unwrap();
        if packet[4] & 0x80 == 0 {
            return self.continuation(cid, packet[4], &packet[5..]);
        }
        let command = packet[4] & 0x7F;
        let length = u16::from_be_bytes([packet[5], packet[6]]) as usize;
        let data = &packet[7..];
        if command == INIT {
            return Err(self.init(cid, length, data));
        }
        if cid == BROADCAST || cid == [0; 4] || u32::from_be_bytes(cid) > self.allocated {
            return Err(error(cid, ERR_INVALID_CHANNEL));
        }
        if command == CANCEL {
            return Ok(None);
        }
        if let Some(partial) = &self.partial {
            if partial.message.cid != cid {
                return Err(error(cid, ERR_CHANNEL_BUSY));
            }
        }
        if length > MAX_MESSAGE_LENGTH {
            self.partial = None;
            return Err(error(cid, ERR_INVALID_LEN));
        }
        let payload = data[..length.min(INIT_DATA)].to_vec();
        self.partial = Some(Partial { message: Message { cid, command, payload }, length, sequence: 0 });
        self.complete()
    }

    fn continuation(&mut self, cid: [u8; 4], sequence: u8, data: &[u8]) -> Result<Option<Message>, Vec<Packet>> {
        let Some(partial) = &mut self.partial else {
            return Ok(None);
        };
        if partial.message.cid != cid {
            return Err(error(cid, ERR_CHANNEL_BUSY));
        }
        if sequence != partial.sequence {
            self.partial = None;
            return Err(error(cid, ERR_INVALID_SEQ));
        }
        partial.sequence += 1;
        let missing = partial.length - partial.message.payload.len();
        partial.message.payload.extend_from_slice(&data[..missing.min(CONTINUATION_DATA)]);
        self.complete()
    }

    fn complete(&mut self) -> Result<Option<Message>, Vec<Packet>> {
        match &self.partial {
            Some(partial) if partial.message.payload.len() == partial.length => {}
            _ => return Ok(None),
        }
        let message = self.partial.take().unwrap().message;
        match message.command {
            CBOR => Ok(Some(message)),
            PING => Err(packets(message.cid, PING, &message.payload)),
            _ => Err(error(message.cid, ERR_INVALID_CMD)),
        }
    }

    fn init(&mut self, cid: [u8; 4], length: usize, data: &[u8]) -> Vec<Packet> {
        if length != 8 {
            return error(cid, ERR_INVALID_LEN);
        }
        let channel = if cid == BROADCAST {
            self.allocated += 1;
            self.allocated.to_be_bytes()
        } else {
            if self.partial.as_ref().is_some_and(|partial| partial.message.cid == cid) {
                self.partial = None;
            }
            cid
        };
        let mut response = data[..8].to_vec();
        response.extend_from_slice(&channel);
        response.extend_from_slice(&[2, 0, 1, 0, CAPABILITY_CBOR | CAPABILITY_NMSG]);
        packets(cid, INIT, &response)
    }
}

/// Splits a response into packets.
pub fn packets(cid: [u8; 4], command: u8, payload: &[u8]) -> Vec<Packet> {
    let mut packets = Vec::new();
    let mut packet = [0; PACKET_LENGTH];
    packet[..4].copy_from_slice(&cid);
    packet[4] = command | 0x80;
    packet[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let (first, rest) = payload.split_at(payload.len().min(INIT_DATA));
    packet[7..7 + first.len()].copy_from_slice(first);
    packets.push(packet);
    for (sequence, chunk) in rest.chunks(CONTINUATION_DATA).enumerate() {
        let mut packet = [0; PACKET_LENGTH];
        packet[..4].copy_from_slice(&cid);
        packet[4] = sequence as u8;
        packet[5..5 + chunk.len()].copy_from_slice(chunk);
        packets.push(packet);
    }
    packets
}

fn error(cid: [u8; 4], code: u8) -> Vec<Packet> {
    packets(cid, ERROR, &[code])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init(channels: &mut Channels) -> [u8; 4] {
        let mut packet = [0; PACKET_LENGTH];
        packet[..4].copy_from_slice(&BROADCAST);
        packet[4] = INIT | 0x80;
        packet[6] = 8;
        packet[7..15].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let response = channels.receive(&packet).err().unwrap();
        assert_eq!(response[0][7..15], [1, 2, 3, 4, 5, 6, 7, 8]);
        response[0][15..19].try_into().unwrap()
    }

    #[test]
    fn assembles_what_it_splits() {
        let mut channels = Channels::default();
        let cid = init(&mut channels);
        let payload: Vec<u8> = (0..3000).map(|i| i as u8).collect();
        let mut received = None;
        for packet in packets(cid, CBOR, &payload) {
            received = channels.receive(&packet).ok().unwrap();
        }
        let message = received.unwrap();
        assert_eq!((message.cid, message.command, message.payload), (cid, CBOR, payload));
    }

    #[test]
    fn rejects_unallocated_channels() {
        let mut channels = Channels::default();
        let response = channels.receive(&packets([0, 0, 0, 1], CBOR, &[0x60])[0]).err().unwrap();
        assert_eq!(response[0][4..8], [ERROR | 0x80, 0, 1, ERR_INVALID_CHANNEL]);
    }
}
