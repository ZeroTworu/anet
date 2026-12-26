//! The keys of a connection by epoch: which ones to use, and how long (RFC 9147 sections 4.2,
//! 4.5.3 and 6.1).

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod keys_test;

use super::RecordNumber;
use super::cipher_suite::CipherSuite13;
use super::header::{FirstRecord, RecordHeader, epoch_matches, plaintext_header};
use super::protection::{EpochKeys, is_valid_ciphertext_len, split_inner_plaintext};
use crate::alert::{AlertDescription, ProtocolError};
use crate::content::ContentType;
use crypto::{RTCCrypto, SecretVec};
use shared::error::{Error, Result};
use shared::replay_detector::{ReplayDetector, SlidingWindowDetector};
use std::time::{Duration, Instant};

pub(crate) const EPOCH_PLAINTEXT: u64 = 0;
pub(crate) const EPOCH_HANDSHAKE: u64 = 2;
/// The first epoch for application data. A KeyUpdate goes to the next one.
pub(crate) const EPOCH_APPLICATION: u64 = 3;

/// How long a packet may be on its way: the default of TCP (RFC 793, for RFC 9147 section 4.2.1).
pub(crate) const MAX_SEGMENT_LIFETIME: Duration = Duration::from_secs(120);

/// The last epoch that a sender may use (RFC 9147 section 8).
const MAX_WRITE_EPOCH: u64 = (1 << 48) - 1;

/// When to update the write keys, for the suites with a limit. It is well below that limit, as
/// the update takes time.
const KEY_UPDATE_AFTER_SEALED: u64 = 1 << 23;

/// How many records may fail to decrypt with a key (RFC 9147 section 4.5.3).
const MAX_FAILED: u64 = 1 << 36;
/// When to ask the peer for new keys because of that.
const KEY_UPDATE_AFTER_FAILED: u64 = 1 << 35;

/// Read keys go when they are this many epochs old, so that the two bits of the epoch in a
/// record are enough to tell them apart.
const MAX_READ_EPOCH_AGE: u64 = 3;

struct WriteEpoch {
    keys: EpochKeys,
    /// The number of the next record, or `None` if all are used.
    next_sequence_number: Option<u64>,
    sealed: u64,
    max_sealed: u64,
}

struct ReadEpoch {
    keys: EpochKeys,
    /// The highest sequence number that was decrypted.
    highest: Option<u64>,
    replay: SlidingWindowDetector,
    failed: u64,
    /// When the keys are dropped.
    expires: Option<Instant>,
}

/// A decrypted record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Opened<'a> {
    pub(crate) number: RecordNumber,
    pub(crate) content_type: ContentType,
    pub(crate) content: &'a [u8],
}

/// Why a record gives no content.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// It is damaged, forged or came twice. Has to be ignored (RFC 9147 section 4.5.2).
    Dropped,
    /// There are no keys for its epoch. It may be of the next one.
    NoKeys,
    /// Too many records of the current epoch could not be decrypted. The connection has to be
    /// closed (RFC 9147 section 4.5.3).
    TooManyFailures,
    /// The peer made a wrong record.
    Protocol(ProtocolError),
}

/// The keys of both directions, and the record numbers.
pub(crate) struct TrafficKeys {
    /// The next number in epoch 0, which has no keys.
    next_plaintext_number: u64,
    /// By epoch. The last one is the current one. There are older ones only while something sent
    /// with them may have to be sent again.
    write: Vec<WriteEpoch>,
    /// By epoch. The last one is the current one.
    read: Vec<ReadEpoch>,
    /// The secrets of the current epochs, for the next ones.
    write_secret: Option<(CipherSuite13, SecretVec)>,
    read_secret: Option<(CipherSuite13, SecretVec)>,
    replay_window: usize,
}

impl TrafficKeys {
    pub(crate) fn new(replay_window: usize) -> Self {
        Self {
            next_plaintext_number: 0,
            write: vec![],
            read: vec![],
            write_secret: None,
            read_secret: None,
            replay_window,
        }
    }

    /// The epoch of what is sent for the first time.
    pub(crate) fn write_epoch(&self) -> u64 {
        self.write
            .last()
            .map_or(EPOCH_PLAINTEXT, |current| current.keys.epoch)
    }

    pub(crate) fn read_epoch(&self) -> u64 {
        self.read
            .last()
            .map_or(EPOCH_PLAINTEXT, |current| current.keys.epoch)
    }

    /// Adds the write keys of the next epoch. Those before it stay.
    pub(crate) fn install_write(
        &mut self,
        crypto: &dyn RTCCrypto,
        suite: CipherSuite13,
        epoch: u64,
        traffic_secret: SecretVec,
    ) -> Result<()> {
        debug_assert!(epoch > self.write_epoch());
        self.write.push(WriteEpoch {
            keys: EpochKeys::new(crypto, suite, epoch, &traffic_secret)?,
            next_sequence_number: Some(0),
            sealed: 0,
            max_sealed: suite.max_sealed,
        });
        self.write_secret = Some((suite, traffic_secret));
        Ok(())
    }

    /// Adds the read keys of the next epoch. Those before it stay, unless they are too old.
    pub(crate) fn install_read(
        &mut self,
        crypto: &dyn RTCCrypto,
        suite: CipherSuite13,
        epoch: u64,
        traffic_secret: SecretVec,
    ) -> Result<()> {
        debug_assert!(epoch > self.read_epoch());
        self.read.push(ReadEpoch {
            keys: EpochKeys::new(crypto, suite, epoch, &traffic_secret)?,
            highest: None,
            replay: SlidingWindowDetector::new(self.replay_window, u64::MAX),
            failed: 0,
            expires: None,
        });
        self.read
            .retain(|old| old.keys.epoch.saturating_add(MAX_READ_EPOCH_AGE) > epoch);
        self.read_secret = Some((suite, traffic_secret));
        Ok(())
    }

    /// Whether [`Self::update_write`] can still be done.
    pub(crate) fn can_update_write(&self) -> bool {
        self.write_epoch() < MAX_WRITE_EPOCH
    }

    /// Goes to the next write epoch. Has to wait until our KeyUpdate and everything before it are
    /// acknowledged, so the older keys are not needed any more.
    ///
    /// # Errors
    ///
    /// Fails if there are no more epochs, or if no keys were installed.
    pub(crate) fn update_write(&mut self, crypto: &dyn RTCCrypto) -> Result<()> {
        let Some((suite, secret)) = &self.write_secret else {
            return Err(no_keys(self.write_epoch()));
        };
        if !self.can_update_write() {
            return Err(Error::ErrSequenceNumberOverflow);
        }
        let (suite, epoch) = (*suite, self.write_epoch() + 1);
        let next = suite.kdf.next_traffic_secret(crypto, secret)?;
        self.install_write(crypto, suite, epoch, next)?;
        self.write.retain(|old| old.keys.epoch == epoch);
        Ok(())
    }

    /// Goes to the next read epoch, after a KeyUpdate of the peer.
    ///
    /// # Errors
    ///
    /// Fails if there are no more epochs, or if no keys were installed.
    pub(crate) fn update_read(&mut self, crypto: &dyn RTCCrypto) -> Result<()> {
        let Some((suite, secret)) = &self.read_secret else {
            return Err(no_keys(self.read_epoch()));
        };
        let epoch = self
            .read_epoch()
            .checked_add(1)
            .ok_or(Error::ErrSequenceNumberOverflow)?;
        let suite = *suite;
        let next = suite.kdf.next_traffic_secret(crypto, secret)?;
        self.install_read(crypto, suite, epoch, next)
    }

    /// Drops the write keys of an epoch, when nothing sent with them is sent again.
    pub(crate) fn drop_write(&mut self, epoch: u64) {
        self.write.retain(|keys| keys.keys.epoch != epoch);
    }

    /// Drops the read keys of an epoch.
    pub(crate) fn drop_read(&mut self, epoch: u64) {
        self.read.retain(|keys| keys.keys.epoch != epoch);
    }

    /// Drops the read keys of an epoch at `deadline`.
    pub(crate) fn expire_read(&mut self, epoch: u64, deadline: Instant) {
        for keys in &mut self.read {
            if keys.keys.epoch == epoch {
                keys.expires = Some(deadline);
            }
        }
    }

    /// When the next keys are to be dropped.
    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        self.read.iter().filter_map(|keys| keys.expires).min()
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.read
            .retain(|keys| keys.expires.is_none_or(|expires| now < expires));
    }

    /// Whether the current write keys have encrypted so much that they should be updated.
    pub(crate) fn is_write_update_due(&self) -> bool {
        self.write.last().is_some_and(|current| {
            current.max_sealed != u64::MAX && current.sealed >= KEY_UPDATE_AFTER_SEALED
        })
    }

    /// Whether so many records have failed with the current read keys that the peer should be
    /// asked for new ones.
    pub(crate) fn is_read_update_due(&self) -> bool {
        self.read
            .last()
            .is_some_and(|current| current.failed >= KEY_UPDATE_AFTER_FAILED)
    }

    /// Moves the counters of the current keys close to where an update is due.
    #[cfg(test)]
    pub(crate) fn almost_use_up(&mut self) {
        if let Some(write) = self.write.last_mut() {
            write.sealed = KEY_UPDATE_AFTER_SEALED - 2;
        }
        if let Some(read) = self.read.last_mut() {
            read.failed = KEY_UPDATE_AFTER_FAILED - 2;
        }
    }

    /// The number of the next plaintext record.
    pub(crate) fn next_plaintext_number(&self) -> u64 {
        self.next_plaintext_number
    }

    /// Makes a record with the next number of `epoch`.
    ///
    /// # Errors
    ///
    /// Fails if the content is too long, there are no keys for the epoch, or they have reached a
    /// limit.
    pub(crate) fn seal(
        &mut self,
        epoch: u64,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<(RecordNumber, Vec<u8>)> {
        if epoch == EPOCH_PLAINTEXT {
            let sequence_number = self.next_plaintext_number;
            if content.len() > super::MAX_CONTENT_LENGTH {
                return Err(Error::ErrPacketTooBig);
            }
            let header = plaintext_header(content_type, sequence_number, content.len())?;
            self.next_plaintext_number += 1;
            let number = RecordNumber {
                epoch,
                sequence_number,
            };
            return Ok((number, [&header, content].concat()));
        }

        let write = self
            .write
            .iter_mut()
            .find(|write| write.keys.epoch == epoch)
            .ok_or_else(|| no_keys(epoch))?;
        let Some(sequence_number) = write
            .next_sequence_number
            .filter(|_| write.sealed < write.max_sealed)
        else {
            return Err(Error::ErrSequenceNumberOverflow);
        };
        let record = write.keys.seal(sequence_number, content_type, content)?;
        write.next_sequence_number = sequence_number.checked_add(1);
        write.sealed += 1;
        let number = RecordNumber {
            epoch,
            sequence_number,
        };
        Ok((number, record))
    }

    /// Decrypts a DTLSCiphertext record in place. `first` is what [`FirstRecord::parse`] gave for
    /// `record`, which may have more after it.
    pub(crate) fn open<'a>(
        &mut self,
        now: Instant,
        first: &FirstRecord,
        record: &'a mut [u8],
    ) -> std::result::Result<Opened<'a>, OpenError> {
        let RecordHeader::Ciphertext(header) = first.header else {
            return Err(OpenError::Dropped);
        };
        let record = record.get_mut(..first.len()).ok_or(OpenError::Dropped)?;
        if !is_valid_ciphertext_len(first.body_len) {
            return Err(OpenError::Dropped);
        }
        self.handle_timeout(now);

        // The current epoch, or the newest one before it that fits (RFC 9147 section 4.2.2).
        let current = self.read_epoch();
        let read = self
            .read
            .iter_mut()
            .rfind(|read| epoch_matches(read.keys.epoch, header.epoch_bits))
            .ok_or(OpenError::NoKeys)?;
        let epoch = read.keys.epoch;

        let Some((sequence_number, inner)) =
            read.keys
                .open(header, first.header_len, read.highest, record)
        else {
            read.failed += 1;
            if read.failed >= MAX_FAILED {
                if epoch == current {
                    return Err(OpenError::TooManyFailures);
                }
                self.drop_read(epoch);
            }
            return Err(OpenError::Dropped);
        };
        // Only now, as a forged record must not move the window, and the time that the check
        // takes would tell about the encrypted number (RFC 9147 section 4.5.1).
        if !read.replay.check(sequence_number) {
            return Err(OpenError::Dropped);
        }
        read.replay.accept();
        read.highest = read.highest.max(Some(sequence_number));

        self.expire_older_read(now, epoch);
        let (content_type, content) = split_inner_plaintext(inner).map_err(OpenError::Protocol)?;
        if content_type == ContentType::ApplicationData && epoch == EPOCH_HANDSHAKE {
            return Err(OpenError::Protocol(ProtocolError::new(
                AlertDescription::UnexpectedMessage,
                "application data with handshake keys",
            )));
        }
        Ok(Opened {
            number: RecordNumber {
                epoch,
                sequence_number,
            },
            content_type,
            content,
        })
    }

    /// Once the peer uses new application keys, the older ones are kept only for records that are
    /// late (RFC 9147 sections 4.2.1 and 8).
    fn expire_older_read(&mut self, now: Instant, used: u64) {
        for old in &mut self.read {
            if (EPOCH_APPLICATION..used).contains(&old.keys.epoch) && old.expires.is_none() {
                old.expires = now.checked_add(MAX_SEGMENT_LIFETIME);
            }
        }
    }
}

fn no_keys(epoch: u64) -> Error {
    Error::Other(format!("no keys for epoch {epoch}"))
}
