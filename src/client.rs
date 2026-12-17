//! The client state machine.
//!
//! Same rule as the translator: the host owns time, randomness and I/O. The
//! host feeds ciphertext in, takes ciphertext out, and the handshake happens
//! between those two calls.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::handshake::{self, CLIENT_HELLO, FINISHED, KEY_UPDATE, SERVER_HELLO};
use crate::keys::{Hash, Schedule};
use crate::record::{Records, ALERT, APPLICATION, CHANGE_CIPHER_SPEC, HANDSHAKE};
use crate::suite::Suite;
use crate::verify::{self, Verifier};
use crate::Error;

/// How much plaintext the client will hold for a host that has not read it.
///
/// The queue exists between a `feed` and the host's `take_app`, so this is more
/// than a feed's worth of records by two orders of magnitude: 512 records of
/// the largest legal size. It is a bound, not a buffer size, and reaching it is
/// the client giving up rather than growing while nothing reads it.
pub const APP_QUEUE_CAP: usize = 8 * 1024 * 1024;

/// Where randomness and the clock come from. The browser supplies both from
/// JavaScript; a test supplies them from the OS.
pub trait Source: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
    fn now_millis(&self) -> u64;
}

pub struct Config {
    pub host: String,
    pub alpn: Vec<String>,
    pub source: Arc<dyn Source>,
    pub verifier: Arc<dyn Verifier>,
}

impl Config {
    pub fn new(host: &str, source: Arc<dyn Source>, verifier: Arc<dyn Verifier>) -> Self {
        Self {
            host: host.to_string(),
            alpn: vec!["http/1.1".to_string()],
            source,
            verifier,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Handshaking,
    Established,
    Closed,
    Failed,
}

/// The server's half of a TLS 1.3 handshake, in the order RFC 8446 §4.4 puts
/// it. Each phase names the one message the server may send next; a second
/// ServerHello, a Certificate before EncryptedExtensions, or a Finished while
/// the peer has proved nothing is not a state the client can be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitingServerHello,
    AwaitingEncryptedExtensions,
    AwaitingCertificate,
    /// The certificate arrived and the verifier accepted it.
    AwaitingCertificateVerify,
    AwaitingFinished,
    Complete,
}

pub struct Client {
    config: Config,
    records: Records,
    schedule: Schedule,
    transcript: Sha256,
    ephemeral: StaticSecret,
    session_id: [u8; 32],
    suite: Option<Suite>,
    phase: Phase,
    alpn: Option<Vec<u8>>,
    chain: Vec<Vec<u8>>,
    staple: Option<Vec<u8>>,
    messages: Vec<u8>,
    input: Vec<u8>,
    output: Vec<u8>,
    app: Vec<u8>,
    state: State,
    error: Option<Error>,
}

impl Client {
    pub fn new(config: Config) -> Self {
        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        let mut secret = [0u8; 32];
        config.source.fill(&mut random);
        config.source.fill(&mut session_id);
        config.source.fill(&mut secret);
        let ephemeral = StaticSecret::from(secret);
        let public = PublicKey::from(&ephemeral).to_bytes();
        let hello =
            handshake::client_hello(&config.host, &random, &session_id, &public, &config.alpn);

        let mut client = Client {
            config,
            records: Records::new(),
            schedule: Schedule::new(),
            transcript: Sha256::new(),
            ephemeral,
            session_id,
            suite: None,
            phase: Phase::AwaitingServerHello,
            alpn: None,
            chain: Vec::new(),
            staple: None,
            messages: Vec::new(),
            input: Vec::new(),
            output: Vec::new(),
            app: Vec::new(),
            state: State::Handshaking,
            error: None,
        };
        client.transcript.update(&hello);
        client
            .records
            .seal_plain(HANDSHAKE, &hello, &mut client.output);
        client
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The chain the server presented, as DER. Diagnostics for the host: a
    /// browser path can say which certificate was refused rather than only
    /// that one was.
    pub fn peer_chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The OCSP response the server stapled, as DER, when it sent one. A host
    /// can report what the CA said instead of only that it was believed.
    pub fn staple(&self) -> Option<&[u8]> {
        self.staple.as_deref()
    }

    pub fn error(&self) -> Option<&Error> {
        self.error.as_ref()
    }

    /// The protocol ALPN settled on, once the server has said which one it
    /// selected. `None` until then, and for a client configured with no
    /// protocols to offer.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    pub fn take_app(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.app)
    }

    /// Queues application data and exposes it as records in `take_output`.
    pub fn write(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        if self.state != State::Established {
            return Err(Error::new(80, "the handshake is not finished"));
        }
        match self.records.seal(APPLICATION, plaintext, &mut self.output) {
            Ok(()) => Ok(()),
            // Data that could not be sealed is data the peer will never read
            // intact: the connection ends rather than carrying on as if it
            // had been sent.
            Err(error) => Err(self.abort(error)),
        }
    }

    pub fn close(&mut self) {
        if self.state == State::Established {
            if let Err(error) = self.records.seal(ALERT, &[0, 0], &mut self.output) {
                self.abort(error);
                return;
            }
        }
        self.state = State::Closed;
    }

    /// Consumes ciphertext from the server. Stops at the first complete record
    /// it cannot process, which is how a partially arrived record is handled:
    /// the caller feeds the rest later.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        // A failed handshake is final. Feeding the rest of it anyway used to
        // let a later, well-ordered run of messages move a Failed client to
        // Established, which is not a state a connection that never
        // authenticated the peer may reach.
        if self.state == State::Failed {
            if let Some(error) = self.error.clone() {
                return Err(error);
            }
        }
        self.input.extend_from_slice(bytes);
        loop {
            match self.record() {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                // A bad record, a failed handshake message or an untrusted
                // chain all leave the client in one state: failed, with the
                // reason kept for whoever asks and sent to the peer.
                Err(error) => return Err(self.abort(error)),
            }
        }
    }

    /// One record, if a whole one is buffered. `false` means "not yet".
    fn record(&mut self) -> Result<bool, Error> {
        if self.state == State::Closed {
            // RFC 8446 §6.1: everything after a closure alert is ignored. It is
            // not decrypted either — nothing it says can matter, and a record
            // that failed authentication must not turn a closed connection into
            // a failed one.
            self.input.clear();
            return Ok(false);
        }
        if !Records::is_complete(&self.input) {
            return Ok(false);
        }
        let Some((kind, body, used)) = self.records.open(&self.input)? else {
            return Ok(false);
        };
        self.input.drain(..used);
        match kind {
            HANDSHAKE => {
                self.messages.extend_from_slice(&body);
                self.drain_messages()?;
            }
            APPLICATION => {
                if self.app.len() + body.len() > APP_QUEUE_CAP {
                    return Err(Error::new(80, "the application queue is over its cap"));
                }
                self.app.extend_from_slice(&body)
            }
            ALERT => {
                // Two bytes: the level, then the description. Only the
                // description says what happened, and close_notify is the
                // server ending the connection, which is not a failure.
                let description = body
                    .get(1)
                    .copied()
                    .ok_or_else(|| Error::new(10, "an alert without a description"))?;
                if description == 0 {
                    self.state = State::Closed;
                } else {
                    let error = Error::new(description, "the server sent an alert");
                    self.state = State::Failed;
                    self.error = Some(error.clone());
                    return Err(error);
                }
            }
            CHANGE_CIPHER_SPEC => {}
            _ => return Err(Error::new(10, "unexpected record type")),
        }
        Ok(true)
    }

    fn drain_messages(&mut self) -> Result<(), Error> {
        while self.messages.len() >= 4 {
            let len = ((self.messages[1] as usize) << 16)
                | ((self.messages[2] as usize) << 8)
                | self.messages[3] as usize;
            if self.messages.len() < 4 + len {
                return Ok(());
            }
            let message: Vec<u8> = self.messages.drain(..4 + len).collect();
            let kind = message[0];
            let body = message[4..].to_vec();
            self.on_message(kind, &message, &body)?;
        }
        Ok(())
    }

    fn on_message(&mut self, kind: u8, message: &[u8], body: &[u8]) -> Result<(), Error> {
        if kind == CLIENT_HELLO {
            return Err(Error::new(10, "server echoed a ClientHello"));
        }
        match kind {
            SERVER_HELLO => self.on_server_hello(message, body),
            handshake::ENCRYPTED_EXTENSIONS => self.on_encrypted_extensions(message, body),
            handshake::CERTIFICATE => self.on_certificate(message, body),
            handshake::CERTIFICATE_VERIFY => self.on_certificate_verify(message, body),
            FINISHED => self.on_finished(message, body),
            handshake::NEW_SESSION_TICKET => self.on_new_session_ticket(),
            KEY_UPDATE => self.on_key_update(body),
            _ => Err(Error::new(10, "unexpected handshake message")),
        }
    }

    fn on_server_hello(&mut self, message: &[u8], body: &[u8]) -> Result<(), Error> {
        if self.phase != Phase::AwaitingServerHello {
            return Err(Error::new(10, "ServerHello out of order"));
        }
        let hello = handshake::parse_server_hello(body, &self.session_id)?;
        self.transcript.update(message);
        let mut peer = [0u8; 32];
        if hello.public_key.len() != 32 {
            return Err(Error::new(40, "key share is not X25519"));
        }
        peer.copy_from_slice(&hello.public_key);
        let shared = self.ephemeral.diffie_hellman(&PublicKey::from(peer));
        // RFC 8446 §7.4.2: a key share that forces the shared secret to zero
        // has contributed nothing, so every secret derived from it would be a
        // constant. The eight low-order points do exactly this.
        if !shared.was_contributory() {
            return Err(Error::new(
                47,
                "the server's key share is a low-order point",
            ));
        }
        let transcript = self.transcript_hash();
        let (client, server) = self
            .schedule
            .handshake(shared.as_bytes(), &transcript, hello.suite);
        self.records.install_write(client);
        self.records.install_handshake_read(server);
        self.suite = Some(hello.suite);
        self.phase = Phase::AwaitingEncryptedExtensions;
        Ok(())
    }

    fn on_encrypted_extensions(&mut self, message: &[u8], body: &[u8]) -> Result<(), Error> {
        if self.phase != Phase::AwaitingEncryptedExtensions {
            return Err(Error::new(10, "EncryptedExtensions out of order"));
        }
        let selected = handshake::parse_encrypted_extensions(body)?;
        handshake::check_alpn(&self.config.alpn, selected.as_deref())?;
        self.alpn = selected;
        self.transcript.update(message);
        self.phase = Phase::AwaitingCertificate;
        Ok(())
    }

    /// The certificate has to be the message after EncryptedExtensions, and the
    /// verifier has to accept it before the handshake may move on: the phase
    /// this method leaves behind is the record that it did.
    fn on_certificate(&mut self, message: &[u8], body: &[u8]) -> Result<(), Error> {
        if self.phase != Phase::AwaitingCertificate {
            return Err(Error::new(10, "Certificate out of order"));
        }
        let chain = handshake::parse_certificate(body)?;
        if chain.is_empty() {
            return Err(Error::new(116, "the server sent no certificate"));
        }
        self.staple = chain.first().and_then(|entry| entry.staple.clone());
        self.chain = chain.into_iter().map(|entry| entry.der).collect();
        self.transcript.update(message);
        self.config.verifier.verify(
            &self.config.host,
            self.config.source.now_millis(),
            &self.chain,
            self.staple.as_deref(),
        )?;
        self.phase = Phase::AwaitingCertificateVerify;
        Ok(())
    }

    /// CertificateVerify proves the peer holds the leaf's private key. It is
    /// legal only once a certificate has been verified, and only once.
    fn on_certificate_verify(&mut self, message: &[u8], body: &[u8]) -> Result<(), Error> {
        match self.phase {
            Phase::AwaitingServerHello
            | Phase::AwaitingEncryptedExtensions
            | Phase::AwaitingCertificate => {
                return Err(Error::new(47, "CertificateVerify before a certificate"));
            }
            Phase::AwaitingCertificateVerify => {}
            Phase::AwaitingFinished | Phase::Complete => {
                return Err(Error::new(10, "CertificateVerify out of order"));
            }
        }
        let signed = handshake::parse_certificate_verify(body)?;
        let transcript = self.transcript_hash();
        let leaf = self
            .chain
            .first()
            .ok_or(Error::new(47, "CertificateVerify before a certificate"))?;
        verify::verify_signature(
            leaf,
            signed.algorithm,
            &handshake::signed_content(&transcript),
            &signed.signature,
        )?;
        self.transcript.update(message);
        self.phase = Phase::AwaitingFinished;
        Ok(())
    }

    /// NewSessionTicket is post-handshake: it is legal once Established and
    /// never before the server's Finished.
    fn on_new_session_ticket(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Complete {
            return Err(Error::new(10, "NewSessionTicket out of order"));
        }
        Ok(())
    }

    /// RFC 8446 §4.6.3: the server may rotate its keys at any time after the
    /// handshake, and this client used to treat that as a protocol error — a
    /// server doing the right thing ended a healthy connection. The read keys
    /// advance here; a request to reciprocate is answered before any more
    /// application data is sent, and our write keys advance after it is sent.
    fn on_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        if self.phase != Phase::Complete {
            return Err(Error::new(10, "KeyUpdate before the handshake finished"));
        }
        let request = match body {
            [request] => *request,
            _ => return Err(Error::new(50, "a KeyUpdate is one byte")),
        };
        self.records.update_read();
        match request {
            0 => Ok(()),
            1 => {
                let update = handshake::message(KEY_UPDATE, &[0]);
                self.records.seal(HANDSHAKE, &update, &mut self.output)?;
                self.records.update_write();
                Ok(())
            }
            _ => Err(Error::new(47, "KeyUpdate with an unknown request")),
        }
    }

    /// The server's Finished is the end of authentication, so this is where the
    /// client refuses a handshake that never authenticated the peer: no
    /// certificate, a certificate the verifier refused, or no proof that the
    /// peer holds the leaf key each abort with their own error.
    fn on_finished(&mut self, message: &[u8], body: &[u8]) -> Result<(), Error> {
        match self.phase {
            Phase::AwaitingServerHello => {
                return Err(Error::new(10, "Finished before ServerHello"));
            }
            Phase::AwaitingEncryptedExtensions | Phase::AwaitingCertificate => {
                return Err(Error::new(116, "the server sent no certificate"));
            }
            Phase::AwaitingCertificateVerify => {
                return Err(Error::new(40, "the server sent no CertificateVerify"));
            }
            Phase::AwaitingFinished => {}
            Phase::Complete => return Err(Error::new(10, "the server sent a second Finished")),
        }
        let expected = self.schedule.server_finished(&self.transcript_hash());
        if body != expected.as_slice() {
            return Err(Error::new(51, "the server's Finished did not verify"));
        }
        self.transcript.update(message);
        let suite = self
            .suite
            .ok_or(Error::new(80, "Finished before ServerHello"))?;
        let (client, server) = self.schedule.application(&self.transcript_hash(), suite);

        let verify_data = self.schedule.client_finished(&self.transcript_hash());
        let reply = handshake::message(FINISHED, &verify_data);
        self.transcript.update(&reply);
        self.records.seal(HANDSHAKE, &reply, &mut self.output)?;
        self.records.install_write(client);
        self.records.install_application_read(server);
        self.phase = Phase::Complete;
        self.state = State::Established;
        Ok(())
    }

    /// The one place the client gives up. The state becomes `Failed`, the
    /// reason is kept for the host, and the peer is told with a fatal alert —
    /// sealed if the handshake has keys, in the clear if it does not. A peer
    /// that sent the alert first is not answered: it already knows.
    ///
    /// An alert that cannot itself be sealed is not a second failure; the
    /// record layer leaves nothing behind for it, and the connection is over
    /// either way.
    fn abort(&mut self, error: Error) -> Error {
        if self.state == State::Failed {
            return error;
        }
        self.state = State::Failed;
        self.error = Some(error.clone());
        let _ = self.records.seal_alert(error.alert, &mut self.output);
        error
    }

    fn transcript_hash(&self) -> Hash {
        let mut out = Hash::default();
        out.copy_from_slice(&self.transcript.clone().finalize());
        out
    }
}
