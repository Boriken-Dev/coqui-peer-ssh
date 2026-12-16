# The coqui-peer-ssh wire, version 1

Two peers prove, each to the other, that they hold an OpenSSH private key, by signing a transcript that holds both
nonces and both public keys. Three messages, message-framed: each is one message of the transport (over a stream, the
four-byte big-endian length of `coqui-peer`'s `drive_stream` goes in front of it). Nothing is encrypted.

## Encoding

- `string`: a four-byte big-endian length, then that many bytes (as SSH's `string`, RFC 4251).
- A **key** is a public key in SSH wire format (RFC 4253, section 6.6): `string algorithm`, then the algorithm's fields.
  It is the bytes `ssh-keygen` base64-encodes in a `.pub` line. A key that does not re-encode to the same bytes is refused.
- A **signature** is an SSH signature blob: `string algorithm`, `string signature` (RFC 4253 section 6.6; RFC 5656 for
  ECDSA; RFC 8032 for Ed25519; RFC 8332 for `rsa-sha2-256`).
- A **nonce** is 32 bytes from the sender's random source.

## Messages

Every message starts with the version byte `01` and a tag. A message that is longer than 16 KiB, has another version or
tag, is cut short, or has bytes after its last field is refused.

| # | From | Bytes |
| --- | --- | --- |
| 1 | initiator | `01 01`, `nonce_i` (32), `string key_i` |
| 2 | responder | `01 02`, `nonce_r` (32), `string key_r`, `string signature_r` |
| 3 | initiator | `01 03`, `string signature_i` |

## What is signed

```
transcript(role) = "coqui-peer-ssh v1"          17 bytes, no length
                 || role                        1 byte: 01 initiator, 02 responder
                 || nonce_i || nonce_r          32 bytes each
                 || string key_i || string key_r
                 || string purpose            empty when no purpose is given
                 || string binding            empty when no channel binding is given
```

`signature_r` is the responder's signature over `transcript(02)`, and `signature_i` is the initiator's over
`transcript(01)`. Each side signs with the algorithm of its key: `ssh-ed25519`, `ecdsa-sha2-nistp256`, or, for an RSA
key, `rsa-sha2-256`. The two signatures cover the same nonces and keys and differ by the role byte, so neither can stand
in for the other.

## Purpose

A side may be given a **purpose**: an application label, such as `"example.org file sync"`, signed as the `string purpose`
of the transcript and never sent. Both ends must hold the same bytes, so a proof made for one use fails for another that
holds a different label. The empty string means none. It is part of version 1 from the start: a transcript without the field
could not be told from one with an empty label, so it cannot be added later without a new version.

## Channel binding

A side may be given a **binding**: bytes both ends can read from the transport they run on, such as a TLS exporter
value or Noise's handshake hash. It is signed as the last `string` of the transcript and is never sent. The empty string
means none, and because it is a length-prefixed `string` a present binding of any bytes, including four zero bytes,
differs from none. Both ends must use the same bytes; a mismatch makes the first signature checked fail. A relay
joining two channels, each end reading its own channel's value, therefore cannot pass the three messages along: the
values differ, and no message it can build verifies.

A binding binds the proof to a channel, not the channel to anyone: it only helps when each end reads the value from the
channel it terminates itself. A binding that names a channel which is not itself encrypted adds nothing against whoever
carries that channel.

## Order of checks

- The responder, on message 1: refuses a key that is its own, then a key outside its profile, then signs and sends 2.
- The initiator, on message 2: the same two refusals, then the signature's algorithm against the profile, then the
  signature, then whether the key is trusted; only then does it sign and send 3.
- The responder, on message 3: the signature's algorithm against the profile, the signature, then whether the key is
  trusted, and only then may it record the peer as waiting in a `TrustStore`.

A key is never asked about by a trust decision before its signature verified, which is the key-proof contract of
`coqui-peer`'s `TrustStore::record_waiting`.

## Identity

A peer's id is `sha256:` and the hex SHA-256 of its key, the bytes of a `string key`: OpenSSH's `SHA256:<base64>`
fingerprint holds the same 32 bytes. Under `coqui-peer`'s `TrustStore` the key is stored under the method `ssh` and the
label `SSH PUBLIC KEY`.

## Profiles

Which signature algorithms and RSA key sizes a side accepts is its profile: named data with the algorithms, the least
and most RSA bits, and whether a value outside is refused or reported. The default profile accepts the three
algorithms above and RSA keys of 2048 to 8192 bits and refuses the rest. The wire does not negotiate: a peer's algorithm
is the one its key signs with.

## What this does not do

- **Authenticates keys; does not protect the channel.** The method has no encryption and no session key. Without a
  channel binding, whoever carries the three messages can forward them unchanged between two honest peers and then send
  or read anything on the connection as either side. With a binding the relay is refused, but everything after the
  handshake is still plaintext and unauthenticated: this method belongs under an encrypted transport and bound to it.
- **No downgrade negotiation and no forward secrecy**: there is no key exchange.
- **A responder signs for any key of a type its profile accepts that sends it message 1**, before it knows whether it
  trusts the sender. An RSA responder spends one private-key operation per message 1; bound connections and time in the
  host.
- **The wire shows both keys.** Nothing is encrypted, so an observer learns both public keys, and the initiator sends its
  key before the responder has proved anything: a stranger that answers learns who dialled.
- **The initiator finishes first.** It completes when it has sent message 3 and does not learn whether the responder
  accepted it; a responder that refuses it is seen as a closed connection.
- **One spelling per key and signature.** A key must re-encode to the bytes received, an Ed25519 key must not be of small
  order or a non-canonical encoding, an ECDSA point must be uncompressed, and a signature must re-encode to the bytes
  received (an ECDSA integer with a redundant leading zero is refused). ECDSA signatures remain malleable in the way ECDSA
  always is: `(r, n - s)` verifies when `(r, s)` does, so a signature is not a unique name for a run.
- **Ed25519 and ECDSA verification are the underlying crates', RSA is PKCS#1 v1.5**; this protocol has had no outside
  review and no formal model.
