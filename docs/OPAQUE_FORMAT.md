# Opaque File Format

This is the default encrypted file format starting in `fcrypt` `0.3.0`.
`fcrypt` `0.3.0` does not read pre-0.3.0 encrypted files. Use `fcrypt`
`0.2.0` when access to old encrypted files is required.

The default encrypted file format is intentionally random-looking. New files do
not contain magic bytes, cleartext version fields, cleartext algorithm names, or
cleartext recipient identifiers.

The fixed outer layout is:

```text
32 bytes        file nonce
8 * 16384      recipient slots
4112 bytes     encrypted manifest
rest           encrypted payload chunks
```

The manifest is encrypted with a random manifest key recovered from one
recipient slot. The manifest contains the internal format version, plaintext
length, chunk size, chunk count, tag length, and random payload file secret.

Recipient slots are fixed-size random-looking records. Password slots derive a
slot key with the opaque v1 Argon2id profile and the file nonce:

```text
memory:      131072 KiB (128 MiB)
time cost:   3
parallelism: 1
output:      32 bytes
```

These KDF parameters are part of the opaque v1 format. Future parameter changes
must use a new slot profile or a new opaque format version. PQC slots store
ML-KEM-1024 and HQC-256 ciphertexts followed by an AEAD-wrapped manifest key.
Empty slots are random bytes. The reader tries the supplied password or
available recipient secret keys against every slot.

Key-file mode (`--key-file` / `-K`) is a client-side password derivation, not
a new slot type. The CLI hashes the whole key file, byte for byte, optionally
mixes in a user password, and uses the result as the password for an ordinary
password slot:

```text
file_digest = SHA3-256("fcrypt key-file v1" || 0x00 || file bytes)

no password:   slot_password = lowercase_hex(file_digest)
with password: slot_password = lowercase_hex(SHA3-256(
                   "fcrypt key-file+password v1" || 0x00
                   || u64_be(byte_len(password)) || password (UTF-8)
                   || file_digest))
```

An empty password selects the first form. The resulting 64-character password
then goes through the same Argon2id profile above. Containers are
indistinguishable from password containers, and can also be opened with
`--password-file` holding that hex string. The domain strings, length prefix,
digest, and encoding are part of key-file compatibility and must not change in
place.

For PQC containers signed during encryption, the AEAD-protected padding of the matching recipient
slot carries a `fcrypt-sig-v1` marker and the 32-byte signer key ID. This is a
backward-compatible opaque v1 extension: it does not change slot sizes, nonces,
AAD, or manifest fields, and older readers ignore the padding. A current reader
uses the marker to require the matching detached signature and verification key
before publishing plaintext, so removing `.sig` cannot downgrade a newly
signed container to unauthenticated decryption. Signed containers created
before this extension have no authenticated marker and retain their original
behavior when the sidecar has been removed. Standalone `sign` writes only a
detached signature. For a container originally encrypted without this marker,
`decrypt --verify` is how the recipient enforces signature verification.

Payload chunks use AES-256-GCM.

Independent chunks may be processed concurrently, but are serialized in their
original index order. Worker count is runtime-only and is not encoded in the
manifest. Sequential and parallel processing produce identical payload bytes
given identical keys, nonces, manifest, and plaintext.

Chunk nonces are:

```text
4-byte per-file nonce base || 8-byte big-endian chunk index
```

Chunk AAD binds each chunk to the encrypted manifest hash, chunk index, total
plaintext length, total chunk count, chunk plaintext length, and final flag.

Readers allocate payload buffers from the authenticated length of the current
chunk rather than the manifest's declared maximum chunk size. The current
reader limits a ciphertext chunk to 64 MiB and returns a resource-limit error
before allocation when a file requires more memory. This reader policy does not
change the opaque v1 layout or authentication rules.

Mimicry/steganographic wrappers are intentionally not part of this format.
