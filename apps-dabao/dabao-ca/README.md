# dabao-ca

An attestation CA for FIDO authenticators that runs on a dabao. It signs the ML-DSA-44
attestation certificates that [dabao-fido](../dabao-fido) is provisioned with, using LMS
(RFC 8554, `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W8`) so that no elliptic curve is
involved. An offline ML-DSA-87 root certifies each of its trees as an intermediate CA.

```
cargo xtask dabao dabao-ca
```

It is driven by `tools/fido-attestation-ca`; see dabao-fido's README for the whole flow.

## Trees and counters

A CA has up to 32 trees of 1,024 leaves, 32,768 certificates in all. Each tree is a 16-byte
identifier and a 32-byte seed from the TRNG, sealed with the keystore's AES-KWP and kept in the
keystore's application slots with the tree's root hash. The private keys are derived from the
seed (RFC 8554, Appendix A).

The index of the next leaf of a tree is one of the chip's one-way counters. To sign, the CA
increments the counter, reads it back, and only signs with the leaf it held before if it went up
by exactly one. A reset at any point can skip a leaf, but no leaf ever signs twice, and nothing
that is outside the chip, such as a file on the host, can roll a tree back. A counter goes up to
10,000, so a tree never wears its counter out.

Every signature is verified against the tree's stored root before the certificate leaves the
chip, so that a fault during signing does not release a bad signature. The tree is computed on the
first certificate after boot, about 9 million SHA-256 hashes; the log shows how long it takes.

## Certificates

A request names only the ML-DSA-44 public key, the AAGUID, which must be one the CA was
configured with, and the start of validity. The CA builds the rest of the certificate itself: the
subject and issuer from its configuration, a random serial number, the FIDO AAGUID extension, the
authority key identifier of the tree, and the AIA URL where the intermediates are published.

The configuration is written once. Until it is, nothing was signed, so a configuration that was
interrupted can be done again.

## Batch keys

NEW_BATCH generates an ML-DSA-44 batch key, seals it like the trees, replacing the one before,
and certifies it with one leaf. The certificate goes to the host; the key never leaves. DELIVER
encrypts the batch seed to an authenticator's ML-KEM-768 key (`fido_attestation::delivery`), and
only for the certificate of the batch key it holds, signed by one of its trees. It uses no leaf.

## Protocol

CTAPHID_CBOR commands, with CBOR maps with integer keys:

| Command | Parameters | Response |
| --- | --- | --- |
| `0x60` INFO | none | `{1: configured, 2: [{1: index, 2: subject, 3: HSS public key, 4: next leaf}], 3: leaves per tree}` |
| `0x61` CONFIGURE | `{1: country, 2: organization, 3: CA common name, 4: attestation common name, 5: [AAGUID], 6: trees, 7: AIA URL}` | as INFO |
| `0x62` ISSUE | `{1: ML-DSA-44 public key, 2: AAGUID, 3: start of validity, Unix seconds}` | `{1: certificate, 2: tree, 3: leaf}` |
| `0x63` NEW_BATCH | `{1: AAGUID, 2: start of validity, Unix seconds}` | as ISSUE, for a batch key the CA generates and keeps |
| `0x64` DELIVER | `{1: ML-KEM-768 encapsulation key, 2: batch certificate}` | `{1: ML-KEM ciphertext, 2: encrypted batch seed}` |

## Limitations

- Its slots overlap dabao-fido's: a chip runs one or the other.
- It answers anyone on USB. Run it on a host that only the factory uses.
- It does not set up the chip's glitch sensors itself.
- The hash rate on dabao has not been measured yet, so the time it takes to compute a tree, and
  to configure 32 of them, is unknown.
