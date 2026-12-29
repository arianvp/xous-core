# dabao-fido

A FIDO2 (CTAP 2.0 and 2.1-pre) and U2F security key for dabao, built on `libs/opensk-core`.

Build an image with it:

```
cargo xtask dabao dabao-fido
```

## Approving requests

dabao has no screen, LED or user button. A request that needs user presence (registering, signing
in, resetting) is approved by touching **PB1, header pin 29**, with a fingertip. It is sensed
capacitively, the same way as dabao-console's `touch` command. Shorting it to GND with metal does
not register. CTAP2 requests wait up to 30 seconds; U2F hosts repeat their request until it is
approved. Only a touch that starts after the request arrives counts. The pin calibrates at
start-up, so don't touch it while the device boots.

The log goes to the hardware UART and, once the app has started, is mirrored to the USB serial
port. It shows what each request is for (for example `touch to approve: ...`). The mirror keeps no
backlog and drops text until the host has configured the USB device, so lines from start-up may
only appear on the UART.

## Credentials

Signing algorithms: ES256, EdDSA, ML-DSA-44 and ML-DSA-65.

Credentials that are not discoverable live in their encrypted credential IDs, so there is no limit
on how many there can be. Up to 50 discoverable credentials (passkeys) are stored on the device.

Everything is stored in the keystore's application slots `APP_FIDO_INDICES` (see
`libs/bao1x-api/src/offsets/dabao.rs`), 39 KiB in all. Each value is wrapped with AES-KWP under
the keystore's master key before it is written, so the slots on their own do not reveal the
credentials. A CTAP reset wipes the credentials and PIN, and keeps the attestation. The record format and how it handles power loss are
described in `src/slot_store.rs`.

The signature counter is not used, so signing in does not write to storage; relying parties see
a counter that stays 0, which WebAuthn defines as "no counter".

## Attestation

New credentials are self-attested until an attestation is provisioned. Attestation keys are
ML-DSA-44, so nothing depends on elliptic curves. Their certificates are signed by another dabao-fido
key that was made an [attestation CA](#attestation-ca), whose LMS trees are certified by an offline
ML-DSA-87 root. With both keys plugged in, they are made, and provisioned, with
`tools/fido-attestation-ca`:

```
fido-attestation-ca root --root root --cn "Example FIDO Root" --org "Example" --country NL
fido-attestation-ca configure-ca --org "Example" --country NL --aaguid <AAGUID> \
    --ca-issuers https://pki.example.com/fido/intermediates.p7c
fido-attestation-ca certify-ca --root root --out intermediates.p7c
fido-attestation-ca new-batch --aaguid <AAGUID> --out batch-1.der
fido-attestation-ca provision --batch batch-1.der --enterprise
```

While both keys are unconfigured, `configure-ca` needs `--ca-device /dev/hidrawN` to say which
one becomes the CA; after that the tool tells them apart.

No attestation private key passes through the host:

- **Batch attestation** signs every registration. The CA generates the batch key and keeps
  it. To provision it, the authenticator sends an ML-KEM-768 key, and the CA encrypts the
  batch seed to it. FIDO's privacy guidance is a batch of at least 100,000 devices.
- **Enterprise attestation** identifies the device. The authenticator derives the key itself and
  the CA certifies its public key. It is only used for the relying parties listed in
  `DABAO_FIDO_ENTERPRISE_RP_IDS` when the image is built:

  ```
  DABAO_FIDO_ENTERPRISE_RP_IDS=example.com,login.example.org cargo xtask dabao dabao-fido
  ```

  It also has to be enabled once with `fido-attestation-ca enable-enterprise` (or
  `fido2-token -S -a` once a PIN is set). Browsers only ask for it on relying parties that their
  enterprise policy lists, such as Chrome's `SecurityKeyPermitAttestation`. A relying party that
  gets none falls back to batch attestation.

Both keys come from a secret that the authenticator generates on first use and keeps in its
keystore-sealed storage, so they are bound to the chip and to the boot state the keystore derives
its key in. A CTAP reset keeps the secret. Nothing yet proves to the CA that the ML-KEM key
or the enterprise key comes from a dabao running dabao-fido rather than from the host: the host
is trusted at the moment it provisions a device.

Provisioning needs a touch for each attestation and sets the AAGUID from the certificates.
Neither an attestation nor, once one is programmed, the AAGUID is ever overwritten, and a CTAP
reset keeps both.

A registration carries only the attestation certificate. Relying parties get the intermediate it
names by its authority key identifier from the bundle at its AIA URL, which is where to serve
`intermediates.p7c`, and trust `root/root.der`.

A response carries the 2,420-byte signature and a certificate of about 3.3 KB, and has to fit in
the 7,609 bytes of a CTAP HID message. That leaves room for ES256, EdDSA and ML-DSA-44
credentials; ML-DSA-65 credentials fall back to self-attestation. U2F needs an ECDSA batch
attestation, which is not provisioned this way, so U2F registration fails.

`fido-attestation-ca register --rp example.com [--enterprise] --root root/root.der
--intermediates intermediates.p7c` registers a credential and verifies its attestation.

## Attestation CA

A dabao-fido key can also be the attestation CA that certifies other keys. Its CA starts
unconfigured, with no trees and no batch key, and then signs nothing. `configure-ca` makes it a
CA, once, after a touch. From then on it answers the CA commands below for whoever is on USB, with
no touch, so **a key that is a CA must only ever be plugged into the provisioning host**. It
stays a working security key, but must not be used as one.

`fido-attestation-ca ca-info` shows whether a key is a CA, its trees, and how it hashes them: on
the SCE's hash engine, checked against software the first time a CA command arrives, or in
software.

The CA commands are only accepted on the FIDO interface. They are parsed by opensk-core
(`src/ctap/ca.rs` there), and the CA itself is in `libs/fido-attestation`.

### Trees and counters

A CA has up to 32 trees of 1,024 leaves, 32,768 certificates in all, LMS (RFC 8554,
`LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W8`). Each tree is a 16-byte identifier and a 32-byte
seed from the TRNG, sealed with the keystore's AES-KWP and kept in the keystore's application slots
`APP_CA_INDICES` with the tree's root hash. The private keys are derived from the seed (RFC 8554,
Appendix A). An offline ML-DSA-87 root certifies each tree as an intermediate CA.

The index of the next leaf of a tree is one of the chip's one-way counters (`APP_CA_COUNTERS`). To
sign, the CA increments the counter, reads it back, and only signs with the leaf it held before if
it went up by exactly one. A reset at any point can skip a leaf, but no leaf ever signs twice, and
nothing outside the chip, such as a file on the host, can roll a tree back. A counter goes up to
10,000, so a tree never wears its counter out.

Every signature is verified against the tree's stored root before the certificate leaves the
chip, so that a fault during signing does not release a bad signature. The tree is computed on the
first certificate after boot, about 9 million SHA-256 hashes.

### Certificates and batch keys

A request names only the ML-DSA-44 public key, the AAGUID, which must be one the CA was
configured with, and the start of validity. The CA builds the rest of the certificate itself: the
subject and issuer from its configuration, a random serial number, the FIDO AAGUID extension, the
authority key identifier of the tree, and the AIA URL where the intermediates are published.

NEW_BATCH generates an ML-DSA-44 batch key, seals it like the trees, replacing the one before,
and certifies it with one leaf. The key never leaves the CA. DELIVER encrypts the batch seed to
an authenticator's ML-KEM-768 key (`fido_attestation::delivery`), and only for the certificate of
the batch key it holds, signed by one of its trees. It uses no leaf.

The configuration is written last. Until it is, nothing was signed, so a configuration that was
interrupted can be done again after a restart.

### Protocol

CTAPHID_CBOR commands, with CBOR maps with integer keys:

| Command | Parameters | Response |
| --- | --- | --- |
| `0x60` INFO | none | `{1: configured, 2: [{1: index, 2: subject, 3: HSS public key, 4: next leaf}], 3: leaves per tree}` |
| `0x61` CONFIGURE | `{1: country, 2: organization, 3: CA common name, 4: attestation common name, 5: [AAGUID], 6: trees, 7: AIA URL}` | as INFO |
| `0x62` ISSUE | `{1: ML-DSA-44 public key, 2: AAGUID, 3: start of validity, Unix seconds}` | `{1: certificate, 2: tree, 3: leaf}` |
| `0x63` NEW_BATCH | `{1: AAGUID, 2: start of validity, Unix seconds}` | as ISSUE |
| `0x64` DELIVER | `{1: ML-KEM-768 encapsulation key, 2: batch certificate}` | `{1: ML-KEM ciphertext, 2: encrypted batch seed}` |

## Limitations

- A CANCEL from the host is not noticed while waiting for a touch; the request runs until it
  times out.
- Updates that span several keys, such as setting a PIN, are not atomic over a power loss.
- The CA does not set up the chip's glitch sensors itself.
- The CA keeps a tree only in RAM, so the first ISSUE or NEW_BATCH after boot computes it again,
  as CONFIGURE does for each tree, and blocks the key while it does. The hash engine hashed
  98,000 single 55-byte messages a second on dabao; `ca-info` shows the rate over chains.
